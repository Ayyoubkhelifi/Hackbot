"""Authoritative scope + policy engine. Backend is the boundary — never the prompt."""
from __future__ import annotations

import fnmatch
import re
from urllib.parse import urlparse, urlunparse

from sqlmodel import Session, select

from backend.app.db.models import ScopeRule

_ID_RE = re.compile(r"/(\d+)(?=/|$|\?|#)")
_UUID_RE = re.compile(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)")


def normalize_url(url: str) -> str:
    """Lowercase scheme/host, strip default ports/fragments, keep query (needed for vuln analysis)."""
    url = (url or "").strip()
    if not url:
        return ""
    if "://" not in url:
        url = "http://" + url
    p = urlparse(url)
    scheme = (p.scheme or "http").lower()
    host = (p.hostname or "").lower()
    if not host:
        return ""
    port = p.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    path = p.path or "/"
    # collapse //, strip trailing slash except root
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    query = p.query  # urlunparse adds '?' itself; never prefix it here
    return urlunparse((scheme, host, path, "", query, ""))


def normalize_path_template(path: str) -> str:
    """Turn /api/orders/123 into /api/orders/{id} for dedup. Keeps original elsewhere."""
    if not path.startswith("/"):
        path = "/" + path
    path = _UUID_RE.sub("/{id}", path)
    # Note: /v1-style version segments never match _ID_RE (letter precedes digits).
    path = _ID_RE.sub("/{id}", path)
    return path


def _wildcard_host_ok(pattern_host: str, host: str) -> bool:
    """Boundary-aware check for `*.base` patterns.

    `*.example.com` matches `a.example.com` (any depth) but NEVER the bare
    `example.com`, and never lookalikes like `evilexample.com` or
    `evil-example.com` (fnmatch `*` would otherwise allow them when the
    pattern is written as `*example.com`). Returns True when the pattern is
    not a `*.` wildcard (other patterns fall through to fnmatch).
    """
    ph = (pattern_host or "").lower()
    h = (host or "").lower()
    if not ph.startswith("*."):
        return True
    base = ph[2:]
    if not base or h == base:
        return False
    if "*" in base or "?" in base:
        return fnmatch.fnmatch(h, f"*.{base}")
    return h.endswith("." + base)


def _pattern_match(pattern: str, url: str) -> bool:
    pattern = (pattern or "").strip()
    if not pattern:
        return False
    norm = normalize_url(url)
    if not norm:
        return False
    p = urlparse(norm)
    host_path = f"{p.hostname}{p.path}"
    full = f"{p.scheme}://{p.hostname}{p.path}"
    candidates = [norm, full, host_path, p.hostname or "", p.path]
    clean = pattern.replace("http://", "").replace("https://", "")
    # Host-boundary guard: extract the host part of the pattern and enforce it.
    pat_host = clean.split("/")[0].split(":")[0]
    if pat_host.startswith("*.") and not _wildcard_host_ok(pat_host, p.hostname or ""):
        return False
    for c in candidates:
        if fnmatch.fnmatch(c, pattern) or fnmatch.fnmatch(c, clean):
            return True
    return False


def evaluate_scope(session: Session, project_id: int, url: str) -> tuple[str, str]:
    """Return (decision, rule). Default-deny on ambiguity. Excludes beat allows."""
    rules = session.exec(
        select(ScopeRule).where(ScopeRule.project_id == project_id, ScopeRule.enabled == True)  # noqa: E712
    ).all()
    norm = normalize_url(url)
    if not norm:
        return "blocked", "default-deny:unparseable-url"
    for r in rules:
        if r.rule_type == "exclude" and _pattern_match(r.pattern, norm):
            return "blocked", f"exclude:{r.pattern}"
    for r in rules:
        if r.rule_type == "allow" and _pattern_match(r.pattern, norm):
            return "allowed", f"allow:{r.pattern}"
    return "blocked", "default-deny:no-allow-rule"


def validate_redirect_chain(session: Session, project_id: int, urls: list[str]) -> tuple[str, str]:
    """Every hop (initial + redirects + secondary fetches) must be in-scope."""
    for u in urls:
        decision, rule = evaluate_scope(session, project_id, u)
        if decision != "allowed":
            return "blocked", f"redirect-blocked:{u}->{rule}"
    return "allowed", "redirect-chain-allowed"


def require_scope_confirmed(session: Session, project_id: int) -> tuple[bool, str]:
    """Human-confirm gate: auto-parsed scope (setup flow) needs explicit
    researcher confirmation before ANY active work. Manual /projects scope is
    researcher-attested at creation."""
    from backend.app.db.models import Project
    p = session.get(Project, project_id)
    if not p:
        return False, "unknown-project"
    if p.scope_confirmed:
        return True, "scope-confirmed"
    return False, "scope-unconfirmed:confirm-via-POST-/projects/{id}/scope/confirm"
