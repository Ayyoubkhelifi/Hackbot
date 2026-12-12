"""Deterministic Finding & Hypothesis Fingerprinting (inspired by ARTEX finding_fingerprint).

Computes a stable SHA-256 fingerprint (`fp:<32-hex>`) from three required axes:
  1. normalized vulnerability class / category
  2. canonical host / asset key
  3. normalized endpoint path template + sorted parameter names

Returns "" if any axis cannot be extracted unambiguously, avoiding false collisions.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qs, urlparse

from backend.app.scope.engine import normalize_path_template

_URL_RE = re.compile(r"https?://[^\s\"'<>\]\)]+", re.IGNORECASE)
_METHOD_PATH_RE = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s\"'<>\]\)]+)", re.IGNORECASE)
_BARE_PATH_RE = re.compile(r"(?:^|[\s(\[\"'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)")
_PARAM_RE = re.compile(
    r"\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*[\"'`]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})[\"'`]?",
    re.IGNORECASE,
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _norm_token(value: str) -> str:
    s = (value or "").strip().lower()
    if not s:
        return ""
    return _NON_ALNUM_RE.sub("_", s).strip("_")


def _extract_host(corpus: str, host: str = "", asset_id: int | None = None) -> str:
    if host and host.strip():
        return f"host:{host.strip().lower().rstrip('.')}"
    for raw in _URL_RE.findall(corpus):
        raw = raw.rstrip(".,;:!?)")
        parsed = urlparse(raw)
        if parsed.hostname:
            return f"host:{parsed.hostname.lower().rstrip('.')}"
    if asset_id and asset_id > 0:
        return f"asset:{asset_id}"
    return ""


def _extract_endpoint_key(corpus: str, path_template: str = "", params: list[str] | None = None) -> str:
    path_sig = ""
    param_names: list[str] = [p.strip().lower() for p in (params or []) if p and p.strip()]

    if path_template and path_template.strip():
        p = path_template.split("?", 1)[0]
        path_sig = normalize_path_template(p)
        if "?" in path_template:
            q = path_template.split("?", 1)[1]
            param_names.extend(k.lower() for k in parse_qs(q, keep_blank_values=True).keys())

    if not path_sig:
        for raw in _URL_RE.findall(corpus):
            raw = raw.rstrip(".,;:!?)")
            parsed = urlparse(raw)
            if parsed.path:
                path_sig = normalize_path_template(parsed.path)
                if parsed.query:
                    param_names.extend(k.lower() for k in parse_qs(parsed.query, keep_blank_values=True).keys())
                break

    if not path_sig:
        m = _METHOD_PATH_RE.search(corpus)
        if m:
            raw_p = m.group(1).rstrip(".,;:!?)")
            p_part, _, q_part = raw_p.partition("?")
            path_sig = normalize_path_template(p_part)
            if q_part:
                param_names.extend(k.lower() for k in parse_qs(q_part, keep_blank_values=True).keys())

    if not path_sig:
        for raw_p in _BARE_PATH_RE.findall(corpus):
            cand = raw_p.rstrip(".,;:!?)")
            if len(cand) <= 1 or cand.startswith("//"):
                continue
            p_part, _, q_part = cand.partition("?")
            path_sig = normalize_path_template(p_part)
            if q_part:
                param_names.extend(k.lower() for k in parse_qs(q_part, keep_blank_values=True).keys())
            if path_sig:
                break

    for m in _PARAM_RE.findall(corpus):
        if m:
            param_names.append(m.strip().lower())

    dedup_params = sorted({p for p in param_names if p})
    if not path_sig and not dedup_params:
        return ""
    if not dedup_params:
        return f"path:{path_sig}"
    return f"path:{path_sig}|params:{','.join(dedup_params)}"


def compute_finding_fingerprint(
    vuln_class: str,
    title: str = "",
    rationale: str = "",
    host: str = "",
    asset_id: int | None = None,
    path_template: str = "",
    params: list[str] | None = None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplicating findings/hypotheses."""
    vc = _norm_token(vuln_class)
    if not vc:
        return ""
    corpus = "\n".join(x for x in (title, rationale) if x)
    asset_key = _extract_host(corpus, host=host, asset_id=asset_id)
    if not asset_key:
        return ""
    ep_key = _extract_endpoint_key(corpus, path_template=path_template, params=params)
    if not ep_key:
        return ""
    digest = hashlib.sha256(f"{vc}\x00{asset_key}\x00{ep_key}".encode("utf-8")).hexdigest()[:32]
    return f"fp:{digest}"
