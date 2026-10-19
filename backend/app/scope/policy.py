"""Program-specific policy rules: banned test types, automation bans, protected paths.

Scope allow/exclude answers "which hosts". This answers "what may I DO there":
- `no_automated_scanning`: recon scan/fuzz stages and nuclei-style skills are blocked.
- `banned_test_types`: e.g. ["sqli-time", "mass-fuzz", "dos", "ssrf"] blocks matching
  skills, playbooks, and replay payloads by family tag.
- `protected_paths`: URL patterns (e.g. /payments/*) that need explicit human
  approval even for otherwise Tier-A reads.
"""
from __future__ import annotations

import fnmatch
import json

from sqlmodel import Session

from backend.app.db.models import ProgramPolicy
from backend.app.scope.engine import normalize_url


def get_policy(session: Session, project_id: int) -> ProgramPolicy | None:
    from sqlmodel import select
    return session.exec(select(ProgramPolicy).where(ProgramPolicy.project_id == project_id)).first()


def _loads(raw: str) -> list:
    try:
        v = json.loads(raw or "[]")
        return v if isinstance(v, list) else []
    except Exception:
        return []


def check_policy(session: Session, project_id: int, action: str,
                 target_url: str = "", test_type: str = "") -> tuple[bool, str]:
    """Return (allowed, reason). Blocks program-rule violations before scope even matters."""
    pol = get_policy(session, project_id)
    if not pol:
        return True, "no-program-policy"
    action = (action or "").lower()
    banned = {str(b).lower() for b in _loads(pol.banned_test_types_json)}
    if test_type and test_type.lower() in banned:
        return False, f"program-policy:banned-test-type:{test_type}"
    if pol.no_automated_scanning and action in ("recon.scan", "skill.scan", "mass-fuzz", "auto-scan"):
        return False, "program-policy:no-automated-scanning"
    if target_url:
        norm = normalize_url(target_url)
        for pat in _loads(pol.protected_paths_json):
            if pat and (fnmatch.fnmatch(norm, pat) or pat.strip("*") in norm):
                return False, f"program-policy:protected-path:{pat}:needs-explicit-approval"
    return True, "program-policy:allowed"


def protected_path_hit(session: Session, project_id: int, url: str) -> str:
    ok, reason = check_policy(session, project_id, "read", target_url=url)
    if ok:
        return ""
    if reason.startswith("program-policy:protected-path"):
        return reason
    return ""
