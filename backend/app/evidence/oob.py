"""Out-of-band (OOB) listener stub for blind vuln classes (WORKFLOW.md §7).

v1: issues opaque tokens and records callbacks in-process. A blind-class
candidate (SSRF/XXE/RCE with no visible response) is NOT evidence until its
token shows a callback here. Production would back this with a public
collaborator-style endpoint + DNS; the interface (issue/callback/check) stays
stable so callers never change.
"""
from __future__ import annotations

import time
import uuid

_TOKENS: dict[str, dict] = {}


def issue_token(project_id: int, hypothesis_id: int = 0, ttl_s: int = 3600) -> dict:
    token = f"oob-{uuid.uuid4().hex[:12]}"
    _TOKENS[token] = {"project_id": project_id, "hypothesis_id": hypothesis_id,
                      "issued_at": time.time(), "ttl_s": ttl_s, "callbacks": []}
    return {"token": token, "ttl_s": ttl_s}


def register_callback(token: str, data: dict) -> dict:
    rec = _TOKENS.get(token)
    if not rec:
        return {"ok": False, "error": "unknown-token"}
    if time.time() - rec["issued_at"] > rec["ttl_s"]:
        return {"ok": False, "error": "token-expired"}
    rec["callbacks"].append({"at": time.time(), **{k: str(v)[:500] for k, v in data.items()}})
    return {"ok": True, "callbacks": len(rec["callbacks"])}


def check(token: str) -> dict:
    rec = _TOKENS.get(token)
    if not rec:
        return {"token": token, "confirmed": False, "callbacks": 0,
                "reason": "unknown-token"}
    n = len(rec["callbacks"])
    return {"token": token, "confirmed": n > 0, "callbacks": n,
            "reason": "callback-observed" if n else "no-callback-yet"}
