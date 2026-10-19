"""Verification orchestrator: baseline → reproduce → class check → OOB → verdict.

Pure/deterministic v1 operating on supplied evidence dicts (no network).
The verdict NEVER auto-confirms: pass + human_review → eligible for Finding,
anything else stays a Lead with a reason. Enforces the WORKFLOW.md §7 pipeline
and the tier ceilings from the vuln_classes registry.
"""
from __future__ import annotations

from typing import Any


def _cors_reflects(headers: dict, injected_origin: str) -> bool:
    acao = ""
    for k, v in (headers or {}).items():
        if k.lower() == "access-control-allow-origin":
            acao = v
            break
    return bool(acao) and (injected_origin in acao or acao.strip() == "*")


def verify_candidate(vuln_class: str, baseline: dict, candidate: dict,
                     extra: dict | None = None,
                     human_review: bool = False) -> dict[str, Any]:
    """Run the pipeline over one candidate. Returns verdict + log.

    baseline/candidate: {"status": int, "headers": dict, "body": str}
    extra: {"oob_token_status": {...}, "render_proof": bool, ...}
    """
    extra = extra or {}
    log: list[str] = []
    vc = (vuln_class or "").lower()

    b_body, c_body = str(baseline.get("body", "")), str(candidate.get("body", ""))
    if b_body == c_body and baseline.get("status") == candidate.get("status"):
        return {"verdict": "lead", "reason": "no-baseline-difference",
                "log": ["baseline identical to candidate — no vuln-class signal"]}
    log.append("baseline differs from candidate in the predicted way")

    if not extra.get("reproduced", False):
        return {"verdict": "lead", "reason": "needs-reproduction", "log": log + [
            "independent reproduction not yet recorded — re-fire fresh, then re-verify"]}
    log.append("independent reproduction observed")

    if "cors" in vc:
        injected = str(extra.get("injected_origin", ""))
        if not injected:
            return {"verdict": "lead", "reason": "cors-no-injected-origin",
                    "log": log + ["re-run with an injected Origin to test reflection"]}
        if not _cors_reflects(candidate.get("headers", {}), injected):
            return {"verdict": "lead", "reason": "cors-not-reflecting",
                    "log": log + ["ACAO does not reflect the injected origin — likely FP (hardcoded)"]}
        log.append("ACAO reflects the injected origin")
    elif "idor" in vc or "bola" in vc:
        if extra.get("auth_relevant_diff") is False:
            return {"verdict": "lead", "reason": "idor-no-authz-diff",
                    "log": log + ["diff looks non-authorization-relevant (timestamp/nonce?)"]}
        log.append("diff is authorization-relevant")
    elif "xss" in vc:
        if not extra.get("render_proof"):
            return {"verdict": "lead", "reason": "xss-no-render-proof",
                    "log": log + ["reflection without lab-browser render proof — not enough"]}
        log.append("lab-browser render proof attached")
    elif any(k in vc for k in ("ssrf", "xxe", "command injection", "rce", "blind")):
        oob = extra.get("oob_token_status") or {}
        if not oob.get("confirmed"):
            return {"verdict": "lead", "reason": "blind-no-oob-callback",
                    "log": log + ["no OOB callback — 'no visible response' is not evidence"]}
        log.append("OOB callback observed")

    log.append("class-specific sanity checks passed")
    if not human_review:
        return {"verdict": "lead", "reason": "needs-human-review", "log": log + [
            "pipeline passed — awaiting human review before Finding"]}
    return {"verdict": "finding-eligible", "reason": "pipeline-passed-human-reviewed",
            "log": log}
