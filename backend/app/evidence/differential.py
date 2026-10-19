"""Tier 1 A/B Differential Replay Engine for AegisAI.

Replays the same request with two different role tokens (Role A = owner,
Role B = attacker) and computes a structured diff. Produces evidence
artifacts for automated IDOR, Reflected XSS, and error-based SQLi validation.

The replayer enforces scope checks through the safe_replay_request path.
"""
from __future__ import annotations

import difflib
import json
from datetime import datetime, timezone
from typing import Any, Optional

import httpx

from backend.app.audit.service import log as audit_log
from backend.app.db.session import get_db_session
from backend.app.evidence.redaction import redact_text
from backend.app.scope.engine import evaluate_scope, normalize_url


class DiffResult:
    """Structured diff between two HTTP responses."""

    def __init__(
        self,
        role_a: str,
        role_b: str,
        response_a: str,
        response_b: str,
        status_a: int,
        status_b: int,
        latency_a_ms: int,
        latency_b_ms: int,
    ) -> None:
        self.role_a = role_a
        self.role_b = role_b
        self.response_a = response_a
        self.response_b = response_b
        self.status_a = status_a
        self.status_b = status_b
        self.latency_a_ms = latency_a_ms
        self.latency_b_ms = latency_b_ms

        # Compute unified diff
        lines_a = response_a.splitlines(keepends=True)
        lines_b = response_b.splitlines(keepends=True)
        self.diff_lines = list(difflib.unified_diff(
            lines_a, lines_b,
            fromfile=f"response_{role_a}",
            tofile=f"response_{role_b}",
            lineterm="",
        ))
        self.diff_text = "\n".join(self.diff_lines)

        # Compute similarity ratio
        self.similarity = difflib.SequenceMatcher(None, response_a, response_b).ratio()

        # Determine if responses are identical
        self.identical = response_a == response_b and status_a == status_b

    def to_dict(self) -> dict[str, Any]:
        return {
            "role_a": self.role_a,
            "role_b": self.role_b,
            "status_a": self.status_a,
            "status_b": self.status_b,
            "latency_a_ms": self.latency_a_ms,
            "latency_b_ms": self.latency_b_ms,
            "identical": self.identical,
            "similarity": round(self.similarity, 4),
            "diff": self.diff_text[:4000],
            "diff_line_count": len(self.diff_lines),
        }

    def to_evidence_artifact(self) -> str:
        """Generate a formatted evidence artifact for attachment."""
        lines = [
            f"=== A/B Differential Replay Evidence ===",
            f"Role A ({self.role_a}): HTTP {self.status_a} ({self.latency_a_ms}ms)",
            f"Role B ({self.role_b}): HTTP {self.status_b} ({self.latency_b_ms}ms)",
            f"Identical: {self.identical} | Similarity: {self.similarity:.2%}",
            f"",
            f"--- Unified Diff ---",
            self.diff_text[:3000] if self.diff_text else "(no differences)",
            f"",
            f"--- Response A ({self.role_a}) ---",
            self.response_a[:1500],
            f"",
            f"--- Response B ({self.role_b}) ---",
            self.response_b[:1500],
        ]
        return "\n".join(lines)


async def differential_replay(
    project_id: int,
    url: str,
    method: str = "GET",
    headers_a: dict[str, str] | None = None,
    headers_b: dict[str, str] | None = None,
    body: str = "",
    role_a_name: str = "owner",
    role_b_name: str = "attacker",
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Execute A/B differential replay with two role tokens.

    Both requests are scope-checked. Returns a structured diff result
    with evidence artifacts suitable for IDOR/BOLA validation.
    """
    norm_url = normalize_url(url)

    # 1. Scope check
    with get_db_session() as s:
        decision, rule = evaluate_scope(s, project_id, norm_url)
        if decision != "allowed":
            audit_log(s, project_id=project_id, actor="differential_replay",
                      action="replay.blocked", target=norm_url, result="blocked", detail=rule)
            return {
                "allowed": False,
                "error": f"Target {norm_url} is out-of-scope (rule: {rule})",
            }

    # 2. Execute Role A request
    t0 = datetime.now(timezone.utc)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp_a = await client.request(method=method.upper(), url=norm_url,
                                          headers=headers_a, content=body or None)
            latency_a = int((datetime.now(timezone.utc) - t0).total_seconds() * 1000)
            body_a, _ = redact_text(resp_a.text[:4000])
    except Exception as ex:
        return {"allowed": True, "error": f"Role A request failed: {ex}", "phase": "role_a"}

    # 3. Execute Role B request
    t1 = datetime.now(timezone.utc)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp_b = await client.request(method=method.upper(), url=norm_url,
                                          headers=headers_b, content=body or None)
            latency_b = int((datetime.now(timezone.utc) - t1).total_seconds() * 1000)
            body_b, _ = redact_text(resp_b.text[:4000])
    except Exception as ex:
        return {"allowed": True, "error": f"Role B request failed: {ex}", "phase": "role_b"}

    # 4. Compute diff
    diff = DiffResult(
        role_a=role_a_name, role_b=role_b_name,
        response_a=body_a, response_b=body_b,
        status_a=resp_a.status_code, status_b=resp_b.status_code,
        latency_a_ms=latency_a, latency_b_ms=latency_b,
    )

    # 5. Audit log
    with get_db_session() as s:
        audit_log(s, project_id=project_id, actor="differential_replay",
                  action="replay.differential", target=f"{method.upper()} {norm_url}",
                  result="allowed",
                  detail=f"identical={diff.identical} similarity={diff.similarity:.2%}")

    # 6. Auto-detect vulnerability indicators
    indicators = _detect_vulnerability_indicators(diff, resp_a, resp_b)

    return {
        "allowed": True,
        "url": norm_url,
        "method": method.upper(),
        "diff": diff.to_dict(),
        "evidence_artifact": diff.to_evidence_artifact(),
        "vulnerability_indicators": indicators,
    }


def _detect_vulnerability_indicators(diff: DiffResult, resp_a: Any, resp_b: Any) -> list[dict[str, Any]]:
    """Heuristic detection of vulnerability indicators from differential replay."""
    indicators: list[dict[str, Any]] = []

    # IDOR indicator: Role B gets same data as Role A (should be denied)
    if diff.identical and diff.status_a == 200 and diff.status_b == 200:
        indicators.append({
            "type": "idor_suspected",
            "confidence": "medium",
            "detail": "Both roles received identical 200 responses — possible missing authorization check.",
            "requires_human_review": True,
        })

    # IDOR indicator: Role B gets 200 where access should be denied
    if not diff.identical and diff.status_a == 200 and diff.status_b == 200 and diff.similarity > 0.8:
        indicators.append({
            "type": "idor_suspected",
            "confidence": "low",
            "detail": f"Both roles got 200 with {diff.similarity:.0%} similarity — possible weak authorization.",
            "requires_human_review": True,
        })

    # Proper access control indicator
    if diff.status_a == 200 and diff.status_b in (401, 403):
        indicators.append({
            "type": "access_control_present",
            "confidence": "high",
            "detail": f"Role B correctly denied (HTTP {diff.status_b}). Access control appears functional.",
            "requires_human_review": False,
        })

    # Error-based SQLi indicator
    resp_b_lower = diff.response_b.lower()
    sql_error_patterns = ["sql syntax", "mysql", "postgresql", "sqlite", "ora-", "unclosed quotation",
                          "syntax error", "sqlstate", "database error", "query failed"]
    for pattern in sql_error_patterns:
        if pattern in resp_b_lower:
            indicators.append({
                "type": "sqli_error_suspected",
                "confidence": "medium",
                "detail": f"Database error pattern '{pattern}' detected in response.",
                "requires_human_review": True,
            })
            break

    # Reflected XSS indicator
    if "<script" in diff.response_b.lower() or "javascript:" in diff.response_b.lower():
        indicators.append({
            "type": "xss_reflected_suspected",
            "confidence": "low",
            "detail": "Script tag or javascript: URI detected in response body.",
            "requires_human_review": True,
        })

    return indicators


def generate_evidence_checklist(vuln_class_name: str, evidence_required: list[str],
                                 existing_evidence_kinds: list[str]) -> dict[str, Any]:
    """Generate a structured evidence checklist showing what's present and missing."""
    checklist: list[dict[str, Any]] = []
    for req in evidence_required:
        present = req in existing_evidence_kinds
        checklist.append({
            "kind": req,
            "required": True,
            "present": present,
            "status": "✓ present" if present else "✗ MISSING",
        })

    # Add any extra evidence that's present but not required
    for kind in existing_evidence_kinds:
        if kind not in evidence_required:
            checklist.append({
                "kind": kind,
                "required": False,
                "present": True,
                "status": "✓ bonus",
            })

    missing = [c["kind"] for c in checklist if c["required"] and not c["present"]]
    complete = len(missing) == 0

    return {
        "vuln_class": vuln_class_name,
        "checklist": checklist,
        "total_required": len(evidence_required),
        "total_present": len([c for c in checklist if c["required"] and c["present"]]),
        "missing": missing,
        "complete": complete,
        "human_review_required": True,  # Always required for confirmation
    }


def screen_benign_explanations(vuln_class_name: str, diff_result: dict[str, Any]) -> list[dict[str, str]]:
    """Screen for benign explanations that could produce similar differential results.

    Returns a list of possible benign explanations that should be ruled out
    before confirming a vulnerability.
    """
    explanations: list[dict[str, str]] = []
    similarity = diff_result.get("similarity", 0)
    status_a = diff_result.get("status_a", 0)
    status_b = diff_result.get("status_b", 0)

    if similarity > 0.95 and status_a == status_b == 200:
        explanations.append({
            "explanation": "Public endpoint",
            "detail": "The endpoint may return public data accessible to all roles — "
                      "identical responses are expected for non-sensitive resources.",
            "rule_out": "Verify the resource contains user-specific/private data.",
        })

    if status_b in (401, 403):
        explanations.append({
            "explanation": "Proper access control",
            "detail": "Role B was correctly denied access — this is the expected secure behavior.",
            "rule_out": "No action needed; access control is working.",
        })

    if "IDOR" in vuln_class_name or "BOLA" in vuln_class_name:
        explanations.append({
            "explanation": "Cached response",
            "detail": "Response may be served from cache regardless of authentication context.",
            "rule_out": "Add Cache-Control: no-cache header and retry.",
        })

    if "XSS" in vuln_class_name:
        explanations.append({
            "explanation": "Sanitized output",
            "detail": "Input may appear in response but HTML-encoded, preventing execution.",
            "rule_out": "Check if special characters (<, >, \") are entity-encoded in response.",
        })

    if "SQL" in vuln_class_name:
        explanations.append({
            "explanation": "Generic error page",
            "detail": "Error message may be from application-level validation, not database.",
            "rule_out": "Verify error contains actual database syntax/driver references.",
        })

    return explanations
