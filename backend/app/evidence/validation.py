"""Hypothesis lifecycle + tier-gated validation. Models can never self-confirm."""
from __future__ import annotations

import json

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "observed": {"hypothesis", "rejected"},
    "hypothesis": {"needs-evidence", "rejected"},
    "needs-evidence": {"testing", "inconclusive", "rejected"},
    "testing": {"confirmed", "rejected", "inconclusive"},
    "confirmed": {"report-drafted", "rejected"},
    "rejected": {"hypothesis"},
    "inconclusive": {"testing", "hypothesis"},
    "report-drafted": {"reviewed"},
    "reviewed": {"closed"},
    "closed": set(),
}

# Order for max_auto_status comparison.
_STATUS_RANK = {"observed": 0, "hypothesis": 1, "needs-evidence": 2, "testing": 3,
                "confirmed": 4, "rejected": 2, "inconclusive": 2,
                "report-drafted": 5, "reviewed": 6, "closed": 7}


def can_transition(frm: str, to: str) -> bool:
    return to in ALLOWED_TRANSITIONS.get(frm, set())


def tier_allows_auto(tier_max: str, target: str) -> bool:
    return _STATUS_RANK.get(target, 99) <= _STATUS_RANK.get(tier_max, -1)


def check_confirmation(evidence_kinds: list[str], required: list[str], human_review: bool) -> tuple[bool, list[str]]:
    """v1 rule: Confirmed needs ALL required evidence kinds + explicit human review."""
    missing = [r for r in required if r not in evidence_kinds]
    if missing:
        return False, missing
    if not human_review:
        return False, ["human-review"]
    return True, []


def required_for_tier(vuln_row_json: str) -> list[str]:
    try:
        return json.loads(vuln_row_json or "[]")
    except Exception:
        return []
