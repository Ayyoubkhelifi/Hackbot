"""Redaction + lifecycle + ranking tests."""
from backend.app.evidence import redaction as R
from backend.app.evidence import validation as V
from backend.app.prioritization.ranking import score_priority


def test_redaction_covers_auth_cookie_and_keys():
    raw = "Authorization: Bearer abc123\nCookie: sessionid=xyz\n{\"api_key\": \"K\", \"password\": \"P\"}"
    red, ops = R.redact_text(raw)
    assert "abc123" not in red and "xyz" not in red
    assert ops, "should record redaction ops"
    assert "[REDACTED]" in red


def test_redact_dict_sensitive_keys():
    out, ops = R.redact_dict({"Authorization": "Bearer zzz", "name": "bob"})
    assert out["Authorization"] == "[REDACTED]"
    assert out["name"] == "bob"
    assert ops


def test_lifecycle_legal_and_illegal():
    assert V.can_transition("hypothesis", "needs-evidence")
    assert not V.can_transition("observed", "confirmed")
    # Tier 2 cap blocks auto-confirm without human review.
    assert not V.tier_allows_auto("needs-evidence", "confirmed")
    assert V.tier_allows_auto("testing", "testing")


def test_confirmation_requires_evidence_and_human():
    ok, missing = V.check_confirmation(["request"], ["request", "response-diff"], True)
    assert not ok and "response-diff" in missing
    ok2, _ = V.check_confirmation(["request", "response-diff"], ["request", "response-diff"], False)
    assert not ok2
    ok3, _ = V.check_confirmation(["request", "response-diff"], ["request", "response-diff"], True)
    assert ok3


def test_ranking_orders_by_duplication():
    fresh, _ = score_priority(relevance=2, evidence_gap=2, impact_potential=2, novelty=1)
    duped, _ = score_priority(relevance=2, evidence_gap=2, impact_potential=2, novelty=0,
                              duplication_penalty=3)
    assert fresh > duped
