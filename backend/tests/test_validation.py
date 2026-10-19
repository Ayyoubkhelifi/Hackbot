"""Tests for Slice 5: Three-Tier Evidence & Deterministic Validation Engine.

Verifies:
- Differential replay data model and diff calculation
- Scope checking during differential replay
- Vulnerability indicators heuristic detection (IDOR, SQLi, XSS)
- Evidence checklist generation (present vs missing)
- Benign explanation screening
- Human verification gate and state transitions
"""
import pytest
from fastapi.testclient import TestClient

from backend.app.evidence.differential import (
    DiffResult,
    _detect_vulnerability_indicators,
    generate_evidence_checklist,
    screen_benign_explanations,
)
from backend.app.main import app

client = TestClient(app)


def test_diff_result_computation():
    """Verify DiffResult correctly computes line diff, similarity, and identity."""
    res_a = '{"user_id": 1, "name": "Alice"}'
    res_b = '{"user_id": 2, "name": "Bob"}'
    diff = DiffResult(
        role_a="owner",
        role_b="attacker",
        response_a=res_a,
        response_b=res_b,
        status_a=200,
        status_b=200,
        latency_a_ms=25,
        latency_b_ms=30,
    )
    assert not diff.identical
    assert diff.similarity < 1.0
    assert len(diff.diff_lines) > 0
    assert "response_owner" in diff.diff_text
    assert "response_attacker" in diff.diff_text

    # Identical responses
    diff_identical = DiffResult(
        role_a="owner", role_b="attacker",
        response_a=res_a, response_b=res_a,
        status_a=200, status_b=200,
        latency_a_ms=20, latency_b_ms=22,
    )
    assert diff_identical.identical
    assert diff_identical.similarity == 1.0


def test_vulnerability_indicators_detection():
    """Verify heuristic detection for IDOR, access control, SQLi, and XSS."""
    # 1. IDOR: identical response for both roles
    diff_idor = DiffResult("a", "b", '{"secret": "data"}', '{"secret": "data"}', 200, 200, 10, 10)
    ind_idor = _detect_vulnerability_indicators(diff_idor, None, None)
    assert any(i["type"] == "idor_suspected" for i in ind_idor)

    # 2. Access control working
    diff_blocked = DiffResult("a", "b", '{"secret": "data"}', 'Forbidden', 200, 403, 10, 10)
    ind_blocked = _detect_vulnerability_indicators(diff_blocked, None, None)
    assert any(i["type"] == "access_control_present" for i in ind_blocked)

    # 3. SQLi error in response B
    diff_sqli = DiffResult("a", "b", 'ok', 'Fatal error: SQL syntax error near line 1', 200, 500, 10, 10)
    ind_sqli = _detect_vulnerability_indicators(diff_sqli, None, None)
    assert any(i["type"] == "sqli_error_suspected" for i in ind_sqli)

    # 4. Reflected XSS in response B
    diff_xss = DiffResult("a", "b", 'search: test', 'search: <script>alert(1)</script>', 200, 200, 10, 10)
    ind_xss = _detect_vulnerability_indicators(diff_xss, None, None)
    assert any(i["type"] == "xss_reflected_suspected" for i in ind_xss)


def test_evidence_checklist_generation():
    """Verify evidence checklist tracks required and missing evidence kinds."""
    required = ["request", "response-diff", "repro-steps"]
    existing = ["request"]
    cl = generate_evidence_checklist("IDOR/BOLA", required, existing)
    assert cl["total_required"] == 3
    assert cl["total_present"] == 1
    assert not cl["complete"]
    assert "response-diff" in cl["missing"]
    assert "repro-steps" in cl["missing"]

    # When all evidence is present
    existing_all = ["request", "response-diff", "repro-steps", "extra-note"]
    cl_complete = generate_evidence_checklist("IDOR/BOLA", required, existing_all)
    assert cl_complete["complete"]
    assert len(cl_complete["missing"]) == 0


def test_screen_benign_explanations():
    """Verify screening identifies common benign explanations for differentials."""
    diff_data = {"similarity": 0.98, "status_a": 200, "status_b": 200}
    benign = screen_benign_explanations("IDOR/BOLA", diff_data)
    assert len(benign) >= 2
    explanations = [b["explanation"] for b in benign]
    assert "Public endpoint" in explanations or "Cached response" in explanations


def test_validation_endpoints_flow():
    """Integration test: Project -> Hypothesis -> Checklist -> Validation -> Human Verify."""
    # 1. Setup project
    p = client.post("/projects/setup", json={
        "name": "val-test-proj",
        "target_url": "http://localhost:3000",
        "out_of_scope_patterns": ["http://localhost:3000/admin/*"],
    }).json()
    pid = p["project"]["id"]
    client.post(f"/projects/{pid}/scope/confirm", json={"confirmed": True})

    # 2. Create hypothesis
    h = client.post(f"/projects/{pid}/hypotheses", json={
        "title": "BOLA test in Basket",
        "category": "IDOR/BOLA",
        "rationale": "Basket 1 accessible by any user",
    }).json()
    hid = h["id"]

    # 3. Get evidence checklist
    checklist_res = client.get(f"/hypotheses/{hid}/evidence-checklist")
    assert checklist_res.status_code == 200
    cl_data = checklist_res.json()
    assert cl_data["hypothesis_id"] == hid
    assert not cl_data["complete"]

    # 4. Trigger automated tier validation
    val_res = client.post(f"/hypotheses/{hid}/validate")
    assert val_res.status_code == 200
    v_data = val_res.json()
    assert "validation_guidance" in v_data
    assert "benign_explanations" in v_data

    # 5. Differential replay endpoint - out of scope check
    blocked_diff = client.post(f"/projects/{pid}/validate/differential", json={
        "url": "http://localhost:3000/admin/secret",
        "role_a_name": "owner",
        "role_b_name": "attacker",
    })
    assert blocked_diff.status_code == 400

    # 6. Human verification gate (reject)
    reject_res = client.post(f"/hypotheses/{hid}/human-verify", json={
        "verified": False,
        "reviewer_notes": "Not exploitable, returned 404 in lab",
    })
    assert reject_res.status_code == 200
    assert reject_res.json()["hypothesis_status"] == "rejected"
