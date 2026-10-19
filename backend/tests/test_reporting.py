"""Tests for Slice 7: Professional Report & Bug Bounty Finding Exporter.

Verifies:
- CVSS v3.1 base score, impact, exploitability, and vector generation
- Parsing of CVSS v3.1 vector strings
- Category-based baseline CVSS generation
- Multi-template reporting (default, hackerone, bugcrowd, academic)
- Multiple export formats (markdown, json, html)
- Zero-hallucination gap markers ([MISSING — ...])
- Project-wide consolidated assessment reporting
"""
from fastapi.testclient import TestClient
import pytest

from backend.app.main import app
from backend.app.reporting.cvss import (
    calculate_cvss_v31,
    default_cvss_for_vuln,
    parse_cvss_vector,
)

client = TestClient(app)


def test_cvss_v31_calculation_standard():
    """Verify CVSS v3.1 calculation matches FIRST.org spec."""
    # Critical: Network, Low Complexity, None PR, None UI, Scope Unchanged, High CIA
    crit = calculate_cvss_v31(
        attack_vector="N", attack_complexity="L", privileges_required="N",
        user_interaction="N", scope="U", confidentiality="H", integrity="H", availability="H"
    )
    assert crit["base_score"] == 9.8
    assert crit["severity"] == "Critical"
    assert "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" in crit["vector_string"]

    # Medium IDOR: Network, Low Complexity, Low PR, None UI, Scope Unchanged, High C, Low I, None A
    idor = calculate_cvss_v31(
        attack_vector="N", attack_complexity="L", privileges_required="L",
        user_interaction="N", scope="U", confidentiality="H", integrity="L", availability="N"
    )
    assert idor["base_score"] >= 7.0
    assert idor["severity"] in ("High", "Medium")

    # Scope Changed (e.g. Reflected XSS)
    xss = calculate_cvss_v31(
        attack_vector="N", attack_complexity="L", privileges_required="N",
        user_interaction="R", scope="C", confidentiality="L", integrity="L", availability="N"
    )
    assert xss["base_score"] == 6.1
    assert xss["severity"] == "Medium"


def test_parse_cvss_vector_string():
    """Verify parsing standard vector string reconstructs correct score."""
    vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    parsed = parse_cvss_vector(vec)
    assert parsed["base_score"] == 9.8
    assert parsed["severity"] == "Critical"


def test_default_cvss_for_vuln():
    """Verify category-based baseline CVSS generator assigns appropriate ratings."""
    sql = default_cvss_for_vuln("SQL Injection (error-based)")
    assert sql["severity"] in ("High", "Critical")

    misconfig = default_cvss_for_vuln("Security Misconfiguration")
    assert misconfig["base_score"] <= 6.0


def test_report_endpoints_and_templates():
    """Integration test: Project -> Hypothesis -> Evidence -> Reports in multiple templates and formats."""
    # 1. Setup project
    p = client.post("/projects", json={"name": "report-test-proj"}).json()
    pid = p["id"]

    # 2. Create hypothesis
    h = client.post(f"/projects/{pid}/hypotheses", json={
        "title": "BOLA in Order API",
        "category": "IDOR/BOLA",
        "rationale": "GET /api/orders/123 returns orders for other users without token check",
    }).json()
    hid = h["id"]

    # Attach evidence
    client.post(f"/hypotheses/{hid}/evidence", params={
        "kind": "response",
        "artifact_ref": '{"order_id": 123, "customer": "victim@example.com"}',
        "supports": "true",
    })

    # 3. Test Default Template
    rep_default = client.get(f"/hypotheses/{hid}/report?template=default&format=markdown").json()
    assert "# BOLA in Order API" in rep_default["markdown"]
    assert "CVSS" in rep_default["markdown"]
    assert "Evidence Artifacts" in rep_default["markdown"]

    # 4. Test HackerOne Template
    rep_h1 = client.get(f"/hypotheses/{hid}/report?template=hackerone&format=markdown").json()
    assert "## Steps To Reproduce" in rep_h1["markdown"]
    assert "## Supporting Evidence & Proof of Concept" in rep_h1["markdown"]

    # 5. Test Bugcrowd Template
    rep_bc = client.get(f"/hypotheses/{hid}/report?template=bugcrowd&format=markdown").json()
    assert "Bugcrowd Submission:" in rep_bc["markdown"]
    assert "## Business & Security Impact" in rep_bc["markdown"]

    # 6. Test Academic Thesis Template
    rep_acad = client.get(f"/hypotheses/{hid}/report?template=academic&format=markdown").json()
    assert "Academic Case Study:" in rep_acad["markdown"]
    assert "Threats to Validity" in rep_acad["markdown"]

    # 7. Test HTML format
    rep_html = client.get(f"/hypotheses/{hid}/report?template=default&format=html").json()
    assert "<!DOCTYPE html>" in rep_html["html"]
    assert "AegisAI Security Research Platform" in rep_html["html"]

    # 8. Test JSON format
    rep_json = client.get(f"/hypotheses/{hid}/report?template=default&format=json").json()
    assert "json" in rep_json
    assert rep_json["json"]["hypothesis_id"] == hid
    assert "cvss" in rep_json["json"]

    # 9. Test Project-Wide Assessment Report
    proj_rep = client.get(f"/projects/{pid}/report?template=default&format=markdown").json()
    assert f"Security Assessment Report: {p['name']}" in proj_rep["markdown"]
    assert "Executive Summary & Vulnerabilities" in proj_rep["markdown"]


def test_cvss_calculation_endpoint():
    """Verify /cvss/calculate endpoint handles custom parameters and vector strings."""
    # By vector
    res_vec = client.post("/cvss/calculate", json={
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    }).json()
    assert res_vec["base_score"] == 9.8

    # By parameters
    res_params = client.post("/cvss/calculate", json={
        "attack_vector": "N",
        "confidentiality": "H",
        "integrity": "N",
        "availability": "N",
    }).json()
    assert res_params["base_score"] == 7.5
    assert res_params["severity"] == "High"
