"""End-to-end API slice: project -> scope -> import -> hypothesis gate -> report."""
from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_full_slice_blocks_oos_and_gates_confirmation():
    p = client.post("/projects", json={"name": "juice"}).json()
    pid = p["id"]
    client.post(f"/projects/{pid}/scope-rules", json={"pattern": "http://localhost:3000/*", "rule_type": "allow"})

    # Out-of-scope import blocked.
    r = client.post(f"/projects/{pid}/import", json=[
        {"url": "http://evil.example/x", "method": "GET"},
        {"url": "http://localhost:3000/api/orders/123?x=1", "method": "GET",
         "request": "Cookie: sid=SECRET123", "response": "ok", "source": "burp"},
    ]).json()
    assert r == {"imported": 1, "blocked": 1}

    eps = client.get(f"/projects/{pid}/endpoints").json()
    assert len(eps) == 1 and eps[0]["path_template"] == "/api/orders/{id}"

    # Hypothesis on Tier-1 IDOR class (served by the API, no direct DB access).
    vcs = client.get("/vuln-classes").json()
    vcid = next(v["id"] for v in vcs if v["name"] == "IDOR/BOLA")

    h = client.post(f"/projects/{pid}/hypotheses", json={
        "endpoint_id": eps[0]["id"], "vuln_class_id": vcid,
        "title": "Possible IDOR on /api/orders/{id}", "category": "IDOR",
        "rationale": "need two-role comparison"}).json()
    hid = h["id"]

    # Illegal jump to confirmed rejected; needs-evidence ok.
    assert client.post(f"/hypotheses/{hid}/transition", json={"to": "confirmed"}).status_code in (400, 403)
    assert client.post(f"/hypotheses/{hid}/transition", json={"to": "needs-evidence"}).status_code == 200
    assert client.post(f"/hypotheses/{hid}/transition", json={"to": "testing"}).status_code == 200

    # Confirmation without full evidence + human review still blocked.
    client.post(f"/hypotheses/{hid}/evidence", params={"kind": "request-a", "artifact_ref": "GET /api/orders/1"})
    bad = client.post(f"/hypotheses/{hid}/transition", json={"to": "confirmed", "human_review": True})
    assert bad.status_code == 400

    rep = client.get(f"/hypotheses/{hid}/report").json()
    assert "MISSING" in rep["markdown"], "report must mark missing evidence, never invent"

    lst = client.get(f"/projects/{pid}/hypotheses").json()
    assert any(h["id"] == hid for h in lst)
    assert client.get(f"/projects/{pid}/hypotheses", params={"status": "testing"}).json(), \
        "status filter must return the testing hypothesis"
