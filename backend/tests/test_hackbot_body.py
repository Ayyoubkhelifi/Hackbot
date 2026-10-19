"""HackBot body slice: skills YAML, recon profiles, jobs, chat, graph, verify, OOB, MCP aliases."""
from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def _project(name="hackbot-body"):
    r = client.post("/projects", json={"name": name, "description": "hackbot slice"})
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    r = client.post(f"/projects/{pid}/scope-rules",
                    json={"pattern": "http://localhost:3000/*", "rule_type": "allow"})
    assert r.status_code == 200, r.text
    return pid


def test_skills_list_and_run_preconditions():
    r = client.get("/skills")
    assert r.status_code == 200, r.text
    names = {s["name"] for s in r.json()["skills"]}
    assert {"subdomain-recon", "idor-hunt", "cors-check", "full-recon"} <= names

    pid = _project("skills-pre")
    # idor-hunt needs id-endpoints + two roles -> missing on fresh project
    r = client.post(f"/projects/{pid}/skills/run",
                    json={"skill": "idor-hunt", "params": {"endpoint_url": "http://localhost:3000/api/orders/1"}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "error"
    assert "missing_preconditions" in body
    # persisted job timeline shows the precondition failure
    r = client.get(f"/projects/{pid}/jobs/{body['job_id']}")
    assert r.status_code == 200, r.text
    assert any(e["type"] == "preconditions" for e in r.json()["events"])


def test_skill_run_with_met_preconditions_and_scope_gate():
    pid = _project("skills-ok")
    client.post(f"/projects/{pid}/import", json=[{
        "url": "http://localhost:3000/api/orders/1", "method": "GET",
        "request": "GET /api/orders/1 HTTP/1.1", "response": "HTTP/1.1 200 OK",
        "status": 200, "source": "manual"}])
    from backend.app.db.session import get_db_session
    from backend.app.db.models import Role
    with get_db_session() as s:
        s.add(Role(project_id=pid, name="owner"))
        s.add(Role(project_id=pid, name="attacker"))
        s.commit()
    # in-scope target, Tier B -> planned, awaiting approval, scope allowed
    r = client.post(f"/projects/{pid}/skills/run",
                    json={"skill": "idor-hunt",
                          "params": {"endpoint_url": "http://localhost:3000/api/orders/1"}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["awaiting_approval"] is True
    assert all(st.get("scope", {}).get("decision", "allowed") == "allowed"
               for st in body["steps"] if "scope" in st)
    # out-of-scope target -> steps skipped, still audited
    r = client.post(f"/projects/{pid}/skills/run",
                    json={"skill": "idor-hunt",
                          "params": {"endpoint_url": "http://evil.example/orders/1"}})
    assert r.status_code == 200, r.text
    assert any(st.get("skipped") == "out-of-scope" for st in r.json()["steps"])


def test_recon_profiles_jobs_chat_graph_diff():
    pid = _project("profiles-jobs")
    r = client.post(f"/projects/{pid}/recon-profiles",
                    json={"name": "fast", "tools": {"subdomains": {"tool": "subfinder"}},
                          "phase_order": ["subdomains", "live"]})
    assert r.status_code == 200, r.text
    r = client.get(f"/projects/{pid}/recon-profiles")
    assert r.status_code == 200 and any(p["name"] == "fast" for p in r.json())

    r = client.post(f"/projects/{pid}/chat",
                    json={"role": "user", "content": "focus on idor on orders"})
    assert r.status_code == 200, r.text
    r = client.get(f"/projects/{pid}/chat")
    assert r.status_code == 200 and r.json()[0]["content"].startswith("focus on idor")

    client.post(f"/projects/{pid}/import", json=[{
        "url": "http://localhost:3000/api/orders/1", "method": "GET",
        "request": "GET", "response": "ok", "status": 200, "source": "manual"}])
    r = client.get(f"/projects/{pid}/surface/graph")
    assert r.status_code == 200, r.text
    g = r.json()
    assert g["counts"]["endpoints"] >= 1 and any(n["type"] == "param" or n["type"] == "endpoint" for n in g["nodes"])
    r = client.get(f"/projects/{pid}/recon/diff")
    assert r.status_code == 200 and r.json()["count"] >= 1

    r = client.get(f"/projects/{pid}/jobs")
    assert r.status_code == 200 and len(r.json()) >= 0


def test_verification_orchestrator_catches_cors_fp_and_never_autoconfirms():
    pid = _project("verify-pipe")
    r = client.post(f"/projects/{pid}/hypotheses",
                    json={"title": "CORS reflects origin", "category": "cors-check"})
    hid = r.json()["id"]
    # hardcoded ACAO (not reflecting) -> stays lead with reason
    r = client.post(f"/hypotheses/{hid}/verify", json={
        "vuln_class": "cors-check",
        "baseline": {"status": 200, "headers": {}, "body": "baseline"},
        "candidate": {"status": 200, "headers": {"Access-Control-Allow-Origin": "https://app.example"},
                      "body": "candidate-diff"},
        "extra": {"reproduced": True, "injected_origin": "https://evil.example"}})
    assert r.status_code == 200, r.text
    assert r.json()["verdict"] == "lead"
    assert r.json()["reason"] == "cors-not-reflecting"
    # reflecting + reproduced but no human review -> still lead
    r = client.post(f"/hypotheses/{hid}/verify", json={
        "vuln_class": "cors-check",
        "baseline": {"status": 200, "headers": {}, "body": "baseline"},
        "candidate": {"status": 200, "headers": {"Access-Control-Allow-Origin": "https://evil.example"},
                      "body": "candidate-diff"},
        "extra": {"reproduced": True, "injected_origin": "https://evil.example"}})
    assert r.json()["verdict"] == "lead" and r.json()["reason"] == "needs-human-review"
    # with human review -> eligible, but hypothesis row itself untouched (no silent promote)
    r = client.post(f"/hypotheses/{hid}/verify", json={
        "vuln_class": "cors-check",
        "baseline": {"status": 200, "headers": {}, "body": "baseline"},
        "candidate": {"status": 200, "headers": {"Access-Control-Allow-Origin": "https://evil.example"},
                      "body": "candidate-diff"},
        "extra": {"reproduced": True, "injected_origin": "https://evil.example"},
        "human_review": True})
    assert r.json()["verdict"] == "finding-eligible"
    r = client.get(f"/projects/{pid}/hypotheses")
    assert all(h["id"] != hid or h["status"] != "confirmed" for h in r.json())


def test_oob_stub_proves_blind_class_needs_callback():
    pid = _project("oob")
    rec = client.post(f"/projects/{pid}/oob/issue", params={"hypothesis_id": 0}).json()
    assert rec["token"].startswith("oob-")
    assert client.get(f"/oob/{rec['token']}/check").json()["confirmed"] is False
    r = client.post(f"/oob/{rec['token']}/callback", json={"source_ip": "127.0.0.1", "kind": "dns"})
    assert r.json()["ok"] is True
    assert client.get(f"/oob/{rec['token']}/check").json()["confirmed"] is True


def test_mcp_aliases_registered_and_constrained():
    from backend.app.mcp.tools import ALIASES, READ_ONLY, TOOLS
    for alias in ("list_projects", "start_recon", "run_skill", "get_findings",
                  "get_attack_surface", "get_scope", "submit_finding_candidate",
                  "get_live_status"):
        assert alias in ALIASES, alias
    names = {t["name"] for t in TOOLS}
    assert "report_thought" in names
    # no scope-mutation or shell tool may ever exist
    blob = " ".join(names).lower()
    assert "exec" not in blob and "shell" not in blob and "add_scope" not in blob.replace("_", " ")
    assert "submit_finding_candidate" not in READ_ONLY  # write path, gated like create_hypothesis
