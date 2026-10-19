"""Asset management: ports, params, auto-priority, attention anti-forget list."""
from fastapi.testclient import TestClient

from backend.app.assets.intel import (
    display_host, effective_priority, extract_query_params, suggest_priority,
)
from backend.app.main import app

client = TestClient(app)


def _pid(name="assets-test"):
    pid = client.post("/projects", json={"name": name}).json()["id"]
    client.post(f"/projects/{pid}/scope-rules",
               json={"pattern": "http://localhost:3000/*", "rule_type": "allow"})
    return pid


def test_priority_rules():
    assert suggest_priority("POST", "/rest/user/login", ["username"]) == "critical"
    assert suggest_priority("GET", "/api/orders/{id}", ["id"]) == "high"
    assert suggest_priority("DELETE", "/api/users/1", []) == "high"
    assert suggest_priority("GET", "/static/app.js", []) == "low"
    assert suggest_priority("GET", "/search", ["q"]) == "high"
    assert suggest_priority("GET", "/about", []) == "normal"
    assert effective_priority("low", "POST", "/rest/user/login", []) == "low"  # override wins
    assert effective_priority("", "POST", "/rest/user/login", []) == "critical"  # auto
    assert display_host("h", 0, "http") == "h"
    assert display_host("h", 8080, "http") == "h:8080"
    assert display_host("h", 443, "https") == "h"
    assert extract_query_params("http://x/s?q=a&q=b&z=") == [("q", "query"), ("z", "query")]


def test_ingest_ports_params_priority():
    pid = _pid("assets-ingest")
    res = client.post(f"/projects/{pid}/import", json=[
        {"url": "http://localhost:3000/rest/user/login", "method": "POST", "status": 200},
        {"url": "http://localhost:3000/search?q=apple&cat=1", "method": "GET", "status": 200},
        {"url": "http://localhost:8888/api/ping", "method": "GET", "status": 200},
    ])
    # :8888 is out of scope (allow is :3000) — blocked, not merged
    assert res.json() == {"imported": 2, "blocked": 1}

    assets = client.get(f"/projects/{pid}/assets").json()
    assert len(assets) == 1
    assert assets[0]["display"] == "localhost:3000"  # explicit non-default port shown
    assert assets[0]["port"] == 3000
    assert assets[0]["by_priority"].get("critical") == 1

    params = client.get(f"/projects/{pid}/parameters").json()
    assert {p["name"] for p in params} == {"q", "cat"}
    assert all(p["tested"] is False for p in params)

    eps = client.get(f"/projects/{pid}/endpoints").json()
    by_path = {e["pattern"]: e for e in eps}
    assert by_path["/rest/user/login"]["priority"] == "critical"
    assert by_path["/rest/user/login"]["observed_count"] == 1
    assert by_path["/rest/user/login"]["status_codes"] == [200]
    assert by_path["/search"]["params"] == ["q", "cat"]
    # priority-sorted: critical first
    assert eps[0]["priority"] == "critical"

    # priority filter
    crit = client.get(f"/projects/{pid}/endpoints?priority=critical").json()
    assert len(crit) == 1 and crit[0]["pattern"] == "/rest/user/login"


def test_attention_and_override():
    pid = _pid("assets-attention")
    client.post(f"/projects/{pid}/import", json=[
        {"url": "http://localhost:3000/rest/user/login", "method": "POST", "status": 200},
        {"url": "http://localhost:3000/about", "method": "GET", "status": 200},
    ])
    att = client.get(f"/projects/{pid}/attention").json()["items"]
    assert att and att[0]["kind"] == "uncovered_endpoint"
    assert "login" in att[0]["title"]

    # filing a hypothesis clears it from attention
    eps = client.get(f"/projects/{pid}/endpoints").json()
    login = next(e for e in eps if e["pattern"] == "/rest/user/login")
    client.post(f"/projects/{pid}/hypotheses",
               json={"title": "auth test", "endpoint_id": login["id"]})
    att2 = client.get(f"/projects/{pid}/attention").json()["items"]
    assert not [a for a in att2 if a.get("endpoint_id") == login["id"]]

    # operator override + audit
    eid = next(e for e in eps if e["pattern"] == "/about")["id"]
    put = client.put(f"/projects/{pid}/endpoints/{eid}/priority", json={"priority": "high"})
    assert put.status_code == 200
    assert put.json()["priority"] == "high" and put.json()["priority_override"] is True
    assert client.put(f"/projects/{pid}/endpoints/{eid}/priority", json={"priority": "bogus"}).status_code == 400
    audit = client.get(f"/projects/{pid}/audit").json()
    assert any(a["action"] == "endpoint.priority" for a in audit)

    # context carries coverage + attention for the LLM (existing MCP tool)
    ctx = client.get(f"/projects/{pid}/context").json()
    assert ctx["coverage"]["endpoints"] == 2
    assert ctx["coverage"]["with_hypothesis"] == 1
    assert isinstance(ctx["attention"], list)
