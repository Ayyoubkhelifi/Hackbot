"""External-agent visibility: MCP bridge, thought channel, REST tagging."""
import asyncio

from fastapi.testclient import TestClient

from backend.app.agent.telemetry import event_bus
from backend.app.main import app
from backend.app.mcp.server import _safe
from backend.app.mcp.tools import TOOLS

client = TestClient(app)


def _pid(name="vis-test"):
    pid = client.post("/projects", json={"name": name}).json()["id"]
    client.post(f"/projects/{pid}/scope-rules",
               json={"pattern": "http://localhost:3000/*", "rule_type": "allow"})
    return pid


def _history(pid):
    return list(event_bus._history.get(pid, []))


def test_mcp_events_bridge_publishes_and_audits():
    pid = _pid("vis-bridge")
    before = len(_history(pid))
    r = client.post("/mcp/events", json={
        "project_id": pid, "type": "mcp_tool_call",
        "data": {"tool": "search_endpoints", "args": {"query": "api"}, "result": {"endpoints": 3}},
        "source": "opencode:sess-1",
    })
    assert r.status_code == 200
    evts = _history(pid)[before:]
    assert any(e["type"] == "mcp_tool_call" and e["data"].get("tool") == "search_endpoints" for e in evts)
    audit = client.get(f"/projects/{pid}/audit").json()
    assert any(a["action"] == "mcp.mcp_tool_call" and a["actor"] == "mcp-bridge" for a in audit)


def test_mcp_events_redact_and_cap():
    pid = _pid("vis-redact")
    big = "x" * 600
    r = client.post("/mcp/events", json={
        "project_id": pid, "type": "thought",
        "data": {"thought": "using key sk-ant-secret-VALUE here " + big, "agent": "opencode"},
    })
    assert r.status_code == 200
    audit = client.get(f"/projects/{pid}/audit").json()
    blob = str(audit)
    assert "sk-ant-secret-VALUE" not in blob
    assert len(big) * 2 > len(blob)  # capped, not stored raw


def test_mcp_events_hypothesis_anchor_and_validation():
    pid = _pid("vis-anchor")
    hid = client.post(f"/projects/{pid}/hypotheses", json={"title": "anchor hyp"}).json()["id"]
    r = client.post("/mcp/events", json={
        "hypothesis_id": hid, "type": "mcp_tool_call",
        "data": {"tool": "attach_evidence"},
    })
    assert r.status_code == 200
    assert any(e["type"] == "mcp_tool_call" for e in _history(pid))
    assert client.post("/mcp/events", json={"project_id": 999999, "data": {}}).status_code == 404
    assert client.post("/mcp/events", json={"project_id": pid, "type": "nope"}).status_code == 400


def test_mcp_activity_feed():
    pid = _pid("vis-activity")
    client.post("/mcp/events", json={"project_id": pid, "data": {"tool": "evaluate_scope"}})
    items = client.get(f"/mcp/activity?project_id={pid}").json()["items"]
    assert any(a["action"].startswith("mcp.") for a in items)


def test_rest_external_tagging():
    pid = _pid("vis-rest")
    before = len(_history(pid))
    r = client.post(f"/projects/{pid}/import",
                    json=[{"url": "http://localhost:3000/api/x", "method": "GET"}],
                    headers={"X-AI-Client": "opencode"})
    assert r.status_code == 200
    evts = _history(pid)[before:]
    assert any(e["type"] == "external_api" and e["data"].get("agent") == "opencode" for e in evts)
    audit = client.get(f"/projects/{pid}/audit").json()
    assert any(a["actor"] == "ext:opencode" for a in audit)
    # dashboard calls (no header) stay untagged
    r2 = client.post(f"/projects/{pid}/import",
                     json=[{"url": "http://localhost:3000/api/y", "method": "GET"}])
    assert r2.status_code == 200
    audit2 = client.get(f"/projects/{pid}/audit").json()
    assert any(a["actor"] == "import" for a in audit2)


def test_report_thought_registered():
    names = {t["name"] for t in TOOLS}
    assert "report_thought" in names and len(names) == 14


def test_safe_redacts_secrets():
    clean = _safe({"api_key": "sk-123", "query": "api", "nested": {"token": "abc"}})
    assert clean["api_key"] == "[REDACTED]"
    assert clean["query"] == "api"
    assert clean["nested"]["token"] == "[REDACTED]"
    assert _safe("y" * 900) == "y" * 500
