"""Tests for project setup wizard and embedded agent orchestrator."""
import pytest
from fastapi.testclient import TestClient

from backend.app.agent.telemetry import event_bus
from backend.app.main import app


client = TestClient(app)


def test_project_setup_wizard():
    res = client.post("/projects/setup", json={
        "name": "wizard-test",
        "target_url": "http://localhost:3000",
        "out_of_scope_patterns": ["*/logout", "http://localhost:3000/admin/*"],
        "focus_vuln_ids": [1, 2],
        "enabled_tools": ["httpx", "burp_mcp"],
        "notes": "Testing wizard setup"
    })
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["project"]["name"] == "wizard-test"
    assert data["target_url"] == "http://localhost:3000"
    assert data["allow_pattern"] == "http://localhost:3000/*"
    assert data["out_of_scope_count"] == 2
    assert data["focus_vuln_ids"] == [1, 2]

    pid = data["project"]["id"]

    # Auto-parsed scope starts UNCONFIRMED — human must confirm before active work
    assert data["project"]["scope_confirmed"] is False
    st = client.get(f"/projects/{pid}/scope/status").json()
    assert st["scope_confirmed"] is False
    assert client.post(f"/projects/{pid}/agent/launch", json={"max_steps": 1}).status_code == 403
    c = client.post(f"/projects/{pid}/scope/confirm", json={"confirmed": True})
    assert c.status_code == 200, c.text

    # Verify scope rules were persisted
    rules_res = client.get(f"/projects/{pid}/scope-rules")
    assert rules_res.status_code == 200
    rules = rules_res.json()
    assert any(r["pattern"] == "http://localhost:3000/*" and r["rule_type"] == "allow" for r in rules)
    assert any(r["pattern"] == "*/logout" and r["rule_type"] == "exclude" for r in rules)

    # Verify scope check reflects the setup
    chk_allow = client.get(f"/projects/{pid}/scope-check?url=http://localhost:3000/api/orders").json()
    assert chk_allow["decision"] == "allowed"

    chk_block = client.get(f"/projects/{pid}/scope-check?url=http://localhost:3000/admin/dashboard").json()
    assert chk_block["decision"] == "blocked"


def test_agent_launch_and_status():
    # Setup project first
    setup_res = client.post("/projects/setup", json={
        "name": "agent-run-test",
        "target_url": "http://localhost:3000",
        "focus_vuln_ids": [1],
    }).json()
    pid = setup_res["project"]["id"]
    client.post(f"/projects/{pid}/scope/confirm", json={"confirmed": True})

    # Launch agent
    launch_res = client.post(f"/projects/{pid}/agent/launch", json={
        "focus_vuln_ids": [1],
        "enabled_tools": ["httpx"],
        "max_steps": 5,
    })
    assert launch_res.status_code == 200, launch_res.text
    launch_data = launch_res.json()
    assert "run_id" in launch_data
    assert launch_data["project_id"] == pid

    # Check status
    status_res = client.get(f"/projects/{pid}/agent/status")
    assert status_res.status_code == 200
    st_data = status_res.json()
    assert st_data["project_id"] == pid
    assert st_data["status"] in ("idle", "recon", "analyzing", "testing", "waiting_approval", "completed", "starting", "stopped")


def test_agent_control_pause_resume_stop():
    setup_res = client.post("/projects/setup", json={
        "name": "control-test",
        "target_url": "http://localhost:3000",
    }).json()
    pid = setup_res["project"]["id"]
    client.post(f"/projects/{pid}/scope/confirm", json={"confirmed": True})

    client.post(f"/projects/{pid}/agent/launch", json={"max_steps": 5})

    # Pause
    pause_res = client.post(f"/projects/{pid}/agent/control", json={"action": "pause"})
    assert pause_res.status_code == 200
    assert pause_res.json()["status"] == "paused"

    # Resume
    resume_res = client.post(f"/projects/{pid}/agent/control", json={"action": "resume"})
    assert resume_res.status_code == 200
    assert resume_res.json()["status"] == "running"

    # Stop
    stop_res = client.post(f"/projects/{pid}/agent/control", json={"action": "stop"})
    assert stop_res.status_code == 200
    assert stop_res.json()["status"] == "stopped"


@pytest.mark.asyncio
async def test_event_bus_telemetry():
    pid = 999
    event_bus.clear(pid)

    await event_bus.publish(pid, "thought", {"thought": "Testing telemetry bus"})
    history = event_bus.get_history(pid)
    assert len(history) == 1
    assert history[0]["type"] == "thought"
    assert history[0]["data"]["thought"] == "Testing telemetry bus"
