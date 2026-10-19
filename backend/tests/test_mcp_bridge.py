"""Tests for Slice 4 & 6: Rate Limiting, Integration Connections, and Universal MCP Bridge.

Verifies:
- Rate limiter sliding window and throttle mechanism
- IntegrationConnection CRUD endpoints
- MCP dynamic configuration generator for external AI clients
- MCP active connections registration and listing
"""
import asyncio
import pytest
from fastapi.testclient import TestClient

from backend.app.integrations.rate_limiter import RateLimiter
from backend.app.main import app
from backend.app.mcp.config_generator import generate_config, list_supported_clients

client = TestClient(app)


@pytest.mark.asyncio
async def test_rate_limiter_sliding_window():
    """Verify rate limiter permits requests up to limit and calculates wait."""
    limiter = RateLimiter(per_project_rps=3.0, global_rps=5.0)

    # 3 quick requests for project 1 should have 0 wait
    w1 = await limiter.acquire(project_id=1)
    w2 = await limiter.acquire(project_id=1)
    w3 = await limiter.acquire(project_id=1)
    assert w1 == 0.0
    assert w2 == 0.0
    assert w3 == 0.0

    # 4th request within 1s should have a wait time > 0
    w4 = await limiter.acquire(project_id=1)
    assert w4 > 0.0


def test_mcp_config_generator():
    """Verify config generator produces valid configurations for all supported clients."""
    clients = list_supported_clients()
    assert "claude" in clients
    assert "opencode" in clients
    assert "cursor" in clients
    assert "codex" in clients
    assert "windsurf" in clients
    assert "terminal" in clients

    for c in clients:
        cfg = generate_config(c, base_url="http://localhost:8000", project_dir="/workspace/hackbot")
        assert "error" not in cfg
        assert "client" in cfg
        assert len(cfg.get("instructions", [])) > 0

    # Unknown client
    err_cfg = generate_config("unknown-bot")
    assert "error" in err_cfg


def test_integration_connection_crud():
    """Verify IntegrationConnection CRUD endpoints (Slice 4 finish)."""
    # 1. Setup project
    p = client.post("/projects", json={"name": "conn-test-proj"}).json()
    pid = p["id"]

    # 2. Create connection
    c = client.post(f"/projects/{pid}/connections", json={
        "kind": "burp",
        "status": "connected",
        "settings_json": '{"port": 8080}',
    }).json()
    cid = c["id"]
    assert c["kind"] == "burp"
    assert c["status"] == "connected"

    # 3. List connections
    conns = client.get(f"/projects/{pid}/connections").json()
    assert len(conns) >= 1
    assert any(x["id"] == cid for x in conns)

    # 4. Update connection
    u = client.put(f"/projects/{pid}/connections/{cid}", json={
        "status": "disconnected",
        "settings_json": '{"port": 9090}',
    }).json()
    assert u["status"] == "disconnected"
    assert "9090" in u["settings_json"]

    # 5. Delete connection
    d = client.delete(f"/projects/{pid}/connections/{cid}").json()
    assert d["ok"] is True
    assert d["deleted"] == cid


def test_mcp_endpoints():
    """Verify MCP REST routes: /mcp/config/{client}, /mcp/clients, /mcp/connections."""
    # 1. Clients list
    cls = client.get("/mcp/clients").json()
    assert "clients" in cls
    assert "claude" in cls["clients"]

    # 2. Config endpoint
    cfg = client.get("/mcp/config/claude").json()
    assert cfg["client"] == "Claude Code"
    assert "mcpServers" in cfg["config_json"]

    # 3. Register MCP connection
    p = client.post("/projects", json={"name": "mcp-session-test"}).json()
    pid = p["id"]

    conn_res = client.post(f"/mcp/connections?pid={pid}&client_name=ClaudeCode").json()
    assert conn_res["kind"] == "mcp-client"

    # 4. List MCP connections
    all_conns = client.get("/mcp/connections").json()
    assert any(x["id"] == conn_res["id"] for x in all_conns)
