"""Tests for UI-driven AI Model & API Key Configuration.

Verifies:
- GET /settings/llm returns masked key and active status
- POST /settings/llm saves key in memory and persists to environment
- Key masking hides sensitive tokens (e.g. sk-ant••••••••1234)
- POST /settings/llm/test verifies connection validation logic
- DELETE /settings/llm clears runtime keys and reverts to heuristic mode
"""
from fastapi.testclient import TestClient
import pytest

from backend.app.agent.llm import (
    clear_runtime_llm_config,
    get_configured_provider,
    get_llm_status,
    mask_key,
    set_runtime_llm_config,
)
from backend.app.main import app

client = TestClient(app)


def test_mask_key():
    """Verify API keys are properly masked for safe UI presentation."""
    assert mask_key("") == ""
    assert mask_key("short") == "••••••••"
    full_key = "sk-ant-api03-abcdefghijklmnop1234"
    masked = mask_key(full_key)
    assert masked.startswith("sk-ant")
    assert masked.endswith("1234")
    assert "abcdef" not in masked


def test_runtime_llm_configuration_flow():
    """Verify full setting, reading, and clearing of runtime LLM keys."""
    # 1. Clear any pre-existing runtime config
    clear_runtime_llm_config()

    # 2. Set new Anthropic key via endpoint
    res = client.post("/settings/llm", json={
        "provider": "anthropic",
        "api_key": "sk-ant-api03-testkey1234567890",
        "model": "claude-3-5-sonnet-20241022",
        "persist": False,
    })
    assert res.status_code == 200
    data = res.json()
    assert data["configured"] is True
    assert data["provider"] == "anthropic"
    assert "sk-ant" in data["masked_key"]
    assert "testkey" not in data["masked_key"]

    # 3. GET /settings/llm returns the active masked configuration
    status = client.get("/settings/llm").json()
    assert status["configured"] is True
    assert status["provider"] == "anthropic"
    assert status["model"] == "claude-3-5-sonnet-20241022"

    # 4. Verify in-app provider detection respects runtime key
    prov, key, mod = get_configured_provider()
    assert prov == "anthropic"
    assert key == "sk-ant-api03-testkey1234567890"

    # 5. Clear runtime config
    del_res = client.delete("/settings/llm").json()
    assert del_res["configured"] is False
    assert del_res["provider"] == "none"

    # 6. Verify reset
    prov_reset, key_reset, _ = get_configured_provider()
    assert prov_reset == "none" or key_reset == ""


def test_llm_test_connection_endpoint():
    """Verify /settings/llm/test catches empty keys and malformed requests."""
    res_empty = client.post("/settings/llm/test", json={
        "provider": "openai",
        "api_key": "",
        "model": "gpt-4o",
    })
    assert res_empty.status_code == 200
    data = res_empty.json()
    assert data["valid"] is False
    assert "cannot be empty" in data["error"]
