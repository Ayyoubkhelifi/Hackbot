"""Per-project settings: LLM override inherits global, keys stay masked, audit clean."""
from fastapi.testclient import TestClient

from backend.app.agent.llm import clear_runtime_llm_config, get_configured_provider
from backend.app.main import app

client = TestClient(app)


def _make_project(name="proj-settings"):
    r = client.post("/projects", json={"name": name})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def test_project_settings_default_inherits_global():
    clear_runtime_llm_config()
    pid = _make_project("inherit-global")
    res = client.get(f"/projects/{pid}/settings")
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["project_id"] == pid
    assert data["llm"]["use_global_llm"] is True
    assert "api_key" not in data["llm"]
    assert "llm_api_key" not in str(data)


def test_project_llm_override_and_fallback():
    clear_runtime_llm_config()
    pid = _make_project("override-fallback")

    # set override
    put = client.put(f"/projects/{pid}/settings/llm", json={
        "provider": "openai",
        "api_key": "sk-proj-testkey1234567890abcdef",
        "model": "gpt-4o-mini",
        "use_global_llm": False,
    })
    assert put.status_code == 200, put.text
    body = put.json()
    assert body["use_global_llm"] is False
    assert body["provider"] == "openai"
    assert "testkey" not in body["masked_key"]
    assert body["source"] == "project_override"

    # resolver prefers override over global
    prov, key, _ = get_configured_provider(project_id=pid)
    assert prov == "openai" and key == "sk-proj-testkey1234567890abcdef"

    # other project still sees global (none)
    pid2 = _make_project("other-no-override")
    prov2, key2, _ = get_configured_provider(project_id=pid2)
    assert key2 == "" or prov2 == "none"

    # audit logged without secret
    audit = client.get(f"/projects/{pid}/audit").json()
    actions = [a["action"] for a in audit]
    assert "settings.llm.update" in actions
    assert "testkey" not in str(audit)

    # revert to global
    delete = client.delete(f"/projects/{pid}/settings/llm")
    assert delete.status_code == 200
    assert delete.json()["use_global_llm"] is True
    prov3, key3, _ = get_configured_provider(project_id=pid)
    assert key3 == "" or prov3 == "none"


def test_project_llm_validation():
    pid = _make_project("validation")
    bad_provider = client.put(f"/projects/{pid}/settings/llm", json={
        "provider": "bogus", "api_key": "x", "use_global_llm": False,
    })
    assert bad_provider.status_code == 400
    missing_key = client.put(f"/projects/{pid}/settings/llm", json={
        "provider": "openai", "api_key": "", "use_global_llm": False,
    })
    assert missing_key.status_code == 400
    missing_project = client.get("/projects/999999/settings")
    assert missing_project.status_code == 404
