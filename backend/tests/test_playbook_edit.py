"""Editable playbooks: PUT override wins everywhere, DELETE resets to default."""
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.playbooks.registry import match_effective, resolve_playbook

client = TestClient(app)

CUSTOM = {
    "summary": "Custom edited summary for tests.",
    "signals": {"paths": ["zzz-custom-path"], "params": ["zzzparam"], "methods": ["GET"]},
    "scenarios": [{"id": "custom-1", "title": "Custom scenario", "steps": ["Do custom step"],
                   "payload_family": "custom", "safety": "Tier A.", "evidence": ["observation"]}],
    "workflow": ["custom step one", "custom step two"],
    "fp_checks": ["custom fp one", "custom fp two"],
    "approval": "Tier A for tests.",
}


def _vuln_id(name="IDOR/BOLA"):
    classes = client.get("/vuln-classes").json()
    return next(c["id"] for c in classes if c["name"] == name)


def test_playbook_edit_reset_roundtrip():
    vid = _vuln_id()
    # default first
    default = client.get(f"/vuln-classes/{vid}/playbook").json()
    assert default["customized"] is False
    assert default["summary"] != CUSTOM["summary"]

    # save override
    put = client.put(f"/vuln-classes/{vid}/playbook", json=CUSTOM)
    assert put.status_code == 200, put.text
    assert put.json()["customized"] is True
    assert put.json()["summary"] == CUSTOM["summary"]

    # effective resolution sees the override (no session -> own connection)
    assert resolve_playbook("IDOR/BOLA")["summary"] == CUSTOM["summary"]
    ranked = match_effective("GET", "/zzz-custom-path/1", ["zzzparam"])
    assert ranked and ranked[0][0] == "IDOR/BOLA"

    # audit logged
    from backend.app.db.session import get_db_session
    with get_db_session() as s:
        from sqlmodel import select
        from backend.app.db.models import AuditEvent
        acts = [a.action for a in s.exec(select(AuditEvent)).all()]
    assert "playbook.update" in acts

    # reset to default
    reset = client.delete(f"/vuln-classes/{vid}/playbook")
    assert reset.status_code == 200
    assert reset.json()["customized"] is False
    assert resolve_playbook("IDOR/BOLA")["summary"] == default["summary"]


def test_playbook_validation():
    vid = _vuln_id("SSRF")
    assert client.put(f"/vuln-classes/{vid}/playbook", json={**CUSTOM, "summary": ""}).status_code == 400
    assert client.put(f"/vuln-classes/{vid}/playbook", json={**CUSTOM, "scenarios": []}).status_code == 400
    assert client.put(f"/vuln-classes/{vid}/playbook", json={**CUSTOM, "workflow": []}).status_code == 400
    assert client.put(f"/vuln-classes/{vid}/playbook",
                      json={**CUSTOM, "signals": {"paths": [], "params": [], "methods": ["BREW"]}}).status_code == 400
    assert client.put("/vuln-classes/99999/playbook", json=CUSTOM).status_code == 404
    assert client.delete("/vuln-classes/99999/playbook").status_code == 404
