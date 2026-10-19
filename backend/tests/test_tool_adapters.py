"""Tests for Slice 4 security tool adapters: Burp Suite, OWASP ZAP, Nuclei, and safe HTTP replayer."""
import pytest
from fastapi.testclient import TestClient

from backend.app.integrations.burp import parse_burp_json, parse_burp_xml
from backend.app.integrations.nuclei import parse_nuclei_export
from backend.app.main import app

client = TestClient(app)


def test_burp_xml_and_json_parsing():
    xml_sample = """<items>
      <item>
        <url>http://localhost:3000/rest/basket/1</url>
        <method>GET</method>
        <status>200</status>
        <request>GET /rest/basket/1 HTTP/1.1\r\nHost: localhost:3000\r\n\r\n</request>
        <response>HTTP/1.1 200 OK\r\n\r\n{"id": 1}</response>
      </item>
    </items>"""
    items = parse_burp_xml(xml_sample)
    assert len(items) == 1
    assert items[0]["url"] == "http://localhost:3000/rest/basket/1"
    assert items[0]["method"] == "GET"
    assert items[0]["status"] == 200

    json_sample = [
        {"url": "http://localhost:3000/api/users", "method": "POST", "status": 201, "request": "body", "response": "ok"}
    ]
    items_json = parse_burp_json(json_sample)
    assert len(items_json) == 1
    assert items_json[0]["url"] == "http://localhost:3000/api/users"


def test_nuclei_export_parsing():
    jsonl_sample = """{"template-id": "cve-2023-1234", "info": {"name": "Test Vuln", "severity": "high"}, "matched-at": "http://localhost:3000/vulnerable", "request": "GET /vulnerable", "response": "vulnerable=true"}
{"template-id": "info-leak", "info": {"name": "Exposed Info", "severity": "low"}, "matched-at": "http://localhost:3000/.git/config"}"""
    items = parse_nuclei_export(jsonl_sample)
    assert len(items) == 2
    assert items[0]["template_id"] == "cve-2023-1234"
    assert items[0]["severity"] == "high"
    assert items[0]["url"] == "http://localhost:3000/vulnerable"


def test_tool_import_and_replay_endpoints():
    setup_res = client.post("/projects/setup", json={
        "name": "tools-test-proj",
        "target_url": "http://localhost:3000",
        "out_of_scope_patterns": ["http://localhost:3000/admin/*"]
    }).json()
    pid = setup_res["project"]["id"]
    client.post(f"/projects/{pid}/scope/confirm", json={"confirmed": True})

    # 1. Burp Import via endpoint
    burp_res = client.post(f"/projects/{pid}/tools/burp-import", json={
        "json_data": [
            {"url": "http://localhost:3000/in-scope", "method": "GET", "status": 200},
            {"url": "http://localhost:3000/admin/secret", "method": "GET", "status": 200}
        ]
    })
    assert burp_res.status_code == 200
    b_data = burp_res.json()
    assert b_data["imported"] == 1
    assert b_data["blocked"] == 1

    # 2. Nuclei Import via endpoint
    nuclei_res = client.post(f"/projects/{pid}/tools/nuclei-import", json={
        "raw_output": '{"template-id": "test-cve", "info": {"severity": "medium"}, "matched-at": "http://localhost:3000/test"}'
    })
    assert nuclei_res.status_code == 200
    assert nuclei_res.json()["imported"] == 1

    # 3. Safe Replay - out of scope blocked
    replay_blocked = client.post(f"/projects/{pid}/tools/replay", json={
        "url": "http://localhost:3000/admin/secret"
    })
    assert replay_blocked.status_code == 400

    # 4. Tools status endpoint
    status_res = client.get(f"/projects/{pid}/tools/status")
    assert status_res.status_code == 200
    assert len(status_res.json()["adapters"]) >= 4
