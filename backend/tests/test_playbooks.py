"""Hacker playbooks: every seeded class has scenarios/workflow/FP checks,
signal matching ranks sensibly, and test-plan carries the playbook."""
from fastapi.testclient import TestClient

from backend.app.db.seed import DEFAULTS
from backend.app.main import app
from backend.app.playbooks.registry import PLAYBOOKS, get_playbook, match_endpoint_to_classes

client = TestClient(app)


def test_every_seeded_class_has_playbook():
    names = [d["name"] for d in DEFAULTS]
    assert len(names) == 12
    for n in names:
        pb = get_playbook(n)
        assert pb is not None, f"missing playbook for {n}"
        assert pb.get("summary"), n
        assert len(pb.get("scenarios", [])) >= 1, n
        assert len(pb.get("workflow", [])) >= 2, n
        assert len(pb.get("fp_checks", [])) >= 2, n
        for sc in pb["scenarios"]:
            assert sc.get("steps"), n
            assert sc.get("safety"), n


def test_signal_matching_ranks_correct_class_first():
    m = match_endpoint_to_classes("GET", "/api/orders/{id}", ["id"])
    assert m and m[0][0] == "IDOR/BOLA"
    m2 = match_endpoint_to_classes("GET", "/search", ["q"])
    top2 = [n for n, _, _ in m2[:2]]
    assert "Reflected XSS" in top2
    m3 = match_endpoint_to_classes("POST", "/rest/user/login", ["username", "password"])
    top3 = [n for n, _, _ in m3[:3]]
    assert "Broken Authentication" in top3 or "SQL Injection (error-based)" in top3
    assert match_endpoint_to_classes("GET", "/healthz-xyz", ["zzz"]) == []


def test_every_playbook_has_verified_shape_references():
    from backend.app.playbooks.references import REFERENCES
    for n in [d["name"] for d in DEFAULTS]:
        assert n in REFERENCES, f"missing references for {n}"
        refs = REFERENCES[n]["references"]
        assert len(refs) >= 1, n
        for r in refs:
            assert r["label"] and r["url"].startswith("https://"), n
        wid = REFERENCES[n]["wstg_id"]
        if wid:
            assert wid.startswith("WSTG-v42-"), n
    # served through the API too (built-in + override paths)
    pb = client.get("/vuln-classes").json()
    assert pb
    one = client.get(f"/vuln-classes/{pb[0]['id']}/playbook").json()
    assert one.get("references"), one
    assert "wstg_id" in one


def test_vuln_playbook_endpoint():
    classes = client.get("/vuln-classes").json()
    assert len(classes) == 12
    assert all(c["has_playbook"] for c in classes)
    vid = classes[0]["id"]
    pb = client.get(f"/vuln-classes/{vid}/playbook").json()
    assert "scenarios" in pb and "fp_checks" in pb and "workflow" in pb
    assert client.get("/vuln-classes/99999/playbook").status_code == 404


def test_test_plan_carries_playbook():
    pid = client.post("/projects", json={"name": "plan-pb"}).json()["id"]
    client.post(f"/projects/{pid}/scope-rules",
               json={"pattern": "http://localhost:3000/*", "rule_type": "allow"})
    imp = client.post(f"/projects/{pid}/import", json=[{
        "url": "http://localhost:3000/api/orders/1", "method": "GET",
        "request": "GET /api/orders/1", "response": "{}", "status": 200}]).json()
    assert imp["imported"] == 1
    eps = client.get(f"/projects/{pid}/endpoints").json()
    assert eps
    plan = client.post(f"/projects/{pid}/test-plan",
                       json={"endpoint_id": eps[0]["id"]}).json()
    assert plan.get("playbook"), plan
    assert plan["playbook"].get("scenarios"), plan
    assert "execute nothing" in plan.get("safety", "")
