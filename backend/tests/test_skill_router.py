"""Skill-router quality gates: distinctive triggers, compact card, typed edges,
HUNT.md sync, revision bumps. These are what keep routing accurate as the
library grows (SkillSight: shared boilerplate biases selection)."""
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.playbooks.registry import (
    EDGES, FAMILIES, PLAYBOOKS, bump_playbook_revision, playbook_revision,
    router_card, suggested_next_for,
)

client = TestClient(app)
REPO = Path(__file__).resolve().parents[2]

_STOP = {"the", "a", "an", "to", "of", "and", "or", "in", "on", "with", "for",
        "as", "is", "are", "it", "its", "by", "only", "then", "plus"}


def _toks(t: str) -> set[str]:
    return {w.strip(".,()/:-").lower() for w in t.split()} - _STOP - {""}


def test_skill_router_triggers_distinctive():
    names = list(PLAYBOOKS)
    assert len(names) == 12
    for n in names:
        t = PLAYBOOKS[n].get("trigger", "")
        assert t, f"missing trigger for {n}"
        assert len(t) <= 160, f"trigger too long for {n}"
        assert PLAYBOOKS[n].get("family") in FAMILIES, f"bad family for {n}"
    # pairwise Jaccard similarity stays low — no shared-boilerplate bias
    worst = 0.0
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = _toks(PLAYBOOKS[names[i]]["trigger"]), _toks(PLAYBOOKS[names[j]]["trigger"])
            sim = len(a & b) / max(1, len(a | b))
            worst = max(worst, sim)
            assert sim < 0.55, f"triggers too similar: {names[i]} vs {names[j]} ({sim:.2f})"
    assert worst > 0.0  # sanity: the check actually compared something


def test_skill_router_card_compact_and_complete():
    card = router_card()
    assert len(card) == 12
    for row in card:
        assert set(row) == {"name", "family", "trigger", "wstg_id"}, row
        assert row["trigger"]
    text = "\n".join(r["name"] + r["trigger"] for r in card)
    assert len(text) < 4800  # ~1200 tokens max for the always-loaded layer


def test_skill_router_edges_typed_and_resolvable():
    assert EDGES
    for src, rel, tgt, reason in EDGES:
        assert rel in ("requires", "builds-on", "alternative-to"), rel
        assert src in PLAYBOOKS and tgt in PLAYBOOKS, (src, tgt)
        assert reason, (src, tgt)
    nxt = suggested_next_for("Stored XSS")
    assert any(s["vuln_class"] == "Reflected XSS" and s["relation"] == "builds-on" for s in nxt)
    # symmetric triage fork both ways
    assert any(s["vuln_class"] == "SSRF" for s in suggested_next_for("Open Redirect"))
    assert any(s["vuln_class"] == "Open Redirect" for s in suggested_next_for("SSRF"))


def test_skill_router_hunt_in_sync():
    hunt = (REPO / "HUNT.md").read_text(encoding="utf-8")
    for n in PLAYBOOKS:
        assert n in hunt, f"HUNT.md router table missing {n}"


def test_skill_router_revision_bumps_and_served():
    vid = next(c["id"] for c in client.get("/vuln-classes").json() if c["name"] == "CSRF")
    base = {
        "summary": "Router rev test.",
        "signals": {"paths": ["csrf"], "params": [], "methods": ["POST"]},
        "scenarios": [{"id": "r1", "title": "T", "steps": ["s"], "payload_family": "p", "safety": "safe", "evidence": ["observation"]}],
        "workflow": ["w1", "w2"], "fp_checks": ["f1", "f2"], "approval": "Tier B.",
        "trigger": "Custom router trigger mentioning csrf tokens.",
        "family": "session",
    }
    before = playbook_revision()
    put = client.put(f"/vuln-classes/{vid}/playbook", json=base)
    assert put.status_code == 200, put.text
    assert playbook_revision() == before + 1
    assert any(s["vuln_class"] == "Broken Authentication" for s in put.json()["suggested_next"])
    got = client.get(f"/vuln-classes/{vid}/playbook").json()
    assert got["trigger"] == base["trigger"]
    assert got["family"] == "session"

    # router endpoint serves the custom trigger under the new revision
    router = client.get("/playbooks/router").json()
    assert router["revision"] == before + 1
    row = next(r for r in router["skills"] if r["name"] == "CSRF")
    assert row["trigger"] == base["trigger"]

    # reset restores the built-in trigger
    client.delete(f"/vuln-classes/{vid}/playbook")
    restored = client.get(f"/vuln-classes/{vid}/playbook").json()
    assert restored["customized"] is False
    assert restored["trigger"] == PLAYBOOKS["CSRF"]["trigger"]
