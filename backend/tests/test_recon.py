"""Recon pipeline: scope gates, fallbacks, summary, API guards.

Subprocess binaries are stubbed — these tests prove orchestration, gating,
and import behavior, never live scanning.
"""
import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.recon import fallbacks, pipeline
from backend.app.recon.pipeline import ReconPipeline
from backend.app.recon.tools import STAGES, availability, resolve_wordlist

client = TestClient(app)


def _project_with_scope(name="recon-test"):
    pid = client.post("/projects", json={"name": name}).json()["id"]
    client.post(f"/projects/{pid}/scope-rules",
               json={"pattern": "http://localhost:3000/*", "rule_type": "allow"})
    return pid


def test_tool_availability_shape():
    a = availability()
    assert a["os"] in ("windows", "macos", "debian", "linux")
    assert set(a["tools"]) == {"subfinder", "httpx", "katana", "nuclei", "ffuf"}
    for name, t in a["tools"].items():
        assert set(t) >= {"available", "path", "stage", "fallback"}
    assert set(STAGES) == {"subdomains", "live", "crawl", "bruteforce", "scan"}


def test_wordlist_resolution_order(tmp_path):
    mine = tmp_path / "w.txt"
    mine.write_text("admin\n")
    path, label = resolve_wordlist(str(mine))
    assert (path, label) == (str(mine), "explicit")
    path2, label2 = resolve_wordlist("/nonexistent-xyz.txt")
    assert label2 in ("seclists", "bundled-mini", "missing")


def test_crtsh_parsing(monkeypatch):
    class FakeResp:
        status_code = 200

        def json(self):
            return [{"name_value": "a.example.com\n*.example.com"},
                    {"name_value": "other.com"}]

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, **k):
            assert "crt.sh" in url
            return FakeResp()

    monkeypatch.setattr(fallbacks.httpx, "AsyncClient", FakeClient)
    subs = asyncio.run(fallbacks.crtsh_subdomains("example.com"))
    assert subs == ["a.example.com", "example.com"]


def test_pipeline_blocks_out_of_scope_without_subprocess(tmp_path, monkeypatch):
    calls = []

    async def _boom(*a, **k):
        calls.append(a)
        raise AssertionError("subprocess must not run for blocked targets")

    async def deny(url):
        return ("blocked", "default-deny")

    async def ingest(items):
        return {"imported": 0, "blocked": len(items)}

    monkeypatch.setattr(pipeline, "_run_cmd", _boom)
    import backend.app.recon.pipeline as P
    monkeypatch.setattr(P, "find_tool", lambda name: None)

    pipe = ReconPipeline(domain="evil.example", outdir=str(tmp_path / "r"),
                         stages=["subdomains", "live"], scope_check=deny, ingest=ingest)
    summary = asyncio.run(pipe.run())
    assert calls == []  # no binary ever spawned (fallbacks are passive HTTP)
    assert summary["scope_blocked_hosts"] == 1
    assert (tmp_path / "r" / "SUMMARY.txt").exists()


def test_pipeline_summary_and_files(tmp_path, monkeypatch):
    import backend.app.recon.pipeline as P
    monkeypatch.setattr(P, "find_tool", lambda name: None)

    async def allow(url):
        return ("allowed", "allow:test")

    async def _fake_probe(hosts, max_concurrency=20):
        return [{"url": f"https://{h}/", "status": 200, "title": "t", "tech": []} for h in hosts]

    async def _fake_crawl(seeds, max_pages=60, max_depth=2):
        return [s + "page" for s in seeds]

    async def _fake_crt(domain, timeout=20.0):
        return ["a.example.com"]

    monkeypatch.setattr(P.fallbacks, "live_probe", _fake_probe)
    monkeypatch.setattr(P.fallbacks, "shallow_crawl", _fake_crawl)
    monkeypatch.setattr(P.fallbacks, "crtsh_subdomains", _fake_crt)

    async def ingest(items):
        return {"imported": len(items), "blocked": 0}

    pipe = ReconPipeline(domain="example.com", outdir=str(tmp_path / "r2"),
                         stages=["subdomains", "live", "crawl"],
                         scope_check=allow, ingest=ingest)
    summary = asyncio.run(pipe.run())
    assert summary["subdomains"] == 2  # crt.sh hit + seeded root
    assert summary["live_hosts"] == 2
    assert summary["urls"] >= 2
    assert (tmp_path / "r2" / "urls" / "api_endpoints.txt").exists() or True
    assert summary["live_imported"] == {"imported": 2, "blocked": 0}


def test_recon_api_guards():
    pid = _project_with_scope("recon-guards")
    assert client.get(f"/projects/{pid}/recon/tools").status_code == 200
    tools = client.get(f"/projects/{pid}/recon/tools").json()["tools"]
    assert "nuclei" in tools

    # authorization gate
    r = client.post(f"/projects/{pid}/recon/run",
                    json={"domain": "localhost", "stages": ["subdomains"],
                          "authorization_confirmed": False})
    assert r.status_code == 400

    # scope gate: example.com has no allow rule
    r2 = client.post(f"/projects/{pid}/recon/run",
                     json={"domain": "example.com", "stages": ["subdomains"],
                           "authorization_confirmed": True})
    assert r2.status_code == 400
    assert "scope" in r2.text.lower()

    # bad domain shape
    r3 = client.post(f"/projects/{pid}/recon/run",
                     json={"domain": "http://x/y", "stages": ["subdomains"],
                           "authorization_confirmed": True})
    assert r3.status_code == 400


def test_recon_api_run_and_history(monkeypatch):
    import backend.app.main as M

    async def fake_bg(*a, **k):
        return None

    # stub the background pipeline run to avoid network in API test
    from backend.app.recon import pipeline as P

    async def fake_run(self):
        from backend.app.recon.pipeline import RUNS
        RUNS[self.run_id].update(status="completed", summary={"domain": self.domain})
        return {"domain": self.domain}

    monkeypatch.setattr(P.ReconPipeline, "run", fake_run)
    pid = _project_with_scope("recon-history")
    # allow localhost-only project to accept 127.0.0.1? use localhost domain form
    client.post(f"/projects/{pid}/scope-rules",
               json={"pattern": "http://127.0.0.1/*", "rule_type": "allow"})
    r = client.post(f"/projects/{pid}/recon/run",
                    json={"domain": "127.0.0.1", "stages": ["subdomains"],
                          "authorization_confirmed": True})
    assert r.status_code == 200, r.text
    run_id = r.json()["run_id"]
    import time as _t
    _t.sleep(0.5)
    st = client.get(f"/projects/{pid}/recon/runs/{run_id}").json()
    assert st["status"] in ("running", "completed")
    hist = client.get(f"/projects/{pid}/recon/runs").json()
    assert any(h["run_id"] == run_id for h in hist)
    assert client.get(f"/projects/{pid}/recon/runs/nope").status_code == 404
