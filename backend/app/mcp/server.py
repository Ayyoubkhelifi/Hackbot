"""Real MCP server: the 12-tool surface from spec 7.4, backend-enforced.

Transport: stdio by default (works with OpenCode / Claude Code / Codex as a
command-based MCP server). All tools call the running FastAPI backend over
HTTP — the backend remains the single source of truth for scope, validation,
redaction, and audit, so REST, CLI, dashboard, and MCP can never diverge.

No tool touches the network directly (openWorldHint=False everywhere) and no
tool exposes shell/filesystem access. Scope policy cannot be changed by model
input: there is deliberately no add-scope-rule / import-arbitrary-URL-fetch tool.

Event Bus Sync: Every tool call publishes a telemetry event to the shared
AsyncEventBus so the web dashboard's live terminal reflects MCP activity
in real time.

Run backend first, then:
  python -m backend.app.mcp.server --base http://localhost:8000
Client config snippet is in docs/mcp-client.md.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import time

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)

BASE = os.environ.get("AEGISAI_BASE", "http://localhost:8000")


def _router_instructions() -> str:
    """Layer-0 skill index baked into MCP instructions (built-in triggers).

    Lets external agents route to the right playbook before calling
    request_test_plan (which resolves operator-customized effective content).
    """
    try:
        from backend.app.playbooks.registry import router_text
        card = router_text()
    except Exception:
        card = "(router card unavailable — call request_test_plan per endpoint)"
    return (
        "AegisAI research workspace for AUTHORIZED web security testing only. "
        "Every target is scope-checked by the backend (default-deny); out-of-scope "
        "actions return blocked, never warn-only. File hypotheses, never mark "
        "Confirmed without full tier evidence plus human review. Reports are built "
        "from stored evidence only; missing fields stay marked, never invented. "
        "Hacker-playbook router — match the endpoint to ONE skill, then call "
        "request_test_plan (it loads the full playbook: scenarios, workflow, "
        "false-positive checks, read-next). Top-3 candidates come back in "
        "matched_playbooks when unsure:\n" + card
    )


server = MCPServer(
    "aegisai",
    instructions=_router_instructions(),
)

# ---------------------------------------------------------------------------
# Telemetry bridge — the MCP server runs in its OWN process, so the shared
# in-memory event bus is unreachable from here. Every tool call POSTs to
# POST /mcp/events instead; the backend re-publishes into the live SSE
# stream + audit trail the dashboard watches. Best-effort, never blocks tools.
# ---------------------------------------------------------------------------
_event_bus_enabled = True
CLIENT = os.environ.get("AEGISAI_CLIENT", "mcp-client")
SESSION = f"sess-{os.getpid()}-{time.time_ns() % 100000:05d}"

_SENSITIVE = ("api_key", "apikey", "token", "secret", "password", "auth", "cookie", "session")


def _safe(value, limit: int = 500):
    """Truncate + redact anything secret-looking for telemetry."""
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, dict):
        return {str(k)[:60]: ("[REDACTED]" if any(s in str(k).lower() for s in _SENSITIVE) else _safe(v, 200))
                for k, v in list(value.items())[:20]}
    if isinstance(value, (list, tuple)):
        return [_safe(v, 200) for v in list(value)[:10]]
    return value


def _bridge_post(project_id: int | None, etype: str, data: dict, hypothesis_id: int = 0) -> None:
    """Synchronous bridge POST to the backend (sync tools).

    Direct call with a short timeout — localhost answers in milliseconds, and
    fire-and-forget threads risk dying with the short-lived MCP process before
    landing. Still fully best-effort: any failure is swallowed, tools never block.
    """
    if not _event_bus_enabled or (not project_id and not hypothesis_id):
        return
    try:
        with _c() as c:
            c.post("/mcp/events", json={
                "project_id": project_id or 0, "hypothesis_id": hypothesis_id,
                "type": etype, "data": _safe(data), "source": f"{CLIENT}:{SESSION}",
            }, timeout=4)
    except Exception:
        pass


async def _publish_mcp_event(project_id: int | None, tool_name: str, data: dict) -> None:
    """Async bridge POST (async tools). Best-effort with a short timeout."""
    if not _event_bus_enabled or not project_id:
        return
    try:
        async with _ac() as c:
            await c.post("/mcp/events", json={
                "project_id": project_id, "type": "mcp_tool_call",
                "data": _safe({"tool": tool_name, "client": CLIENT, **data}),
                "source": f"{CLIENT}:{SESSION}",
            }, timeout=5)
    except Exception:
        pass


def _traced(tool_name: str, project_id: int | None, args: dict, result_summary: dict) -> None:
    """One-line trace for sync tools: what the agent did + what came back."""
    _bridge_post(project_id, "mcp_tool_call",
                 {"tool": tool_name, "client": CLIENT, "args": args, "result": result_summary})


def _summarize(result, limit: int = 400) -> dict:
    try:
        text = json.dumps(result)[:limit]
    except Exception:
        text = str(result)[:limit]
    return {"preview": text}


def _c(base: str = "") -> httpx.Client:
    return httpx.Client(base_url=(base or BASE).rstrip("/"), timeout=30)


def _ac(base: str = "") -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=(base or BASE).rstrip("/"), timeout=30)


@server.tool(annotations=READ)
async def get_project_context(project_id: int, endpoint_id: int | None = None) -> dict:
    """Compact resume package: project, scope rules, open hypotheses, endpoint + test history."""
    async with _ac() as c:
        url = f"/projects/{project_id}/context"
        if endpoint_id:
            url += f"?endpoint_id={endpoint_id}"
        result = (await c.get(url)).raise_for_status().json()
    await _publish_mcp_event(project_id, "get_project_context", {"endpoint_id": endpoint_id})
    return result


@server.tool(annotations=READ)
def list_scope_rules(project_id: int) -> list:
    """List allow/exclude scope rules for a project."""
    t0 = time.time()
    with _c() as c:
        result = c.get(f"/projects/{project_id}/scope-rules").raise_for_status().json()
    _traced("list_scope_rules", project_id, {"project_id": project_id},
            {"rules": len(result), "ms": int((time.time() - t0) * 1000)})
    return result


@server.tool(annotations=READ)
def search_endpoints(project_id: int, query: str = "") -> list:
    """Search the attack-surface inventory (method/path template)."""
    t0 = time.time()
    with _c() as c:
        result = c.get(f"/projects/{project_id}/endpoints", params={"q": query}).raise_for_status().json()
    _traced("search_endpoints", project_id, {"project_id": project_id, "query": query},
            {"endpoints": len(result), "ms": int((time.time() - t0) * 1000)})
    return result


@server.tool(annotations=READ)
def get_endpoint_details(project_id: int, endpoint_id: int) -> dict:
    """Endpoint plus roles, prior tests, and linked hypotheses."""
    t0 = time.time()
    with _c() as c:
        result = c.get(f"/projects/{project_id}/context", params={"endpoint_id": endpoint_id}).raise_for_status().json()
    _traced("get_endpoint_details", project_id,
            {"project_id": project_id, "endpoint_id": endpoint_id},
            {"ms": int((time.time() - t0) * 1000)})
    return result


@server.tool(annotations=READ)
async def get_test_history(project_id: int, endpoint_id: int) -> list:
    """Prior tests for an endpoint (dedup source for new proposals)."""
    t0 = time.time()
    async with _ac() as c:
        ctx = (await c.get(f"/projects/{project_id}/context", params={"endpoint_id": endpoint_id})).raise_for_status().json()
    result = ctx.get("test_history", [])
    await _publish_mcp_event(project_id, "get_test_history",
                             {"endpoint_id": endpoint_id, "tests": len(result),
                              "ms": int((time.time() - t0) * 1000)})
    return result


@server.tool(annotations=WRITE)
async def record_observation(project_id: int, url: str, method: str = "GET", request_excerpt: str = "",
                       response_excerpt: str = "", status_code: int = 0,
                       source: str = "mcp-client", role: str = "") -> dict:
    """Store one sanitized observation. Out-of-scope targets are blocked + logged."""
    async with _ac() as c:
        result = (await c.post(f"/projects/{project_id}/import", json=[{
            "url": url, "method": method, "request": request_excerpt,
            "response": response_excerpt, "status": status_code,
            "source": source, "role": role}])).raise_for_status().json()
    await _publish_mcp_event(project_id, "record_observation", {
        "url": url, "method": method, "status_code": status_code,
        "imported": result.get("imported", 0), "blocked": result.get("blocked", 0),
    })
    return result


@server.tool(annotations=WRITE)
async def create_hypothesis(project_id: int, title: str, category: str = "", rationale: str = "",
                      endpoint_id: int | None = None, vuln_class_id: int | None = None) -> dict:
    """File a hypothesis. It starts unconfirmed — never auto-confirmed."""
    body: dict = {"title": title, "category": category, "rationale": rationale}
    if endpoint_id:
        body["endpoint_id"] = endpoint_id
    if vuln_class_id:
        body["vuln_class_id"] = vuln_class_id
    async with _ac() as c:
        result = (await c.post(f"/projects/{project_id}/hypotheses", json=body)).raise_for_status().json()
    await _publish_mcp_event(project_id, "create_hypothesis", {
        "hypothesis_id": result.get("id"), "title": title, "category": category,
    })
    return result


@server.tool(annotations=WRITE)
def attach_evidence(hypothesis_id: int, kind: str, artifact_ref: str, supports: bool = True) -> dict:
    """Link redacted evidence (use supports=False for contradictory evidence)."""
    t0 = time.time()
    with _c() as c:
        result = c.post(f"/hypotheses/{hypothesis_id}/evidence",
                      params={"kind": kind, "artifact_ref": artifact_ref,
                              "supports": str(supports).lower()}).raise_for_status().json()
    _bridge_post(None, "mcp_tool_call",
                 {"tool": "attach_evidence", "client": CLIENT, "hypothesis_id": hypothesis_id,
                  "kind": kind, "supports": supports,
                  "ms": int((time.time() - t0) * 1000)},
                 hypothesis_id=hypothesis_id)
    return result


@server.tool(annotations=READ)
def request_test_plan(project_id: int, endpoint_id: int, relevance: float = 1,
                      evidence_gap: float = 1, impact_potential: float = 1,
                      execution_cost: float = 0, risk_penalty: float = 0,
                      vuln_class_id: int | None = None) -> dict:
    """Explainable next-test proposal with hacker playbook (scenarios, workflow, FP checks). Planning only — executes nothing."""
    t0 = time.time()
    with _c() as c:
        result = c.post(f"/projects/{project_id}/test-plan", json={
            "endpoint_id": endpoint_id, "relevance": relevance, "evidence_gap": evidence_gap,
            "impact_potential": impact_potential, "execution_cost": execution_cost,
            "risk_penalty": risk_penalty, "vuln_class_id": vuln_class_id}).raise_for_status().json()
    pb = (result.get("playbook") or {}).get("vuln_class", "?")
    _traced("request_test_plan", project_id,
            {"project_id": project_id, "endpoint_id": endpoint_id, "vuln_class_id": vuln_class_id},
            {"playbook": pb, "score": result.get("score"),
             "ms": int((time.time() - t0) * 1000)})
    return result


@server.tool(annotations=READ)
def evaluate_scope(project_id: int, url: str) -> dict:
    """Backend scope decision for a URL (allowed/blocked + rule). Check only — no fetch."""
    t0 = time.time()
    with _c() as c:
        result = c.get(f"/projects/{project_id}/scope-check", params={"url": url}).raise_for_status().json()
    _traced("evaluate_scope", project_id, {"project_id": project_id, "url": url},
            {"decision": result.get("decision"), "ms": int((time.time() - t0) * 1000)})
    return result


@server.tool(annotations=WRITE)
def update_hypothesis_status(hypothesis_id: int, to: str, human_review: bool = False,
                             rationale: str = "") -> dict:
    """Lifecycle transition. Tier-capped: automation cannot exceed max_auto_status;
    Confirmed needs full evidence + human_review=true, else blocked."""
    t0 = time.time()
    with _c() as c:
        r = c.post(f"/hypotheses/{hypothesis_id}/transition",
                   json={"to": to, "human_review": human_review, "rationale": rationale})
        if r.status_code >= 400:
            blocked = {"blocked": True, "status": r.status_code, "detail": r.text[:500]}
            _bridge_post(None, "mcp_tool_call",
                         {"tool": "update_hypothesis_status", "client": CLIENT,
                          "hypothesis_id": hypothesis_id, "to": to, "result": blocked,
                          "ms": int((time.time() - t0) * 1000)},
                         hypothesis_id=hypothesis_id)
            return blocked
        result = r.json()
    _bridge_post(None, "mcp_tool_call",
                 {"tool": "update_hypothesis_status", "client": CLIENT,
                  "hypothesis_id": hypothesis_id, "to": to,
                  "ms": int((time.time() - t0) * 1000)},
                 hypothesis_id=hypothesis_id)
    return result


@server.tool(annotations=READ)
def draft_finding_report(hypothesis_id: int) -> dict:
    """Draft report from stored evidence only. Missing fields stay marked."""
    t0 = time.time()
    with _c() as c:
        result = c.get(f"/hypotheses/{hypothesis_id}/report").raise_for_status().json()
    _bridge_post(None, "mcp_tool_call",
                 {"tool": "draft_finding_report", "client": CLIENT,
                  "hypothesis_id": hypothesis_id, "template": result.get("template"),
                  "ms": int((time.time() - t0) * 1000)},
                 hypothesis_id=hypothesis_id)
    return result


@server.tool(annotations=WRITE)
async def report_thought(project_id: int, thought: str, step: str = "") -> dict:
    """Narrate what you are thinking/doing RIGHT NOW (1-2 lines).

    Call this as you work so the human watching the live dashboard sees your
    reasoning instantly — before tool results, after decisions, when changing
    direction. This is how the operator follows an external hunt."""
    text = (thought or "").strip()[:1000]
    if not text:
        return {"ok": False, "error": "thought cannot be empty"}
    async with _ac() as c:
        (await c.post("/mcp/events", json={
            "project_id": project_id, "type": "thought",
            "data": {"thought": text, "step": (step or "")[:80],
                     "agent": CLIENT, "via": "mcp-report_thought"},
            "source": f"{CLIENT}:{SESSION}",
        }, timeout=5)).raise_for_status()
    return {"ok": True}


def _allow_pattern_for(target: str) -> str:
    from urllib.parse import urlparse
    try:
        u = urlparse(target.strip())
        if not u.hostname:
            raise ValueError("no host")
        host = u.hostname + (f":{u.port}" if u.port else "")
        return f"{u.scheme or 'http'}://{host}/*"
    except Exception:
        t = target.strip().rstrip("/")
        return t if t.endswith("/*") else f"{t}/*"


@server.tool(annotations=WRITE)
async def start_hunt(target: str, name: str = "", excludes: list[str] | None = None) -> dict:
    """Start a hunt in one call: create project, allow-rule from the target URL,
    optional exclude patterns, then verify the target is in-scope.
    Creates NEW projects only — it cannot modify any existing project's scope,
    and every later action is still scope-checked + audited by the backend."""
    async with _ac() as c:
        proj_name = name or f"hunt-{target.replace('http://', '').replace('https://', '').split('/')[0]}"
        p = (await c.post("/projects", json={"name": proj_name})).raise_for_status().json()
        pid = p["id"]
        allow = _allow_pattern_for(target)
        (await c.post(f"/projects/{pid}/scope-rules",
               json={"pattern": allow, "rule_type": "allow", "source": "agent start_hunt"})).raise_for_status()
        added_excludes = 0
        for line in (excludes or []):
            line = (line or "").strip()
            if line:
                (await c.post(f"/projects/{pid}/scope-rules",
                       json={"pattern": line, "rule_type": "exclude", "source": "agent start_hunt"})).raise_for_status()
                added_excludes += 1
        verdict = (await c.get(f"/projects/{pid}/scope-check", params={"url": target})).raise_for_status().json()
        await _publish_mcp_event(pid, "start_hunt", {
            "target": target, "project_name": proj_name, "allow": allow,
        })
        return {"project_id": pid, "project": proj_name, "allow": allow,
                "excludes_added": added_excludes, "target_verdict": verdict,
                "next": "record_observation / search_endpoints / request_test_plan"}


async def _run_stdio() -> None:
    await server.run_stdio_async()


def main(argv: list[str] | None = None) -> int:
    global BASE, _event_bus_enabled, CLIENT
    ap = argparse.ArgumentParser(prog="aegis-mcp")
    ap.add_argument("--base", default=os.environ.get("AEGISAI_BASE", "http://localhost:8000"))
    ap.add_argument("--no-event-bus", action="store_true",
                    help="Disable telemetry event bus sync (for standalone usage)")
    ap.add_argument("--client", default=os.environ.get("AEGISAI_CLIENT", "mcp-client"),
                    help="Agent name shown in the live dashboard (e.g. opencode, claude-code)")
    args = ap.parse_args(argv)
    BASE = args.base
    _event_bus_enabled = not args.no_event_bus
    CLIENT = (args.client or "mcp-client").strip()[:40]
    asyncio.run(_run_stdio())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

