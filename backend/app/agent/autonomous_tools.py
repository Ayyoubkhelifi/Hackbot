"""Unified Autonomous Toolset for HackBot Workers, Planner, and Chat Agent.

Provides scope-enforced, noise-governed, sandboxed tool execution:
1. list_endpoints, list_hypotheses, get_traffic, search_worker_traces
2. http_request (safe_replay_request)
3. ab_differential_test (differential_replay)
4. browser_navigate_capture (playwright_capture with browser_takeover lock check)
5. run_skill (declarative YAML skills)
6. run_scanner (sandboxed argv-only CLI scanners with noise_profile flags + InterceptRule check)
7. add_fact (ExplorationNode kind='fact')
8. record_finding (fingerprint dedup + POE verbatim quote check + TrafficSnapshot + auto-retest)
9. record_coverage (CoverageEntry ledger)
10. dispatch_intent (adds a frontier ExplorationNode kind='intent')
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

from sqlmodel import Session, select

from backend.app.agent.exploration import add_exploration_node, search_worker_traces
from backend.app.agent.guards import evaluate_interception
from backend.app.db.models import (
    Asset,
    Endpoint,
    Exchange,
    Hypothesis,
    InterceptRule,
    ProjectSettings,
)
from backend.app.evidence.differential import differential_replay
from backend.app.evidence.fingerprint import compute_finding_fingerprint
from backend.app.evidence.poe import (
    bind_snapshot_to_hypothesis,
    create_traffic_snapshot,
    evaluate_retest_outcome,
    verify_verbatim_quotes,
)
from backend.app.integrations.har import _parse_stored_request
from backend.app.integrations.noise_profile import scanner_flags
from backend.app.integrations.playwright_capture import browser_takeover
from backend.app.integrations.replayer import safe_replay_request
from backend.app.prioritization.coverage_ledger import record_coverage_entry
from backend.app.safety.sandbox import run as sandbox_run
from backend.app.safety.untrusted import sanitize_for_llm
from backend.app.scope.engine import evaluate_scope
from backend.app.skills.runner import run_skill as execute_yaml_skill

_ALLOWED_SCANNERS = frozenset({"nuclei", "httpx", "ffuf", "subfinder", "katana", "dalfox", "sqlmap", "nmap", "curl"})
_ROLE_AUTH_CACHE: dict[tuple[int, str], dict[str, str]] = {}

AUTONOMOUS_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_endpoints",
            "description": "List mapped in-scope endpoints in this project.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_hypotheses",
            "description": (
                "List recorded vulnerability hypotheses/findings in this project. "
                "Omit 'status' to list all hypotheses. Valid statuses: hypothesis, testing, "
                "confirmed, inconclusive, rejected, needs-evidence."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "description": "Optional status filter: hypothesis, testing, confirmed, inconclusive, rejected, needs-evidence, or 'open'/'all'.",
                    },
                    "query": {"type": "string", "description": "Optional substring filter on title, category, or rationale."},
                    "limit": {"type": "integer", "description": "Max items to return (default 30, max 100)."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_traffic",
            "description": "Search captured HTTP exchanges (requests and responses) in the project traffic store.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_worker_traces",
            "description": "Search raw execution traces from earlier workers/jobs in this project.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "Send a live scope-enforced, rate-limited HTTP request and return status, headers, body, and exchange_id. Optionally pass 'role' to auto-inject & auto-refresh LoginMacro auth headers.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string"},
                    "headers": {"type": "object"},
                    "body": {"type": "string"},
                    "role": {"type": "string", "description": "Optional RoleCredential label to auto-inject/refresh LoginMacro auth headers."},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "refresh_auth",
            "description": "List configured auth roles/login macros or execute a LoginMacro to obtain/refresh live auth headers for a role (or a role_a/role_b pair).",
            "parameters": {
                "type": "object",
                "properties": {
                    "role": {"type": "string", "description": "RoleCredential label (omit to list configured roles & macros)."},
                    "role_b": {"type": "string", "description": "Optional second role label for A/B differential headers."},
                    "macro_id": {"type": "integer", "description": "Optional LoginMacro ID (defaults to project's first macro)."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ab_differential_test",
            "description": "Replay one HTTP request with two role header sets (Role A vs Role B) and compute unified diff & similarity for IDOR/authz testing.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string"},
                    "headers_a": {"type": "object"},
                    "headers_b": {"type": "object"},
                    "body": {"type": "string"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_navigate_capture",
            "description": "Open a scope-checked URL in headless Chromium, capture screenshot & redacted DOM excerpt (respects operator Take-Over lock).",
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_interact",
            "description": (
                "Run multi-step interactive Chromium actions (fill, click, press, evaluate, wait, "
                "wait_for_selector, navigate, post_message) or run DOM XSS / postMessage exploitation probes "
                "on a scope-checked URL."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "mode": {"type": "string", "description": "'actions' (default), 'probe_xss', or 'probe_postmessage'."},
                    "actions": {
                        "type": "array",
                        "description": "List of action dicts for mode='actions': {type: 'fill'|'click'|'press'|'evaluate'|'wait'|'wait_for_selector'|'navigate'|'post_message', selector?, value?, key?, script?, ms?, url?, message?}",
                        "items": {"type": "object"},
                    },
                    "payload_js": {"type": "string", "description": "Optional postMessage payload for mode='probe_postmessage'."},
                    "headers": {"type": "object"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_skill",
            "description": "Execute a declarative HackBot YAML skill (e.g. idor-hunt, sqli-error, xss-reflected, cors-check, ssrf-probe).",
            "parameters": {
                "type": "object",
                "properties": {
                    "skill_name": {"type": "string"},
                    "params": {"type": "object"},
                },
                "required": ["skill_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_scanner",
            "description": "Run a sandboxed CLI security tool (nuclei, httpx, ffuf, subfinder, katana, dalfox, sqlmap, nmap, curl) with noise-profile flags & intercept rules.",
            "parameters": {
                "type": "object",
                "properties": {
                    "tool": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                    "target_url": {"type": "string", "description": "In-scope URL/host being scanned (required for scope check)"},
                },
                "required": ["tool", "args", "target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "add_fact",
            "description": "Record a confirmed technical observation in the Exploration Graph.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "detail": {"type": "string"},
                    "asset_id": {"type": "integer"},
                    "endpoint_id": {"type": "integer"},
                },
                "required": ["title", "detail"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_finding",
            "description": "Record a vulnerability finding with SHA-256 fingerprint dedup, POE verbatim quote check against exchange_id, immutable snapshot, and optional retest.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "category": {"type": "string"},
                    "endpoint_id": {"type": "integer"},
                    "exchange_id": {"type": "integer"},
                    "quotes": {"type": "array", "items": {"type": "string"}},
                    "severity": {"type": "string"},
                    "rationale": {"type": "string"},
                },
                "required": ["title", "category", "rationale"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_coverage",
            "description": "Record a test coverage entry for (surface, risk_area) in the Coverage Ledger.",
            "parameters": {
                "type": "object",
                "properties": {
                    "surface": {"type": "string"},
                    "risk_area": {"type": "string"},
                    "outcome": {"type": "string", "enum": ["reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"]},
                    "evidence": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["surface", "risk_area", "outcome"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "dispatch_intent",
            "description": "Queue a new exploration intent into the frontier queue for autonomous workers.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "priority": {"type": "integer"},
                    "endpoint_id": {"type": "integer"},
                    "instructions": {"type": "string"},
                },
                "required": ["title"],
            },
        },
    },
]


async def execute_autonomous_tool(
    session: Session,
    project_id: int,
    tool_name: str,
    args: dict[str, Any],
    mode: str = "autonomous",
    run_id: str = "",
    worker: str = "agent",
) -> dict[str, Any]:
    """Execute any autonomous HackBot tool safely and return {ok, summary, data}."""
    name = (tool_name or "").strip()

    if name == "list_endpoints":
        q = str(args.get("query") or "").strip().lower()
        limit = max(1, min(int(args.get("limit") or 30), 100))
        rows = session.exec(
            select(Endpoint, Asset).join(Asset, Endpoint.asset_id == Asset.id).where(Asset.project_id == project_id)
        ).all()
        items = []
        for ep, asset in rows:
            url = f"{asset.scheme}://{asset.host}{ep.raw_path_example or ep.path_template}"
            if q and q not in url.lower() and q not in ep.path_template.lower():
                continue
            items.append({"id": ep.id, "method": ep.method, "path_template": ep.path_template, "url": url, "priority": ep.priority})
            if len(items) >= limit:
                break
        return {"ok": True, "summary": f"Found {len(items)} endpoint(s)", "data": items}

    if name == "list_hypotheses":
        st_raw = str(args.get("status") or "").strip().lower()
        q = str(args.get("query") or "").strip().lower()
        limit = max(1, min(int(args.get("limit") or 30), 100))
        hyps = session.exec(select(Hypothesis).where(Hypothesis.project_id == project_id)).all()

        counts_by_status: dict[str, int] = {}
        for h in hyps:
            st_key = (h.status or "hypothesis").lower()
            counts_by_status[st_key] = counts_by_status.get(st_key, 0) + 1

        open_statuses = {"hypothesis", "testing", "needs-evidence", "inconclusive"}
        ignore_filter = st_raw in ("", "all", "any", "*", "none", "null", "undefined")

        items = []
        for h in hyps:
            h_status = (h.status or "").lower()
            if not ignore_filter:
                if st_raw in ("open", "pending", "unverified", "active", "new", "todo"):
                    if h_status not in open_statuses:
                        continue
                elif h_status != st_raw:
                    continue
            if q:
                hay = f"{h.title} {h.category} {h.rationale or ''}".lower()
                if q not in hay:
                    continue
            items.append({
                "id": h.id,
                "title": h.title,
                "category": h.category,
                "status": h.status,
                "poe_level": h.poe_level,
                "endpoint_id": h.endpoint_id,
                "rationale": (h.rationale or "")[:240],
            })

        breakdown = ", ".join(f"{k}: {v}" for k, v in sorted(counts_by_status.items()))
        if len(items) == 0 and len(hyps) > 0:
            summary = (
                f"Found 0 hypotheses matching status='{st_raw}'"
                + (f" query='{q}'" if q else "")
                + f" (total in project: {len(hyps)} — {breakdown}). "
                "Call list_hypotheses without status or with a valid status."
            )
        else:
            summary = (
                f"Found {len(items)} hypothesis/hypotheses"
                + (f" (total in project: {len(hyps)} — {breakdown})" if hyps else "")
            )
        return {
            "ok": True,
            "summary": summary,
            "data": items[:limit],
            "meta": {"total_in_project": len(hyps), "matched": len(items), "counts_by_status": counts_by_status},
        }

    if name == "get_traffic":
        q = str(args.get("query") or "").strip().lower()
        limit = max(1, min(int(args.get("limit") or 10), 30))
        rows = session.exec(
            select(Exchange, Endpoint, Asset)
            .join(Endpoint, Exchange.endpoint_id == Endpoint.id)
            .join(Asset, Endpoint.asset_id == Asset.id)
            .where(Asset.project_id == project_id)
            .order_by(Exchange.id.desc())
        ).all()
        items = []
        for exch, ep, asset in rows:
            url = f"{asset.scheme}://{asset.host}{ep.raw_path_example or ep.path_template}"
            if q and q not in url.lower() and q not in (exch.request_ref or "").lower() and q not in (exch.response_ref or "").lower():
                continue
            items.append({
                "exchange_id": exch.id,
                "method": ep.method,
                "url": url,
                "status_code": exch.status_code,
                "request": sanitize_for_llm((exch.request_ref or "")[:800], source=f"exchange:{exch.id}")["content"],
                "response": sanitize_for_llm((exch.response_ref or "")[:1200], source=f"exchange:{exch.id}")["content"],
            })
            if len(items) >= limit:
                break
        return {"ok": True, "summary": f"Retrieved {len(items)} traffic exchange(s)", "data": items}

    if name == "search_worker_traces":
        hits = search_worker_traces(session, project_id, str(args.get("query") or ""), limit=int(args.get("limit") or 15))
        return {"ok": True, "summary": f"Found {len(hits)} trace event(s)", "data": hits}

    if name == "refresh_auth":
        from backend.app.auth import resolve_role_headers, run_macro
        from backend.app.db.models import LoginMacro, RoleCredential

        role = str(args.get("role") or "").strip()
        role_b = str(args.get("role_b") or "").strip()
        macro_id = int(args.get("macro_id") or 0)
        if not role:
            creds = session.exec(select(RoleCredential).where(RoleCredential.project_id == project_id)).all()
            macros = session.exec(select(LoginMacro).where(LoginMacro.project_id == project_id)).all()
            return {
                "ok": True,
                "summary": f"Found {len(creds)} role credential(s) and {len(macros)} login macro(s)",
                "data": {
                    "roles": [{"id": c.id, "label": c.label, "username": c.username} for c in creds],
                    "macros": [{"id": m.id, "name": m.name} for m in macros],
                },
            }
        if role_b:
            res = await resolve_role_headers(session, project_id, role, role_b, macro_id=macro_id)
            if res.get("A", {}).get("ok"):
                _ROLE_AUTH_CACHE[(project_id, role)] = dict(res["A"].get("headers") or {})
            if res.get("B", {}).get("ok"):
                _ROLE_AUTH_CACHE[(project_id, role_b)] = dict(res["B"].get("headers") or {})
            return {
                "ok": bool(res.get("ok")),
                "summary": f"Resolved auth headers for '{role}' & '{role_b}': {'ok' if res.get('ok') else res.get('error', 'partial')}",
                "data": res,
            }
        macro = session.get(LoginMacro, macro_id) if macro_id else None
        if not macro:
            macro = session.exec(select(LoginMacro).where(LoginMacro.project_id == project_id)).first()
        if not macro:
            return {"ok": False, "summary": "no-login-macro-configured", "data": {}}
        res = await run_macro(session, project_id, macro.id, role)
        if res.get("ok"):
            _ROLE_AUTH_CACHE[(project_id, role)] = dict(res.get("headers") or {})
            return {"ok": True, "summary": f"Refreshed auth headers for role '{role}'", "data": res}
        return {"ok": False, "summary": str(res.get("error") or "auth refresh failed"), "data": res}

    if name == "http_request":
        url = str(args.get("url") or "").strip()
        if not url:
            return {"ok": False, "summary": "url is required", "data": {}}
        method = str(args.get("method") or "GET").upper()
        explicit_headers = dict(args.get("headers")) if isinstance(args.get("headers"), dict) else {}
        body = str(args.get("body") or "")
        role = str(args.get("role") or "").strip()

        async def _get_role_hdrs(force_refresh: bool = False) -> dict[str, str]:
            if not role:
                return {}
            if not force_refresh and (project_id, role) in _ROLE_AUTH_CACHE:
                return dict(_ROLE_AUTH_CACHE[(project_id, role)])
            from backend.app.auth import run_macro
            from backend.app.db.models import LoginMacro
            macro = session.exec(select(LoginMacro).where(LoginMacro.project_id == project_id)).first()
            if not macro:
                return {}
            mres = await run_macro(session, project_id, macro.id, role)
            if mres.get("ok"):
                hdrs = dict(mres.get("headers") or {})
                _ROLE_AUTH_CACHE[(project_id, role)] = hdrs
                return hdrs
            return {}

        merged_headers = {**(await _get_role_hdrs(force_refresh=False)), **explicit_headers}
        res = await safe_replay_request(project_id=project_id, url=url, method=method, headers=merged_headers or None, body=body)
        if res.get("allowed") and role and int(res.get("status_code") or 0) in (401, 403):
            refreshed = await _get_role_hdrs(force_refresh=True)
            if refreshed:
                merged_headers = {**refreshed, **explicit_headers}
                res = await safe_replay_request(project_id=project_id, url=url, method=method, headers=merged_headers or None, body=body)
        if not res.get("allowed"):
            return {"ok": False, "summary": res.get("error", "blocked by scope/egress"), "data": res}
        safe_body = sanitize_for_llm(str(res.get("response_body") or "")[:3000], source=url)
        return {
            "ok": True,
            "summary": f"{method} {url} -> HTTP {res.get('status_code')} ({res.get('latency_ms')}ms, exchange #{res.get('exchange_id')})",
            "data": {"exchange_id": res.get("exchange_id"), "status_code": res.get("status_code"), "latency_ms": res.get("latency_ms"), "headers": res.get("headers"), "body": safe_body["content"]},
        }

    if name == "ab_differential_test":
        url = str(args.get("url") or "").strip()
        if not url:
            return {"ok": False, "summary": "url is required", "data": {}}
        res = await differential_replay(
            project_id=project_id,
            url=url,
            method=str(args.get("method") or "GET").upper(),
            headers_a=args.get("headers_a") if isinstance(args.get("headers_a"), dict) else None,
            headers_b=args.get("headers_b") if isinstance(args.get("headers_b"), dict) else None,
            body=str(args.get("body") or ""),
        )
        return {"ok": bool(res.get("allowed", True)), "summary": f"A/B Diff similarity={res.get('diff', {}).get('similarity')}", "data": res}

    if name == "browser_navigate_capture":
        url = str(args.get("url") or "").strip()
        decision, rule = evaluate_scope(session, project_id, url)
        if decision != "allowed":
            return {"ok": False, "summary": f"Blocked by scope: {rule}", "data": {}}
        lock = browser_takeover.status(project_id)
        if lock.get("held_by_operator"):
            return {"ok": False, "summary": "Browser held by operator take-over lock", "data": lock}
        try:
            from backend.app.integrations.playwright_capture import capture
            res = await asyncio.to_thread(capture, url)
            res["dom_excerpt"] = sanitize_for_llm(res.get("dom_excerpt", ""), source=url)["content"]
            return {"ok": not res.get("error"), "summary": f"Browser captured {url} (HTTP {res.get('status_code')})", "data": res}
        except Exception as ex:
            return {"ok": False, "summary": str(ex), "data": {}}

    if name == "browser_interact":
        url = str(args.get("url") or "").strip()
        if not url:
            return {"ok": False, "summary": "url is required", "data": {}}
        decision, rule = evaluate_scope(session, project_id, url)
        if decision != "allowed":
            return {"ok": False, "summary": f"Blocked by scope: {rule}", "data": {}}
        lock = browser_takeover.status(project_id)
        if lock.get("held_by_operator"):
            return {"ok": False, "summary": "Browser held by operator take-over lock", "data": lock}
        b_mode = str(args.get("mode") or "actions").strip().lower()
        headers = args.get("headers") if isinstance(args.get("headers"), dict) else None
        try:
            from backend.app.integrations import browser_harness

            if b_mode == "probe_xss":
                res = await asyncio.to_thread(browser_harness.probe_xss, url, headers=headers)
            elif b_mode == "probe_postmessage":
                payload_js = str(args.get("payload_js") or '{"type":"hackbot","xss":"<img src=x onerror=1>"}')
                res = await asyncio.to_thread(browser_harness.probe_postmessage, url, payload_js=payload_js)
            else:
                actions = args.get("actions") if isinstance(args.get("actions"), list) else []
                res = await asyncio.to_thread(browser_harness.run_actions, url, actions=actions, headers=headers)

            if isinstance(res, dict):
                if res.get("dom_excerpt"):
                    res["dom_excerpt"] = sanitize_for_llm(str(res["dom_excerpt"]), source=url)["content"]
                if res.get("error"):
                    return {"ok": False, "summary": f"Browser {b_mode} error: {res.get('error')}", "data": res}
            return {"ok": True, "summary": f"Browser {b_mode} completed on {url}", "data": res}
        except Exception as ex:
            return {"ok": False, "summary": str(ex), "data": {}}

    if name == "run_skill":
        skill_name = str(args.get("skill_name") or "").strip()
        params = args.get("params") if isinstance(args.get("params"), dict) else {}
        try:
            res = execute_yaml_skill(session, project_id, skill_name, params=params, actor=worker)
            return {"ok": res.get("status") != "error", "summary": f"Skill {skill_name}: {res.get('status')}", "data": res}
        except Exception as ex:
            return {"ok": False, "summary": str(ex), "data": {}}

    if name == "run_scanner":
        tool = str(args.get("tool") or "").strip().lower()
        raw_args = [str(a) for a in (args.get("args") or [])]
        target_url = str(args.get("target_url") or "").strip()
        if tool not in _ALLOWED_SCANNERS:
            return {"ok": False, "summary": f"Tool '{tool}' not in allowlist: {sorted(_ALLOWED_SCANNERS)}", "data": {}}
        decision, rule = evaluate_scope(session, project_id, target_url)
        if decision != "allowed":
            return {"ok": False, "summary": f"Target {target_url} out of scope ({rule})", "data": {}}
        cmd_str = " ".join([tool] + raw_args)
        rules = session.exec(select(InterceptRule).where((InterceptRule.project_id == project_id) | (InterceptRule.project_id == None))).all()  # noqa: E711
        ev = evaluate_interception(rules, cmd_str)
        if ev["decision"] == "deny" or (ev["decision"] == "ask" and mode != "autonomous"):
            return {"ok": False, "summary": f"Blocked by intercept rule ({ev['decision']}: {ev['rule_name']})", "data": ev}
        ps = session.exec(select(ProjectSettings).where(ProjectSettings.project_id == project_id)).first()
        prof = ps.noise_profile if ps and ps.noise_profile else "balanced"
        extra_flags = scanner_flags(prof).get(tool, [])
        argv = [tool] + extra_flags + raw_args
        res = await asyncio.to_thread(sandbox_run, argv, None, 60)
        out = sanitize_for_llm((res.get("stdout") or "") + "\n" + (res.get("stderr") or ""), source=f"scanner:{tool}")
        return {"ok": bool(res.get("ok")), "summary": f"{tool} exited {res.get('returncode')}", "data": {"output": out["content"], "backend": res.get("backend")}}

    if name == "add_fact":
        node = add_exploration_node(
            session,
            project_id=project_id,
            kind="fact",
            title=str(args.get("title") or "Fact"),
            state="confirmed",
            run_id=run_id,
            worker=worker,
            payload={"detail": str(args.get("detail") or "")},
            asset_id=args.get("asset_id"),
            endpoint_id=args.get("endpoint_id"),
        )
        return {"ok": True, "summary": f"Recorded Fact #{node.id}: {node.title}", "data": {"node_id": node.id}}

    if name == "record_finding":
        title = str(args.get("title") or "").strip()
        category = str(args.get("category") or "General").strip()
        ep_id = args.get("endpoint_id")
        exch_id = args.get("exchange_id")
        quotes = [str(q) for q in (args.get("quotes") or []) if q]
        sev = str(args.get("severity") or "medium").lower()
        rationale = str(args.get("rationale") or "").strip()

        host, path_tpl = "", ""
        if ep_id:
            ep = session.get(Endpoint, int(ep_id))
            if ep:
                path_tpl = ep.path_template
                asset = session.get(Asset, ep.asset_id)
                if asset:
                    host = asset.host
        fp = compute_finding_fingerprint(category, title=title, rationale=rationale, host=host, path_template=path_tpl)
        if fp:
            dup = session.exec(select(Hypothesis).where(Hypothesis.project_id == project_id, Hypothesis.fingerprint == fp)).first()
            if dup:
                return {"ok": True, "summary": f"Duplicate of Hypothesis #{dup.id} ({fp})", "data": {"id": dup.id, "duplicate": True, "fingerprint": fp}}

        poe_level = "none"
        exch = session.get(Exchange, int(exch_id)) if exch_id else None
        if exch and quotes:
            poe_res = verify_verbatim_quotes(quotes, exchange_request=exch.request_ref, exchange_response=exch.response_ref)
            poe_level = poe_res["poe_level"]

        status = "confirmed" if (mode == "autonomous" and poe_level == "verified") else "hypothesis"
        h = Hypothesis(
            project_id=project_id,
            endpoint_id=int(ep_id) if ep_id else None,
            title=title[:240],
            category=category,
            rationale=f"[Impact: {sev.upper()}] {rationale}"[:2000],
            status=status,
            fingerprint=fp,
            poe_level=poe_level,
        )
        session.add(h)
        session.commit()
        session.refresh(h)

        if exch:
            ep_obj = session.get(Endpoint, exch.endpoint_id)
            asset_obj = session.get(Asset, ep_obj.asset_id) if ep_obj else None
            url = f"{asset_obj.scheme}://{asset_obj.host}{ep_obj.raw_path_example or ep_obj.path_template}" if (asset_obj and ep_obj) else ""
            snap = create_traffic_snapshot(session, project_id, exch, url=url, method=ep_obj.method if ep_obj else "GET")
            bind_snapshot_to_hypothesis(session, h.id, snap.id, role="supporting")

            # Auto-retest in autonomous mode to confirm reproducibility
            if mode == "autonomous" and url:
                m_req, u_req, hdrs_req, body_req = _parse_stored_request(exch.request_ref, ep_obj.method if ep_obj else "GET", url)
                rt = await safe_replay_request(project_id, u_req, method=m_req, headers=hdrs_req or None, body=body_req)
                if rt.get("allowed"):
                    rt_out = evaluate_retest_outcome(exch.status_code, exch.response_ref or "", int(rt.get("status_code") or 0), rt.get("response_body") or "", quotes=quotes)
                    h.retest_status = rt_out["retest_status"]
                    session.add(h)
                    session.commit()

        add_exploration_node(
            session,
            project_id=project_id,
            kind="finding",
            title=h.title,
            state="confirmed" if h.status == "confirmed" else "open",
            run_id=run_id,
            worker=worker,
            payload={"hypothesis_id": h.id, "poe_level": poe_level},
            endpoint_id=h.endpoint_id,
        )
        return {"ok": True, "summary": f"Recorded Hypothesis #{h.id} (status={h.status}, poe={poe_level})", "data": {"id": h.id, "status": h.status, "poe_level": poe_level, "fingerprint": fp}}

    if name == "record_coverage":
        res = record_coverage_entry(
            session,
            project_id=project_id,
            surface=str(args.get("surface") or ""),
            risk_area=str(args.get("risk_area") or ""),
            outcome=str(args.get("outcome") or "needs_follow_up"),
            evidence=str(args.get("evidence") or ""),
            reason=str(args.get("reason") or ""),
        )
        return {"ok": True, "summary": f"Coverage: {args.get('surface')} [{args.get('risk_area')}] -> {args.get('outcome')}", "data": res}

    if name == "dispatch_intent":
        node = add_exploration_node(
            session,
            project_id=project_id,
            kind="intent",
            title=str(args.get("title") or "Investigate target"),
            state="open",
            priority=int(args.get("priority") or 5),
            run_id=run_id,
            worker=worker,
            payload={"instructions": str(args.get("instructions") or "")},
            endpoint_id=args.get("endpoint_id"),
        )
        return {"ok": True, "summary": f"Dispatched Intent #{node.id}: {node.title}", "data": {"intent_id": node.id}}

    if name == "create_hypothesis":
        h = Hypothesis(
            project_id=project_id,
            endpoint_id=args.get("endpoint_id"),
            title=str(args.get("title") or "Untitled hypothesis"),
            category=str(args.get("category") or "Other"),
            rationale=str(args.get("rationale") or ""),
            status="hypothesis",
        )
        session.add(h)
        session.commit()
        session.refresh(h)
        return {
            "ok": True,
            "summary": f"Created Hypothesis #{h.id}: {h.title}",
            "data": {"id": h.id, "title": h.title, "category": h.category, "status": h.status},
        }

    return {"ok": False, "summary": f"Unknown tool: {name}", "data": {}}
