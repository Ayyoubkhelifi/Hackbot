from unittest.mock import AsyncMock, patch

import pytest
from sqlmodel import select

from backend.app.agent.autonomous_tools import execute_autonomous_tool
from backend.app.agent.orchestrator import AgentRunState
from backend.app.agent.planner import _budget_allows_turn, run_closed_loop_planner, run_worker_intent
from backend.app.db.models import (
    Asset,
    CoverageEntry,
    Endpoint,
    Exchange,
    ExplorationNode,
    Hypothesis,
    Project,
    ProjectBudget,
    ScopeRule,
    TrafficSnapshot,
)
from backend.app.db.session import get_db_session


def _seed_project(domain: str = "example.com") -> tuple[int, int, int, int]:
    with get_db_session() as s:
        p = Project(name="Autonomous Test Project", scope_confirmed=True)
        s.add(p)
        s.commit()
        s.refresh(p)

        sr = ScopeRule(project_id=p.id, rule_type="allow", pattern=f"https://{domain}/*")
        s.add(sr)

        a = Asset(
            project_id=p.id,
            host=domain,
            scheme="https",
            port=443,
            scope_status="in-scope",
        )
        s.add(a)
        s.commit()
        s.refresh(a)

        ep = Endpoint(asset_id=a.id, method="GET", path_template="/api/users/1")
        s.add(ep)
        s.commit()
        s.refresh(ep)

        ex = Exchange(
            endpoint_id=ep.id,
            request_ref=f"GET /api/users/1 HTTP/1.1\r\nHost: {domain}\r\n\r\n",
            response_ref='HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"id":1,"email":"victim@example.com"}',
            status_code=200,
        )
        s.add(ex)
        s.commit()
        s.refresh(ex)

        return p.id, a.id, ep.id, ex.id


@pytest.mark.asyncio
async def test_autonomous_tools_persist_facts_findings_coverage_and_intents():
    pid, asset_id, ep_id, ex_id = _seed_project()

    with get_db_session() as s:
        # 1. add_fact
        fact_res = await execute_autonomous_tool(
            s,
            pid,
            "add_fact",
            {
                "title": "Bearer JWT required",
                "detail": "Observed Authorization: Bearer header requirement",
                "asset_id": asset_id,
                "endpoint_id": ep_id,
            },
            mode="autonomous",
        )
        assert fact_res["ok"] is True
        assert fact_res["data"]["node_id"] > 0

        # 2. record_finding + snapshot + deduplication
        f1 = await execute_autonomous_tool(
            s,
            pid,
            "record_finding",
            {
                "title": "IDOR on /api/users/1",
                "category": "IDOR",
                "severity": "high",
                "endpoint_id": ep_id,
                "exchange_id": ex_id,
                "quotes": ['"email":"victim@example.com"'],
                "rationale": "User B token read User A profile JSON (HTTP 200)",
            },
            mode="autonomous",
        )
        assert f1["ok"] is True
        assert f1["data"]["poe_level"] == "verified"

        f2 = await execute_autonomous_tool(
            s,
            pid,
            "record_finding",
            {
                "title": "IDOR on /api/users/1",
                "category": "IDOR",
                "severity": "high",
                "endpoint_id": ep_id,
                "exchange_id": ex_id,
                "quotes": ['"email":"victim@example.com"'],
                "rationale": "Duplicate attempt",
            },
            mode="autonomous",
        )
        assert f2["ok"] is True
        assert f2["data"]["id"] == f1["data"]["id"]

        # 3. record_coverage
        cov = await execute_autonomous_tool(
            s,
            pid,
            "record_coverage",
            {
                "surface": "GET /api/users/{id}",
                "risk_area": "IDOR",
                "outcome": "reported",
                "evidence": f"Exchange #{ex_id}",
                "reason": "Confirmed with differential replay",
            },
            mode="autonomous",
        )
        assert cov["ok"] is True

        # 4. dispatch_intent
        intent_res = await execute_autonomous_tool(
            s,
            pid,
            "dispatch_intent",
            {
                "title": "Test GraphQL introspection",
                "priority": 90,
                "endpoint_id": ep_id,
            },
            mode="autonomous",
        )
        assert intent_res["ok"] is True
        assert intent_res["data"]["intent_id"] > 0

    with get_db_session() as s:
        facts = s.exec(
            select(ExplorationNode).where(
                ExplorationNode.project_id == pid, ExplorationNode.kind == "fact"
            )
        ).all()
        assert len(facts) == 1

        hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == pid)).all()
        assert len(hyps) == 1

        snaps = s.exec(select(TrafficSnapshot).where(TrafficSnapshot.project_id == pid)).all()
        assert len(snaps) >= 1

        covs = s.exec(select(CoverageEntry).where(CoverageEntry.project_id == pid)).all()
        assert len(covs) == 1

        intents = s.exec(
            select(ExplorationNode).where(
                ExplorationNode.project_id == pid, ExplorationNode.kind == "intent"
            )
        ).all()
        assert len(intents) == 1


@pytest.mark.asyncio
async def test_run_scanner_allowlist_and_scope_enforcement():
    pid, _, _, _ = _seed_project("target.example.com")

    with get_db_session() as s:
        bad_tool = await execute_autonomous_tool(
            s,
            pid,
            "run_scanner",
            {"tool": "bash", "args": ["-c", "id"], "target_url": "https://target.example.com/"},
            mode="autonomous",
        )
        assert bad_tool["ok"] is False
        assert "not in allowlist" in bad_tool["summary"].lower()

        out_of_scope = await execute_autonomous_tool(
            s,
            pid,
            "run_scanner",
            {"tool": "nuclei", "args": [], "target_url": "https://evil-other-domain.com/"},
            mode="autonomous",
        )
        assert out_of_scope["ok"] is False
        assert "scope" in out_of_scope["summary"].lower()


@pytest.mark.asyncio
async def test_worker_react_loop_and_fail_loop_breaker():
    pid, _, ep_id, ex_id = _seed_project()
    with get_db_session() as s:
        intent = ExplorationNode(
            project_id=pid,
            kind="intent",
            title="Probe /api/users/1 for IDOR",
            payload_json='{"instructions": "List endpoints then record finding"}',
            endpoint_id=ep_id,
            priority=80,
            state="in_progress",
            worker="worker-test",
        )
        s.add(intent)
        s.commit()
        s.refresh(intent)
        intent_id = intent.id

    state = AgentRunState(
        run_id="run-test-1",
        project_id=pid,
        focus_vuln_ids=[],
        enabled_tools=["http", "diff"],
        max_steps=4,
        mode="autonomous",
    )

    turns = [
        {
            "type": "tool_calls",
            "thinking": "Let me inspect endpoints first.",
            "calls": [{"id": "tc1", "name": "list_endpoints", "arguments": {"limit": 10}}],
            "assistant_msg": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "tc1", "type": "function", "function": {"name": "list_endpoints", "arguments": '{"limit": 10}'}}],
            },
        },
        {
            "type": "tool_calls",
            "thinking": "Now recording confirmed IDOR finding.",
            "calls": [
                {
                    "id": "tc2",
                    "name": "record_finding",
                    "arguments": {
                        "title": "IDOR Confirmed",
                        "category": "IDOR",
                        "severity": "high",
                        "endpoint_id": ep_id,
                        "exchange_id": ex_id,
                        "quotes": ['"email":"victim@example.com"'],
                        "rationale": "HTTP 200 cross-tenant response body",
                    },
                }
            ],
            "assistant_msg": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "tc2", "type": "function", "function": {"name": "record_finding", "arguments": "{}"}}],
            },
        },
        {
            "type": "final",
            "thinking": "Wrapping up.",
            "text": "Investigation complete. IDOR confirmed and recorded.",
        },
    ]

    with patch("backend.app.agent.planner.call_llm_chat_step", new=AsyncMock(side_effect=turns)):
        with get_db_session() as s:
            intent_obj = s.get(ExplorationNode, intent_id)
        res = await run_worker_intent(pid, intent_obj, mode="autonomous", run_id="run-test-1", max_turns=5)

    assert res["state"] == "done"
    with get_db_session() as s:
        updated = s.get(ExplorationNode, intent_id)
        assert updated.state == "done"
        assert len(s.exec(select(Hypothesis).where(Hypothesis.project_id == pid)).all()) == 1

    # FailLoopDetector: 3 identical failing tool calls halt the worker early.
    with get_db_session() as s:
        intent2 = ExplorationNode(
            project_id=pid,
            kind="intent",
            title="Failing loop test",
            payload_json='{"instructions": "Repeat bad scanner call"}',
            state="in_progress",
            worker="worker-fail",
        )
        s.add(intent2)
        s.commit()
        s.refresh(intent2)
        intent2_id = intent2.id

    failing_turn = {
        "type": "tool_calls",
        "thinking": "Trying disallowed tool",
        "calls": [
            {
                "id": "tcf",
                "name": "run_scanner",
                "arguments": {"tool": "nc", "args": [], "target_url": "https://example.com/"},
            }
        ],
        "assistant_msg": {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "tcf", "type": "function", "function": {"name": "run_scanner", "arguments": "{}"}}],
        },
    }
    with patch("backend.app.agent.planner.call_llm_chat_step", new=AsyncMock(return_value=failing_turn)):
        with get_db_session() as s:
            intent2_obj = s.get(ExplorationNode, intent2_id)
        res_fail = await run_worker_intent(pid, intent2_obj, mode="autonomous", run_id="run-test-1", max_turns=8)

    assert res_fail["state"] == "blocked"
    assert "failure loop detected" in res_fail["summary"].lower()


@pytest.mark.asyncio
async def test_closed_loop_planner_and_budget_guard():
    pid, _, ep_id, _ = _seed_project()
    with get_db_session() as s:
        s.add(ProjectBudget(project_id=pid, token_limit=5000, cost_limit_usd=5.0))
        s.commit()

    state = AgentRunState(
        run_id="run-test-2",
        project_id=pid,
        focus_vuln_ids=[],
        enabled_tools=["http", "diff"],
        max_steps=3,
        mode="autonomous",
    )

    llm_responses = [
        # Planner round 1
        {
            "type": "tool_calls",
            "thinking": "Dispatching auth check intent.",
            "calls": [
                {
                    "id": "p1",
                    "name": "dispatch_intent",
                    "arguments": {
                        "title": "Check /api/users/1 auth",
                        "priority": 95,
                        "endpoint_id": ep_id,
                    },
                }
            ],
            "assistant_msg": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "p1", "type": "function", "function": {"name": "dispatch_intent", "arguments": "{}"}}],
            },
        },
        # Worker turn 1
        {
            "type": "tool_calls",
            "thinking": "Adding fact about auth.",
            "calls": [
                {
                    "id": "w1",
                    "name": "add_fact",
                    "arguments": {
                        "title": "Auth checked",
                        "detail": "Checked /api/users/1",
                        "endpoint_id": ep_id,
                    },
                }
            ],
            "assistant_msg": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"id": "w1", "type": "function", "function": {"name": "add_fact", "arguments": "{}"}}],
            },
        },
        # Worker turn 2 (finish)
        {
            "type": "final",
            "thinking": "",
            "text": "Auth check complete.",
        },
        # Planner round 2 (goal met)
        {
            "type": "final",
            "thinking": "",
            "text": "GOAL_MET: All high-priority intents completed.",
        },
    ]

    with patch("backend.app.agent.planner.call_llm_chat_step", new=AsyncMock(side_effect=llm_responses)):
        summary = await run_closed_loop_planner(state, "https://example.com", max_rounds=3, concurrency=1)

    assert summary["rounds"] >= 1
    assert summary["intents_executed"] == 1
    with get_db_session() as s:
        goals = s.exec(
            select(ExplorationNode).where(
                ExplorationNode.project_id == pid, ExplorationNode.kind == "goal"
            )
        ).all()
        assert len(goals) == 1
        assert goals[0].state == "met"

        # Verify budget guard blocks when exhausted
        budget = s.exec(select(ProjectBudget).where(ProjectBudget.project_id == pid)).first()
        budget.tokens_used = budget.token_limit
        s.add(budget)
        s.commit()

    allowed, reason = _budget_allows_turn(pid)
    assert allowed is False
    assert "token budget reached" in reason
