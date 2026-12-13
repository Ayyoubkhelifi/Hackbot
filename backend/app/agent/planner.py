"""Closed-Loop Event-Driven Planner & Multi-Turn Worker Engine (ARTEX-parity+).

Replaces single-pass JSON discovery with:
1. Goal Decomposition -> ExplorationNode(kind='goal')
2. Planner Wake-Ups -> reads ExplorationGraph + CoverageLedger + ProjectBudget ->
   dispatches prioritized ExplorationNode(kind='intent') tasks
3. Parallel Multi-Turn Workers -> claim intents, run ReAct tool loops
   (http_request, ab_differential_test, browser_navigate_capture, run_skill,
   run_scanner, add_fact, record_finding, record_coverage, search_worker_traces),
   guarded by FailLoopDetector, PollLoopDetector, compact_context_messages,
   and ProjectBudget forced wrap-up.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from typing import Any

from sqlmodel import select

from backend.app.agent.autonomous_tools import execute_autonomous_tool
from backend.app.agent.chat_tools import call_llm_chat_step
from backend.app.agent.exploration import (
    add_exploration_edge,
    add_exploration_node,
    claim_next_intent,
    compact_context_messages,
    get_exploration_graph,
)
from backend.app.agent.guards import FailLoopDetector, PollLoopDetector
from backend.app.agent.telemetry import event_bus
from backend.app.db.models import ExplorationNode, ProjectBudget, ScopeRule
from backend.app.db.session import get_db_session
from backend.app.prioritization.coverage_ledger import compute_coverage_ledger


def _budget_allows_turn(project_id: int) -> tuple[bool, str]:
    """Check ProjectBudget; returns (allowed, reason)."""
    with get_db_session() as s:
        b = s.exec(select(ProjectBudget).where(ProjectBudget.project_id == project_id)).first()
        if not b:
            return True, ""
        if b.token_limit > 0 and b.tokens_used >= b.token_limit:
            return False, f"token budget reached ({b.tokens_used}/{b.token_limit})"
        if b.cost_limit_usd > 0 and b.cost_used_usd >= b.cost_limit_usd:
            return False, f"cost budget reached (${b.cost_used_usd:.2f}/${b.cost_limit_usd:.2f})"
    return True, ""


async def run_worker_intent(
    project_id: int,
    intent_node: ExplorationNode,
    mode: str = "autonomous",
    run_id: str = "",
    worker_name: str = "worker-1",
    max_turns: int = 16,
) -> dict[str, Any]:
    """Execute one claimed intent node via a multi-turn ReAct tool-calling loop."""
    fail_guard = FailLoopDetector(threshold=3)
    poll_guard = PollLoopDetector(threshold=4)

    with get_db_session() as s:
        rules = s.exec(select(ScopeRule).where(ScopeRule.project_id == project_id)).all()
        scope_str = ", ".join(f"{r.rule_type}:{r.pattern}" for r in rules[:10]) or "none"

    sys_prompt = (
        f"You are {worker_name}, an autonomous security testing worker for project #{project_id}.\n"
        f"Scope: {scope_str}.\n"
        "Use your tools (list_endpoints, list_hypotheses, get_traffic, http_request, ab_differential_test, "
        "refresh_auth, browser_navigate_capture, browser_interact, run_skill, run_scanner, search_worker_traces, add_fact, "
        "record_finding, record_coverage) to thoroughly test your assigned intent.\n"
        "Adapt payloads when blocked or redirected. Record concrete facts, findings with verbatim "
        "POE quotes + exchange_id, and coverage outcomes before finishing."
    )

    messages: list[dict[str, Any]] = [
        {
            "role": "user",
            "content": (
                f"Execute Intent #{intent_node.id}: {intent_node.title}\n"
                f"Details: {intent_node.payload_json}"
            ),
        }
    ]

    summary = ""
    final_state = "done"

    for turn in range(1, max_turns + 1):
        ok_budget, reason = _budget_allows_turn(project_id)
        if not ok_budget:
            summary = f"Worker wrap-up: {reason}"
            break

        messages = compact_context_messages(messages, max_chars=24000, keep_recent=6)
        step = None
        last_llm_err = ""
        for attempt in range(1, 4):
            try:
                step = await call_llm_chat_step(messages, sys_prompt, project_id=project_id)
                break
            except Exception as ex:
                last_llm_err = str(ex)
                if attempt < 3:
                    await event_bus.publish(project_id, "log", {
                        "level": "warn",
                        "msg": f"[{worker_name}] LLM error on turn {turn} (retry {attempt}/3): {last_llm_err[:160]}",
                    })
                    await asyncio.sleep(1.5 * attempt)
        if step is None:
            final_state = "blocked"
            summary = f"LLM error on turn {turn}: {last_llm_err}"
            break

        if step.get("thinking"):
            await event_bus.publish(project_id, "thought", {
                "agent": worker_name,
                "step": turn,
                "thought": step["thinking"][:600],
            })

        if step.get("type") == "tool_calls":
            messages.append(step["assistant_msg"])
            loop_broken = False
            for tc in step["calls"]:
                tc_name = tc["name"]
                tc_args = tc["arguments"]
                await event_bus.publish(project_id, "log", {
                    "level": "info",
                    "msg": f"[{worker_name}] {tc_name}({json.dumps(tc_args)[:120]})",
                })
                with get_db_session() as s:
                    t_out = await execute_autonomous_tool(
                        s, project_id, tc_name, tc_args, mode=mode, run_id=run_id, worker=worker_name
                    )
                if f_alert := fail_guard.record_result(tc_name, tc_args, t_out.get("summary", ""), not t_out.get("ok")):
                    summary = f_alert.message
                    final_state = "blocked"
                    loop_broken = True
                    break
                if p_alert := poll_guard.record_poll(tc_name, tc_args, t_out.get("summary", "")):
                    summary = p_alert.message
                    final_state = "blocked"
                    loop_broken = True
                    break
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "name": tc_name,
                    "content": json.dumps(t_out)[:6000],
                })
            if loop_broken:
                break
            continue

        summary = step.get("text") or "Completed intent."
        break

    with get_db_session() as s:
        node = s.get(ExplorationNode, intent_node.id)
        if node:
            node.state = final_state
            node.updated_at = datetime.now(timezone.utc)
            s.add(node)
            s.commit()

    return {"intent_id": intent_node.id, "state": final_state, "summary": summary}


async def run_closed_loop_planner(
    state: Any,
    primary_target: str,
    max_rounds: int = 3,
    concurrency: int = 2,
) -> dict[str, Any]:
    """Closed-loop Planner -> Frontier Intents -> Parallel Workers -> Write-Back."""
    project_id = state.project_id
    run_id = state.run_id
    mode = state.mode

    with get_db_session() as s:
        goal_node = add_exploration_node(
            s,
            project_id=project_id,
            kind="goal",
            title=f"Assess {primary_target} ({mode})",
            state="open",
            run_id=run_id,
            worker="planner",
        )

    rounds_done = 0
    intents_executed = 0

    for rnd in range(1, max_rounds + 1):
        if state.status == "stopped":
            break
        ok_budget, reason = _budget_allows_turn(project_id)
        if not ok_budget:
            await event_bus.publish(project_id, "thought", {
                "agent": "planner",
                "thought": f"Entering forced wrap-up: {reason}",
            })
            break

        with get_db_session() as s:
            graph = get_exploration_graph(s, project_id)
            ledger = compute_coverage_ledger(s, project_id)

        planner_sys = (
            "You are the HackBot Planner. Inspect the Exploration Graph and Coverage Ledger, "
            "then either dispatch 1..3 high-value exploration intents using `dispatch_intent` "
            "for uncovered attack surfaces, OR respond with 'GOAL_MET' if sufficient testing is complete."
        )
        planner_user = (
            f"Round {rnd}/{max_rounds} | Target: {primary_target}\n"
            f"Graph nodes: {len(graph['nodes'])}, edges: {len(graph['edges'])}\n"
            f"Coverage completeness: {ledger['completeness_pct']}%, gaps: {ledger['gap_count']}\n"
            f"Top gaps: {json.dumps(ledger['gaps'][:6])}"
        )

        try:
            p_step = await call_llm_chat_step(
                [{"role": "user", "content": planner_user}],
                planner_sys,
                project_id=project_id,
            )
        except Exception:
            break

        dispatched_any = False
        if p_step.get("type") == "tool_calls":
            with get_db_session() as s:
                for tc in p_step["calls"]:
                    if tc["name"] == "dispatch_intent":
                        res = await execute_autonomous_tool(
                            s, project_id, "dispatch_intent", tc["arguments"], mode=mode, run_id=run_id, worker="planner"
                        )
                        iid = res.get("data", {}).get("intent_id")
                        if iid:
                            add_exploration_edge(s, project_id, goal_node.id, iid, rel="spawns")
                            dispatched_any = True

        # Claim up to `concurrency` open intents and execute in parallel
        claimed: list[ExplorationNode] = []
        with get_db_session() as s:
            for idx in range(concurrency):
                it = claim_next_intent(s, project_id, worker=f"worker-{idx+1}")
                if not it:
                    break
                claimed.append(it)

        if not claimed:
            if not dispatched_any:
                break
            continue

        rounds_done += 1
        results = await asyncio.gather(*(
            run_worker_intent(project_id, it, mode=mode, run_id=run_id, worker_name=f"worker-{i+1}")
            for i, it in enumerate(claimed)
        ))
        intents_executed += len(results)

    with get_db_session() as s:
        g = s.get(ExplorationNode, goal_node.id)
        if g:
            g.state = "met"
            g.updated_at = datetime.now(timezone.utc)
            s.add(g)
            s.commit()

    return {"rounds": rounds_done, "intents_executed": intents_executed}
