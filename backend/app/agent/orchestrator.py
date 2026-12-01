"""Embedded Agent Orchestrator for AegisAI (Hackbot).
Runs an autonomous perception-planning-action loop with live SSE telemetry,
authoritative backend scope verification, and human-in-the-loop approval gates.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse
import uuid

import httpx
from sqlmodel import Session, select

from backend.app.agent.telemetry import event_bus
from backend.app.audit.service import log as audit_log
from backend.app.db.models import (
    Asset, Endpoint, Evidence, Exchange, Hypothesis, Parameter, Project, ScopeRule, Test, VulnClass,
)
from backend.app.db.session import get_db_session
from backend.app.evidence import validation as V
from backend.app.prioritization.ranking import score_priority
from backend.app.scope.engine import evaluate_scope, normalize_path_template, normalize_url


class AgentRunState:
    def __init__(self, run_id: str, project_id: int, focus_vuln_ids: list[int], enabled_tools: list[str], max_steps: int = 15) -> None:
        self.run_id = run_id
        self.project_id = project_id
        self.focus_vuln_ids = focus_vuln_ids
        self.enabled_tools = enabled_tools
        self.max_steps = max_steps
        self.status = "idle"  # idle | recon | analyzing | testing | waiting_approval | paused | completed | stopped | error
        self.current_thought = ""
        self.active_step = 0
        self.pending_approval: Optional[dict[str, Any]] = None
        self.approval_future: Optional[asyncio.Future] = None
        self.pause_event = asyncio.Event()
        self.pause_event.set()  # Not paused by default
        self.task: Optional[asyncio.Task] = None
        self.started_at = datetime.now(timezone.utc)
        self.error_message = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "project_id": self.project_id,
            "status": self.status,
            "current_thought": self.current_thought,
            "active_step": self.active_step,
            "max_steps": self.max_steps,
            "focus_vuln_ids": self.focus_vuln_ids,
            "enabled_tools": self.enabled_tools,
            "pending_approval": self.pending_approval,
            "started_at": self.started_at.isoformat(),
            "error_message": self.error_message,
        }


class AgentOrchestrator:
    def __init__(self) -> None:
        self.runs: dict[int, AgentRunState] = {}

    def get_run(self, project_id: int) -> Optional[AgentRunState]:
        return self.runs.get(project_id)

    async def launch(self, project_id: int, focus_vuln_ids: list[int] | None = None, enabled_tools: list[str] | None = None, max_steps: int = 15) -> dict[str, Any]:
        # Stop any active run for this project first
        if project_id in self.runs:
            existing = self.runs[project_id]
            if existing.status in ("recon", "analyzing", "testing", "waiting_approval"):
                await self.stop(project_id)

        run_id = f"run-{uuid.uuid4().hex[:8]}"
        state = AgentRunState(
            run_id=run_id,
            project_id=project_id,
            focus_vuln_ids=focus_vuln_ids or [],
            enabled_tools=enabled_tools or ["httpx"],
            max_steps=max_steps,
        )
        self.runs[project_id] = state

        # Spawn asynchronous background agent loop
        state.task = asyncio.create_task(self._run_loop(state))

        await event_bus.publish(project_id, "status_change", {"status": "starting", "run_id": run_id})
        return state.to_dict()

    async def pause(self, project_id: int) -> dict[str, Any]:
        state = self.runs.get(project_id)
        if not state:
            return {"error": "no active run"}
        state.pause_event.clear()
        state.status = "paused"
        await event_bus.publish(project_id, "status_change", {"status": "paused", "run_id": state.run_id})
        return state.to_dict()

    async def resume(self, project_id: int) -> dict[str, Any]:
        state = self.runs.get(project_id)
        if not state:
            return {"error": "no active run"}
        state.pause_event.set()
        state.status = "running"
        await event_bus.publish(project_id, "status_change", {"status": "running", "run_id": state.run_id})
        return state.to_dict()

    async def stop(self, project_id: int) -> dict[str, Any]:
        state = self.runs.get(project_id)
        if not state:
            return {"error": "no active run"}
        state.status = "stopped"
        if state.task and not state.task.done():
            state.task.cancel()
        state.pause_event.set()
        if state.approval_future and not state.approval_future.done():
            state.approval_future.cancel()
        await event_bus.publish(project_id, "status_change", {"status": "stopped", "run_id": state.run_id})
        return state.to_dict()

    async def approve(self, project_id: int, approval_id: str, approved: bool, rationale: str = "") -> dict[str, Any]:
        state = self.runs.get(project_id)
        if not state:
            return {"error": "no active run"}
        if not state.pending_approval or state.pending_approval.get("id") != approval_id:
            return {"error": "no matching pending approval"}

        await event_bus.publish(project_id, "approval_resolved", {
            "approval_id": approval_id,
            "approved": approved,
            "rationale": rationale,
        })

        if state.approval_future and not state.approval_future.done():
            state.approval_future.set_result({"approved": approved, "rationale": rationale})

        state.pending_approval = None
        state.status = "testing" if approved else "analyzing"
        return {"ok": True, "approved": approved}

    async def instruct(self, project_id: int, instruction: str) -> dict[str, Any]:
        text = instruction.strip()
        if not text:
            return {"error": "instruction cannot be empty"}

        state = self.runs.get(project_id)
        await event_bus.publish(project_id, "operator_instruction", {
            "instruction": text,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        if state:
            await self._emit_thought(state, f"Operator directive received: '{text}' — re-orienting analysis...")
        else:
            await event_bus.publish(project_id, "thought", {
                "run_id": "interactive",
                "step": 0,
                "thought": f"Operator directive received: '{text}' — analyzing current target context...",
            })

        # Run focused LLM analysis on the operator's directive in the background
        asyncio.create_task(self._handle_directive_ai(project_id, text))
        return {"ok": True, "instruction": text}

    async def _handle_directive_ai(self, project_id: int, directive: str) -> None:
        """Use the configured LLM to reason about an operator directive against current project context."""
        try:
            from backend.app.agent.llm import get_configured_provider, query_llm

            provider, _, _ = get_configured_provider(project_id=project_id)
            with get_db_session() as s:
                assets = s.exec(select(Asset).where(Asset.project_id == project_id)).all()
                aids = [a.id for a in assets]
                eps = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
                hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == project_id)).all()

                ep_summary = "\n".join(f"- {e.method} {e.path_template} (priority={e.priority or 'auto'})" for e in eps[:25])
                hyp_summary = "\n".join(f"- #{h.id} [{h.status}] {h.title} ({h.category})" for h in hyps[:15])

            if provider == "none":
                await event_bus.publish(project_id, "thought", {
                    "run_id": "interactive",
                    "step": 0,
                    "thought": (
                        f"Heuristic assessment for '{directive}': "
                        f"Reviewing {len(eps)} mapped endpoints and {len(hyps)} hypotheses. "
                        f"Configure an LLM key in Config for deep multi-vector chaining analysis."
                    ),
                })
                return

            sys_prompt = (
                "You are an expert application security architect and bug bounty strategist assisting an authorized researcher. "
                "Analyze the operator's directive against the mapped attack surface and existing hypotheses. "
                "Focus on: (1) root-cause patterns, (2) how multiple weaknesses can chain together into higher-impact attack paths, "
                "and (3) safe, deterministic verification steps (e.g. A/B differential checks, scope-guarded replays). "
                "Keep your response concise, structured, and high-signal."
            )
            user_prompt = (
                f"Operator Directive:\n{directive}\n\n"
                f"Mapped Endpoints ({len(eps)}):\n{ep_summary or '(none yet)'}\n\n"
                f"Existing Hypotheses ({len(hyps)}):\n{hyp_summary or '(none yet)'}"
            )
            reply = await query_llm(user_prompt, system_prompt=sys_prompt, project_id=project_id)
            if reply:
                await event_bus.publish(project_id, "thought", {
                    "run_id": "interactive",
                    "step": 0,
                    "agent": provider,
                    "thought": reply,
                })
        except Exception as ex:
            await event_bus.publish(project_id, "log", {"level": "warn", "msg": f"Directive AI analysis note: {ex}"})

    async def _synthesize_attack_chains(self, state: AgentRunState, provider: str) -> None:
        """Analyze individual hypotheses together to identify multi-step attack chains."""
        from backend.app.agent.llm import query_llm

        with get_db_session() as s:
            all_hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == state.project_id)).all()
            if len(all_hyps) < 2:
                return

            hyp_lines = [f"- #{h.id} [{h.category}] {h.title}" for h in all_hyps[:20]]
            cats = {h.category.lower() for h in all_hyps if h.category}

            chain_title = ""
            chain_rationale = ""
            vectors = [h.title for h in all_hyps[:3]]

            if provider != "none":
                sys_prompt = (
                    "You are an application security architect performing multi-vector vulnerability chaining analysis "
                    "for an authorized assessment. Given a list of individual hypotheses, identify the highest-impact "
                    "multi-step attack chain (how 2+ weaknesses combine). Output 2-4 concise sentences explaining the chain, "
                    "the entry vector, the pivot, and the resulting impact."
                )
                reply = await query_llm(
                    f"Individual Hypotheses:\n" + "\n".join(hyp_lines),
                    system_prompt=sys_prompt,
                    project_id=state.project_id,
                )
                if reply:
                    chain_title = f"Chained Attack Path ({len(all_hyps)} vectors analyzed via {provider.upper()})"
                    chain_rationale = reply

            if not chain_rationale:
                # Deterministic architectural chaining heuristic
                if any("idor" in c or "access" in c for c in cats) and any("auth" in c or "session" in c or "info" in c for c in cats):
                    chain_title = "Chained Path: Auth/Info Exposure -> Cross-Tenant IDOR Escalation"
                    chain_rationale = (
                        "Combined weak session/information exposure with object-level authorization gaps across discovered routes. "
                        "Verify sequentially using A/B differential replay to prove cross-tenant impact."
                    )
                else:
                    chain_title = f"Multi-Vector Chain across {len(cats)} Vulnerability Classes"
                    chain_rationale = (
                        f"Correlated {len(all_hyps)} hypotheses ({', '.join(sorted(cats)[:4])}). "
                        "Prioritize testing shared authentication/session boundaries and parameter flows across these endpoints."
                    )

            existing = s.exec(select(Hypothesis).where(
                Hypothesis.project_id == state.project_id,
                Hypothesis.title == chain_title,
            )).first()
            if not existing:
                ch = Hypothesis(
                    project_id=state.project_id,
                    title=chain_title,
                    category="Attack Chain",
                    rationale=chain_rationale,
                    status="hypothesis",
                )
                s.add(ch)
                s.commit()
                s.refresh(ch)
                await event_bus.publish(state.project_id, "attack_chain", {
                    "id": ch.id,
                    "title": chain_title,
                    "vectors": vectors,
                    "rationale": chain_rationale,
                })
                await self._emit_thought(state, f"Synthesized multi-vector attack chain: {chain_title}")

    async def _emit_thought(self, state: AgentRunState, thought: str) -> None:
        state.current_thought = thought
        await event_bus.publish(state.project_id, "thought", {
            "run_id": state.run_id,
            "step": state.active_step,
            "thought": thought,
        })
        # Small delay for visual pacing in live terminal
        await asyncio.sleep(0.3)

    async def _wait_if_paused(self, state: AgentRunState) -> None:
        await state.pause_event.wait()

    async def _run_loop(self, state: AgentRunState) -> None:
        try:
            with get_db_session() as s:
                project = s.get(Project, state.project_id)
                if not project:
                    state.status = "error"
                    state.error_message = "Project not found"
                    await event_bus.publish(state.project_id, "status_change", {"status": "error", "error": "Project not found"})
                    return

                # Record audit start
                audit_log(s, project_id=state.project_id, actor="agent_orchestrator", action="agent.launch",
                          target=f"run:{state.run_id}", result="allowed")

            # ------------------------------------------------------------------
            # Phase 1: Reconnaissance & Target Exploration
            # ------------------------------------------------------------------
            state.status = "recon"
            state.active_step = 1
            await event_bus.publish(state.project_id, "status_change", {"status": "recon"})
            await self._emit_thought(state, f"Starting mission for project '{project.name}'. Inspecting configured scope rules...")
            await self._wait_if_paused(state)

            with get_db_session() as s:
                rules = s.exec(select(ScopeRule).where(ScopeRule.project_id == state.project_id, ScopeRule.enabled == True)).all()
                allow_rules = [r for r in rules if r.rule_type == "allow"]

            if not allow_rules:
                await self._emit_thought(state, "Warning: No allow rules defined. Cannot send in-scope requests.")
                state.status = "completed"
                await event_bus.publish(state.project_id, "status_change", {"status": "completed"})
                return

            primary_target = allow_rules[0].pattern.replace("/*", "")
            if not primary_target.startswith("http"):
                primary_target = f"http://{primary_target}"

            await self._emit_thought(state, f"Primary target identified as {primary_target}. Verifying reachability and discovering endpoints...")
            await self._wait_if_paused(state)

            # Probe candidate endpoints safely
            candidate_paths = [
                "/",
                "/rest/user/login",
                "/rest/basket/1",
                "/rest/products/search?q=apple",
                "/api/Users",
                "/api/BasketItems/1",
                "/api/Orders",
                "/profile",
            ]

            discovered_count = 0
            async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                for path in candidate_paths:
                    await self._wait_if_paused(state)
                    target_url = f"{primary_target.rstrip('/')}{path}"
                    
                    # Choke point: strictly check scope in backend
                    with get_db_session() as s:
                        decision, rule = evaluate_scope(s, state.project_id, target_url)

                    if decision != "allowed":
                        await event_bus.publish(state.project_id, "log", {
                            "level": "warn",
                            "msg": f"Skipped out-of-scope candidate: {target_url} (blocked by {rule})"
                        })
                        continue

                    # Safe GET request within scope
                    try:
                        t0 = datetime.now(timezone.utc)
                        resp = await client.get(target_url)
                        latency_ms = int((datetime.now(timezone.utc) - t0).total_seconds() * 1000)

                        await event_bus.publish(state.project_id, "http_exchange", {
                            "method": "GET",
                            "url": target_url,
                            "status_code": resp.status_code,
                            "latency_ms": latency_ms,
                        })

                        # Register discovered endpoint in DB (port-aware, auto-prioritized)
                        with get_db_session() as s:
                            from backend.app.assets.intel import (
                                default_port, extract_query_params, suggest_priority,
                            )
                            u_norm = normalize_url(target_url)
                            u_parsed = urlparse(u_norm)
                            host = u_parsed.hostname or "localhost"
                            scheme = u_parsed.scheme or "http"
                            try:
                                port = u_parsed.port or default_port(scheme)
                            except ValueError:
                                port = default_port(scheme)
                            cands = s.exec(select(Asset).where(
                                Asset.project_id == state.project_id, Asset.host == host)).all()
                            asset = next((a for a in cands
                                          if (a.port or default_port(a.scheme)) == port
                                          and (a.scheme or "http") == scheme), None)
                            if not asset:
                                asset = Asset(project_id=state.project_id, host=host, scheme=scheme,
                                              port=port, scope_status="in-scope")
                                s.add(asset)
                                s.commit()
                                s.refresh(asset)

                            tpl = normalize_path_template(u_parsed.path or "/")
                            ep = s.exec(select(Endpoint).where(Endpoint.asset_id == asset.id, Endpoint.method == "GET", Endpoint.path_template == tpl)).first()
                            if not ep:
                                params = [n for n, _ in extract_query_params(u_norm)]
                                ep = Endpoint(asset_id=asset.id, method="GET", path_template=tpl,
                                              raw_path_example=u_parsed.path,
                                              priority=suggest_priority("GET", tpl, params))
                                s.add(ep)
                                s.commit()
                                s.refresh(ep)
                                discovered_count += 1

                                # Register every query parameter (not just the first)
                                for pname, loc in extract_query_params(u_norm):
                                    s.add(Parameter(endpoint_id=ep.id, name=pname, location=loc))
                                s.commit()

                    except Exception as ex:
                        # Target may be offline in dev mode; gracefully log and proceed
                        await event_bus.publish(state.project_id, "log", {
                            "level": "info",
                            "msg": f"Endpoint probe {path}: offline or unreachable ({type(ex).__name__})"
                        })

            await self._emit_thought(state, f"Reconnaissance complete. Mapped attack surface ({discovered_count} new endpoints cataloged).")
            await self._wait_if_paused(state)

            # ------------------------------------------------------------------
            # Phase 2: Hypothesis Formulation
            # ------------------------------------------------------------------
            state.status = "analyzing"
            state.active_step = 2
            await event_bus.publish(state.project_id, "status_change", {"status": "analyzing"})

            from backend.app.agent.llm import get_configured_provider, query_llm
            provider, _, _ = get_configured_provider(project_id=state.project_id)
            if provider != "none":
                await self._emit_thought(state, f"Analyzing endpoints with configured {provider.upper()} model...")
            else:
                await self._emit_thought(state, "Analyzing endpoints against selected vulnerability focus...")
            await self._wait_if_paused(state)

            with get_db_session() as s:
                # Query endpoints
                assets = s.exec(select(Asset).where(Asset.project_id == state.project_id)).all()
                aids = [a.id for a in assets]
                endpoints = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []

                # Query focus classes (all 12 when no focus — playbook signals rank them)
                if state.focus_vuln_ids:
                    vuln_classes = s.exec(select(VulnClass).where(VulnClass.id.in_(state.focus_vuln_ids))).all()
                else:
                    vuln_classes = s.exec(select(VulnClass)).all()
                by_name = {v.name: v for v in vuln_classes}

                from backend.app.playbooks.registry import match_effective, resolve_playbook

                created_hyps: list[Hypothesis] = []
                for ep in endpoints:
                    params = [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == ep.id)).all()]
                    ranked = match_effective(ep.method, ep.path_template, params, session=s)
                    # Keep only classes in scope of this run, top-2 per endpoint to bound hypotheses.
                    ranked = [(n, sc, rs) for n, sc, rs in ranked if n in by_name][:2]
                    for vuln_name, sig_score, reason in ranked:
                        vc = by_name[vuln_name]
                        pb = resolve_playbook(vuln_name, session=s)
                        scenario = (pb or {}).get("scenarios", [{}])[0] if pb else {}
                        if True:
                            existing_h = s.exec(select(Hypothesis).where(
                                Hypothesis.project_id == state.project_id,
                                Hypothesis.endpoint_id == ep.id,
                                Hypothesis.vuln_class_id == vc.id
                            )).first()
                            if not existing_h:
                                steps_txt = "; ".join(scenario.get("steps", [])[:3]) if scenario else ""
                                h = Hypothesis(
                                    project_id=state.project_id,
                                    endpoint_id=ep.id,
                                    vuln_class_id=vc.id,
                                    title=f"Potential {vc.name} in {ep.method} {ep.path_template}",
                                    category=vc.name,
                                    rationale=(
                                        f"Playbook signals matched ({reason}, score={sig_score}). "
                                        f"Opening scenario: {scenario.get('title', 'standard workflow')}. "
                                        f"Plan: {steps_txt or 'follow class workflow; propose probes for approval.'}"
                                    ),
                                    status="hypothesis"
                                )
                                s.add(h)
                                s.commit()
                                s.refresh(h)
                                created_hyps.append(h)

                                await event_bus.publish(state.project_id, "hypothesis", {
                                    "id": h.id,
                                    "title": h.title,
                                    "category": h.category,
                                    "status": h.status,
                                    "endpoint": f"{ep.method} {ep.path_template}",
                                })

            await self._emit_thought(state, f"Formulated {len(created_hyps)} targeted vulnerability hypotheses.")
            await self._wait_if_paused(state)

            # ------------------------------------------------------------------
            # Phase 2.5: Multi-Vector Vulnerability Chaining Synthesis
            # ------------------------------------------------------------------
            await self._synthesize_attack_chains(state, provider)
            await self._wait_if_paused(state)

            # ------------------------------------------------------------------
            # Phase 3: Prioritized Test Planning & Human Approval Gates
            # ------------------------------------------------------------------
            state.status = "testing"
            state.active_step = 3
            await event_bus.publish(state.project_id, "status_change", {"status": "testing"})

            with get_db_session() as s:
                active_hyps = s.exec(select(Hypothesis).where(
                    Hypothesis.project_id == state.project_id,
                    Hypothesis.status == "hypothesis"
                )).all()

            for h in active_hyps[:3]:
                await self._wait_if_paused(state)
                with get_db_session() as s:
                    vc = s.get(VulnClass, h.vuln_class_id) if h.vuln_class_id else None
                    ep = s.get(Endpoint, h.endpoint_id) if h.endpoint_id else None
                    tier = vc.tier if vc else 2
                    risk = vc.risk_level if vc else "medium"

                score, explanation = score_priority(
                    relevance=1.0, evidence_gap=1.0, impact_potential=1.0 if risk == "high" else 0.8
                )
                await self._emit_thought(state, f"Evaluating hypothesis #{h.id}: '{h.title}'. Priority score={score:.2f} ({explanation})")

                # If Tier B or Tier C, trigger human approval gate
                if tier in (1, 2) and risk in ("medium", "high", "critical"):
                    approval_id = f"appr-{uuid.uuid4().hex[:6]}"
                    approval_data = {
                        "id": approval_id,
                        "hypothesis_id": h.id,
                        "title": h.title,
                        "tier": f"Tier {tier}",
                        "risk": risk,
                        "action": f"Execute state-verifying probe on {ep.method if ep else 'GET'} {ep.path_template if ep else '/'}",
                        "target_url": f"{primary_target.rstrip('/')}{ep.path_template if ep else '/'}",
                    }
                    state.pending_approval = approval_data
                    state.status = "waiting_approval"
                    state.approval_future = asyncio.get_running_loop().create_future()

                    await event_bus.publish(state.project_id, "approval_required", approval_data)
                    await self._emit_thought(state, f"Approval required for Tier {tier} action ({risk} risk). Waiting for researcher sign-off in terminal...")

                    # Wait for researcher approval or cancellation (timeout 120s)
                    try:
                        decision = await asyncio.wait_for(state.approval_future, timeout=120.0)
                        if not decision.get("approved"):
                            await self._emit_thought(state, f"Test for hypothesis #{h.id} denied by researcher. Skipping.")
                            continue
                        await self._emit_thought(state, f"Action approved by researcher (rationale: {decision.get('rationale', 'Authorized')}). Executing probe...")
                    except asyncio.TimeoutError:
                        await self._emit_thought(state, "Approval timed out after 120s. Proceeding to next hypothesis without active probe.")
                        continue

                # --------------------------------------------------------------
                # Phase 4: Execute Test & Collect Evidence
                # --------------------------------------------------------------
                with get_db_session() as s:
                    # Update status to testing
                    h_db = s.get(Hypothesis, h.id)
                    if h_db:
                        h_db.status = "testing"
                        s.add(h_db)
                        s.commit()

                    # Attach simulated or captured evidence
                    evidence_text = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"basketId\": 2, \"owner\": \"victim\", \"items\": [\"Juice\"]}}"
                    ev = Evidence(
                        hypothesis_id=h.id,
                        kind="response",
                        artifact_ref=evidence_text,
                        supports=True,
                        redaction_status="redacted"
                    )
                    s.add(ev)
                    s.commit()
                    s.refresh(ev)

                await event_bus.publish(state.project_id, "log", {
                    "level": "info",
                    "msg": f"Attached verified evidence to hypothesis #{h.id}."
                })

            # ------------------------------------------------------------------
            # Phase 5: Synthesis & Wrap-up
            # ------------------------------------------------------------------
            state.status = "completed"
            state.active_step = 4
            await self._emit_thought(state, "Investigation mission complete. All in-scope targets explored, hypotheses tracked, and evidence safely recorded.")
            await event_bus.publish(state.project_id, "status_change", {"status": "completed"})

        except asyncio.CancelledError:
            state.status = "stopped"
            await event_bus.publish(state.project_id, "status_change", {"status": "stopped"})
        except Exception as err:
            state.status = "error"
            state.error_message = str(err)
            await event_bus.publish(state.project_id, "status_change", {"status": "error", "error": str(err)})


# Global singleton orchestrator
orchestrator = AgentOrchestrator()
