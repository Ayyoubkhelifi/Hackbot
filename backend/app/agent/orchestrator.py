"""Embedded Agent Orchestrator for AegisAI (Hackbot).
Runs an autonomous perception-planning-action loop with live SSE telemetry,
authoritative backend scope verification, and human-in-the-loop approval gates.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import re
from typing import Any, Optional
from urllib.parse import urlparse
import uuid

import httpx
from sqlmodel import Session, select

from backend.app.agent.telemetry import event_bus
from backend.app.audit.service import log as audit_log
from backend.app.db.models import (
    Asset, Endpoint, Evidence, Exchange, Finding, Hypothesis, Parameter, Project, ScopeRule, Test, VulnClass,
)
from backend.app.db.session import get_db_session
from backend.app.evidence import validation as V
from backend.app.prioritization.ranking import score_priority
from backend.app.scope.engine import evaluate_scope, normalize_path_template, normalize_url


class AgentRunState:
    def __init__(
        self,
        run_id: str,
        project_id: int,
        focus_vuln_ids: list[int],
        enabled_tools: list[str],
        max_steps: int = 15,
        mode: str = "supervised",
    ) -> None:
        self.run_id = run_id
        self.project_id = project_id
        self.focus_vuln_ids = focus_vuln_ids
        self.enabled_tools = enabled_tools
        self.max_steps = max_steps
        self.mode = mode if mode in ("supervised", "autonomous") else "supervised"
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
            "mode": self.mode,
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

    async def launch(
        self,
        project_id: int,
        focus_vuln_ids: list[int] | None = None,
        enabled_tools: list[str] | None = None,
        max_steps: int = 15,
        mode: str = "supervised",
    ) -> dict[str, Any]:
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
            mode=mode,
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
                "You are an expert application security architect and senior bug bounty strategist assisting an authorized researcher. "
                "Analyze the operator's directive thoroughly against the mapped attack surface and existing hypotheses. "
                "DO NOT abbreviate, skip steps, or stop at surface-level observations. "
                "Focus on: (1) hidden/complex root-cause patterns (business logic, state machines, auth/tenant boundaries, parser differentials, race conditions), "
                "(2) chaining 2+ weaknesses together to elevate impact to maximum severity, "
                "and (3) concrete, scope-guarded verification steps (A/B differential checks, parameter/header comparisons). "
                "Provide a complete, detailed, structured analysis."
            )
            user_prompt = (
                f"Operator Directive:\n{directive}\n\n"
                f"Mapped Endpoints ({len(eps)}):\n{ep_summary or '(none yet)'}\n\n"
                f"Existing Hypotheses ({len(hyps)}):\n{hyp_summary or '(none yet)'}"
            )
            reply = await query_llm(user_prompt, system_prompt=sys_prompt, project_id=project_id, max_tokens=3000)
            if reply:
                await event_bus.publish(project_id, "thought", {
                    "run_id": "interactive",
                    "step": 0,
                    "agent": provider,
                    "thought": reply,
                })
        except Exception as ex:
            await event_bus.publish(project_id, "log", {"level": "warn", "msg": f"Directive AI analysis note: {ex}"})

    @staticmethod
    def _parse_json_list(raw: str) -> list[dict[str, Any]]:
        """Extract a JSON array of objects from an LLM response (handles markdown fences)."""
        if not raw:
            return []
        cleaned = raw.strip()
        fence = re.search(r"```(?:json)?\s*(\[[\s\S]*?\])\s*```", cleaned, re.IGNORECASE)
        if fence:
            cleaned = fence.group(1)
        else:
            bracket = re.search(r"(\[[\s\S]*\])", cleaned)
            if bracket:
                cleaned = bracket.group(1)
        try:
            data = json.loads(cleaned)
            return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []
        except Exception:
            return []

    async def _deep_llm_discovery(
        self,
        state: AgentRunState,
        provider: str,
        surface_observations: list[dict[str, Any]],
    ) -> list[Hypothesis]:
        """Use the configured LLM iteratively to uncover hidden, complex, non-obvious vulnerabilities."""
        if provider == "none":
            return []

        from backend.app.agent.llm import query_llm

        created: list[Hypothesis] = []
        rounds = max(1, min(3, state.max_steps // 5 or 1))
        focus_angles = [
            "Authorization, multi-tenant isolation, IDOR/BOLA, BFLA, and privilege escalation paths",
            "Business logic flaws, multi-step workflow/state-machine bypasses, race conditions (TOCTOU), and mass assignment",
            "Parser/normalization differentials, secondary-context injections, SSRF/redirect pivots, and token/session weaknesses",
        ]

        for idx in range(rounds):
            await self._wait_if_paused(state)
            angle = focus_angles[idx % len(focus_angles)]
            with get_db_session() as s:
                assets = s.exec(select(Asset).where(Asset.project_id == state.project_id)).all()
                aids = [a.id for a in assets]
                eps = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
                hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == state.project_id)).all()

                ep_lines = []
                for e in eps[:60]:
                    params = [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == e.id)).all()]
                    p_str = f" params={params}" if params else ""
                    ep_lines.append(f"- #{e.id} {e.method} {e.path_template}{p_str} (priority={e.priority or 'auto'})")
                hyp_lines = [f"- {h.title} [{h.category}]" for h in hyps[:40]]

            obs_lines = [
                f"- {o['method']} {o['url']} -> {o['status']} headers={o.get('headers', {})} snippet={o.get('snippet', '')[:160]}"
                for o in surface_observations[:25]
            ]

            sys_prompt = (
                "You are a senior application security researcher conducting a thorough, authorized assessment. "
                "DO NOT abbreviate, skip edge cases, or repeat obvious existing hypotheses. "
                "Your goal is to uncover HIDDEN, COMPLEX vulnerabilities from the mapped endpoints, parameters, and HTTP observations. "
                "Return ONLY a JSON array (3 to 6 items) of objects with keys: "
                "\"title\" (concise name), \"category\" (vulnerability class), \"endpoint_id\" (int or null), "
                "\"rationale\" (detailed technical hypothesis + safe differential verification steps), \"impact\" (high|critical|medium)."
            )
            user_prompt = (
                f"Deep-Dive Focus Angle ({idx + 1}/{rounds}): {angle}\n\n"
                f"Mapped Endpoints ({len(ep_lines)}):\n" + ("\n".join(ep_lines) or "(none)") + "\n\n"
                f"Observed HTTP Responses:\n" + ("\n".join(obs_lines) or "(none)") + "\n\n"
                f"Already Recorded Hypotheses (DO NOT duplicate):\n" + ("\n".join(hyp_lines) or "(none)")
            )

            await self._emit_thought(state, f"Deep-dive pass {idx + 1}/{rounds} ({provider.upper()}): hunting hidden bugs in {angle}...")
            raw = await query_llm(user_prompt, system_prompt=sys_prompt, project_id=state.project_id, max_tokens=2800)
            items = self._parse_json_list(raw or "")
            if not items:
                continue

            with get_db_session() as s:
                for item in items:
                    title = str(item.get("title", "")).strip()[:200]
                    category = str(item.get("category", "Complex Logic")).strip()[:80]
                    rationale = str(item.get("rationale", "")).strip()
                    impact = str(item.get("impact", "high")).strip().lower()
                    ep_id = item.get("endpoint_id")
                    if not isinstance(ep_id, int):
                        ep_id = None
                    if not title or not rationale:
                        continue
                    exists = s.exec(select(Hypothesis).where(
                        Hypothesis.project_id == state.project_id,
                        Hypothesis.title == title,
                    )).first()
                    if exists:
                        continue
                    h = Hypothesis(
                        project_id=state.project_id,
                        endpoint_id=ep_id,
                        title=title,
                        category=category,
                        rationale=f"[Impact: {impact.upper()}] {rationale}",
                        status="hypothesis",
                    )
                    s.add(h)
                    s.commit()
                    s.refresh(h)
                    created.append(h)
                    await event_bus.publish(state.project_id, "hypothesis", {
                        "id": h.id,
                        "title": h.title,
                        "category": h.category,
                        "status": h.status,
                        "source": f"llm-deep-pass-{idx + 1}",
                    })

        return created

    async def _synthesize_attack_chains(self, state: AgentRunState, provider: str) -> None:
        """Analyze individual hypotheses together to identify multi-step attack chains and elevate impact."""
        from backend.app.agent.llm import query_llm

        with get_db_session() as s:
            all_hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == state.project_id)).all()
            if len(all_hyps) < 2:
                return

            hyp_lines = [f"- #{h.id} [{h.category}] {h.title}: {(h.rationale or '')[:180]}" for h in all_hyps[:40]]
            cats = {h.category.lower() for h in all_hyps if h.category}
            vectors = [h.title for h in all_hyps[:5]]

            chains_to_create: list[dict[str, str]] = []

            if provider != "none":
                sys_prompt = (
                    "You are an application security architect performing multi-vector vulnerability chaining and impact-elevation analysis "
                    "for an authorized assessment. DO NOT abbreviate or settle for low-impact findings. "
                    "Combine 2+ individual hypotheses into concrete multi-step attack chains that elevate business impact to maximum severity "
                    "(e.g., info disclosure + IDOR -> cross-tenant account/data takeover). "
                    "Return ONLY a JSON array (2 to 4 chains) with keys: "
                    "\"title\" (short chain name), \"entry_vector\", \"pivot\", \"max_impact\" (critical|high), \"rationale\" (full step-by-step architectural chain + safe verification plan)."
                )
                reply = await query_llm(
                    f"Individual Hypotheses ({len(all_hyps)}):\n" + "\n".join(hyp_lines),
                    system_prompt=sys_prompt,
                    project_id=state.project_id,
                    max_tokens=2800,
                )
                parsed = self._parse_json_list(reply or "")
                for ch_item in parsed[:4]:
                    t = str(ch_item.get("title", "")).strip()[:200]
                    rat = str(ch_item.get("rationale", "")).strip()
                    if t and rat:
                        entry = str(ch_item.get("entry_vector", "")).strip()
                        pivot = str(ch_item.get("pivot", "")).strip()
                        imp = str(ch_item.get("max_impact", "high")).strip().upper()
                        full_rat = f"[Elevated Impact: {imp}] Entry: {entry} -> Pivot: {pivot}. {rat}".strip()
                        chains_to_create.append({
                            "title": f"Chain ({provider.upper()}): {t}",
                            "rationale": full_rat,
                        })
                if not chains_to_create and reply:
                    chains_to_create.append({
                        "title": f"Chained Attack Path ({len(all_hyps)} vectors via {provider.upper()})",
                        "rationale": reply,
                    })

            if not chains_to_create:
                # Deterministic architectural chaining heuristic
                if any("idor" in c or "access" in c for c in cats) and any("auth" in c or "session" in c or "info" in c for c in cats):
                    chains_to_create.append({
                        "title": "Chained Path: Auth/Info Exposure -> Cross-Tenant IDOR Escalation",
                        "rationale": (
                            "Combined weak session/information exposure with object-level authorization gaps across discovered routes. "
                            "Verify sequentially using A/B differential replay to prove cross-tenant impact."
                        ),
                    })
                else:
                    chains_to_create.append({
                        "title": f"Multi-Vector Chain across {len(cats)} Vulnerability Classes",
                        "rationale": (
                            f"Correlated {len(all_hyps)} hypotheses ({', '.join(sorted(cats)[:6])}). "
                            "Prioritize testing shared authentication/session boundaries and parameter flows across these endpoints."
                        ),
                    })

            for item in chains_to_create:
                chain_title = item["title"]
                chain_rationale = item["rationale"]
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
                    await self._emit_thought(state, f"Synthesized impact-elevating attack chain: {chain_title}")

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

    @staticmethod
    def _resolve_primary_target(project_id: int, allow_rules: list[ScopeRule]) -> str:
        """Resolve a valid base URL from scope rules / non-wildcard DB assets (strips wildcard *)."""
        with get_db_session() as s:
            assets = s.exec(select(Asset).where(Asset.project_id == project_id)).all()
            for a in assets:
                host = (a.host or "").strip()
                if host and "*" not in host:
                    scheme = a.scheme or "https"
                    port_part = f":{a.port}" if a.port and a.port not in (0, 80, 443) else ""
                    return f"{scheme}://{host}{port_part}"

        raw = allow_rules[0].pattern.strip()
        if "://" not in raw:
            raw = f"https://{raw}"
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lstrip("*.").lstrip("*")
        scheme = parsed.scheme or "https"
        if not host:
            return re.sub(r"/\*+$", "", raw)
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"{scheme}://{host}{port_part}"

    @staticmethod
    def _extract_severity(h: Hypothesis, vc: Optional[VulnClass]) -> str:
        rat = (h.rationale or "").lower()
        for sev in ("critical", "high", "medium", "low"):
            if f"impact: {sev}" in rat or f"elevated impact: {sev}" in rat:
                return sev
        if vc and vc.risk_level in ("critical", "high", "medium", "low"):
            return vc.risk_level
        return "high" if (h.category or "").lower() == "attack chain" else "medium"

    async def verify_hypothesis_with_agent(
        self,
        hypothesis_id: int,
        auto_confirm: bool = True,
        primary_target: str = "",
    ) -> dict[str, Any]:
        """Run scope-checked baseline vs differential verification on a hypothesis and update its status."""
        from backend.app.agent.llm import get_configured_provider, query_llm
        from backend.app.evidence.verification import verify_candidate

        with get_db_session() as s:
            h = s.get(Hypothesis, hypothesis_id)
            if not h:
                return {"error": "hypothesis not found"}
            project_id = h.project_id
            ep = s.get(Endpoint, h.endpoint_id) if h.endpoint_id else None
            vc = s.get(VulnClass, h.vuln_class_id) if h.vuln_class_id else None
            if not primary_target:
                rules = s.exec(select(ScopeRule).where(
                    ScopeRule.project_id == project_id,
                    ScopeRule.enabled == True,
                    ScopeRule.rule_type == "allow",
                )).all()
                if rules:
                    primary_target = self._resolve_primary_target(project_id, rules)

            target_path = (ep.raw_path_example or ep.path_template) if ep else "/"
            if not primary_target:
                h.status = "inconclusive"
                h.updated_at = datetime.now(timezone.utc)
                s.add(h)
                s.commit()
                return {"hypothesis_id": hypothesis_id, "verdict": "inconclusive", "status": h.status, "reason": "no-target-url"}

            probe_url = f"{primary_target.rstrip('/')}{target_path}"
            decision, rule = evaluate_scope(s, project_id, probe_url)
            if decision != "allowed":
                ev = Evidence(
                    hypothesis_id=hypothesis_id,
                    kind="agent-verification",
                    artifact_ref=f"Probe skipped by scope engine ({rule}) for {probe_url}",
                    supports=False,
                    redaction_status="redacted",
                )
                h.status = "inconclusive"
                h.updated_at = datetime.now(timezone.utc)
                s.add(ev)
                s.add(h)
                s.commit()
                return {"hypothesis_id": hypothesis_id, "verdict": "inconclusive", "status": h.status, "reason": f"scope-blocked:{rule}"}

            h_title = h.title
            h_cat = h.category or (vc.name if vc else "General")
            h_rat = h.rationale or ""
            severity = self._extract_severity(h, vc)

        # Execute baseline vs differential candidate HTTP probes
        baseline: dict[str, Any] = {}
        candidate: dict[str, Any] = {}
        extra: dict[str, Any] = {"reproduced": False}
        probe_error = ""

        try:
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
                r1 = await client.get(probe_url)
                baseline = {
                    "status": r1.status_code,
                    "headers": {k.lower(): v for k, v in r1.headers.items()},
                    "body": (r1.text or "")[:1500],
                }
                # Differential probe tailored by vuln class (safe, non-destructive)
                cat_l = h_cat.lower()
                cand_headers = {}
                cand_url = probe_url
                if "cors" in cat_l:
                    injected = "https://evil-verifier.example"
                    cand_headers["Origin"] = injected
                    extra["injected_origin"] = injected
                elif "header" in cat_l or "tenant" in cat_l or "redirect" in cat_l:
                    cand_headers["X-Tenant-ID"] = "other-tenant-probe"
                    cand_headers["X-Forwarded-Host"] = "verifier.example"
                elif "idor" in cat_l or "bola" in cat_l or "access" in cat_l:
                    cand_headers["Authorization"] = ""
                    extra["auth_relevant_diff"] = True
                else:
                    sep = "&" if "?" in probe_url else "?"
                    cand_url = f"{probe_url}{sep}_aegis_probe=1"

                r2 = await client.get(cand_url, headers=cand_headers)
                candidate = {
                    "status": r2.status_code,
                    "headers": {k.lower(): v for k, v in r2.headers.items()},
                    "body": (r2.text or "")[:1500],
                }
                # Reproduction check
                r3 = await client.get(cand_url, headers=cand_headers)
                extra["reproduced"] = (r3.status_code == r2.status_code)
        except Exception as ex:
            probe_error = f"{type(ex).__name__}: {ex}"

        if probe_error or not baseline:
            with get_db_session() as s:
                h = s.get(Hypothesis, hypothesis_id)
                if h:
                    ev = Evidence(
                        hypothesis_id=hypothesis_id,
                        kind="agent-verification",
                        artifact_ref=f"Verification probe unreachable ({probe_error or 'no-response'}) for {probe_url}",
                        supports=False,
                        redaction_status="redacted",
                    )
                    h.status = "inconclusive"
                    h.updated_at = datetime.now(timezone.utc)
                    s.add(ev)
                    s.add(h)
                    s.commit()
                    return {"hypothesis_id": hypothesis_id, "verdict": "inconclusive", "status": h.status, "reason": probe_error or "unreachable"}

        det = verify_candidate(h_cat, baseline, candidate, extra=extra, human_review=auto_confirm)
        verdict = "inconclusive"
        explanation = det.get("reason", "")

        provider, _, _ = get_configured_provider(project_id=project_id)
        if provider != "none":
            sys_p = (
                "You are an impartial security verification judge. Based ONLY on the observed HTTP baseline and candidate responses, "
                "determine whether the hypothesis is actually CONFIRMED on the target, REJECTED (false positive / control holds), "
                "or INCONCLUSIVE (needs authenticated session, OOB, or deeper manual test). "
                "Never claim confirmed without concrete proof in the HTTP response. "
                "Return ONLY JSON: {\"verdict\": \"confirmed|rejected|inconclusive\", \"reason\": \"...\"}"
            )
            user_p = (
                f"Hypothesis: {h_title} [{h_cat}]\nRationale: {h_rat[:500]}\n"
                f"Probe URL: {probe_url}\n"
                f"Baseline: status={baseline.get('status')} headers={dict(list(baseline.get('headers', {}).items())[:8])} body={baseline.get('body', '')[:400]}\n"
                f"Candidate: status={candidate.get('status')} headers={dict(list(candidate.get('headers', {}).items())[:8])} body={candidate.get('body', '')[:400]}\n"
                f"Deterministic pipeline: {det}"
            )
            raw = await query_llm(user_p, system_prompt=sys_p, project_id=project_id, max_tokens=600)
            if raw:
                try:
                    m = re.search(r"\{[\s\S]*\}", raw)
                    if m:
                        obj = json.loads(m.group(0))
                        v = str(obj.get("verdict", "")).lower().strip()
                        if v in ("confirmed", "rejected", "inconclusive"):
                            verdict = v
                            explanation = str(obj.get("reason", explanation)).strip()
                except Exception:
                    pass
        else:
            if det.get("verdict") == "finding-eligible":
                verdict = "confirmed"
            elif det.get("reason") == "no-baseline-difference" and baseline.get("status") in (403, 404, 405):
                verdict = "rejected"
            else:
                verdict = "inconclusive"

        # Map verdict to Hypothesis.status
        if verdict == "confirmed":
            new_status = "confirmed" if auto_confirm else "testing"
            supports = True
        elif verdict == "rejected":
            new_status = "rejected"
            supports = False
        else:
            new_status = "inconclusive"
            supports = False

        artifact_summary = (
            f"[Agent Verification: {verdict.upper()}] {explanation}\n"
            f"URL: {probe_url}\n"
            f"Baseline HTTP {baseline.get('status')} | Candidate HTTP {candidate.get('status')}\n"
            f"Snippet: {candidate.get('body', '')[:400]}"
        )

        with get_db_session() as s:
            h = s.get(Hypothesis, hypothesis_id)
            if not h:
                return {"error": "hypothesis not found"}
            h.status = new_status
            h.updated_at = datetime.now(timezone.utc)
            s.add(h)
            ev = Evidence(
                hypothesis_id=hypothesis_id,
                kind="agent-verification",
                artifact_ref=artifact_summary[:2000],
                supports=supports,
                redaction_status="redacted",
            )
            s.add(ev)
            if new_status == "confirmed":
                existing_f = s.exec(select(Finding).where(Finding.hypothesis_id == hypothesis_id)).first()
                if not existing_f:
                    s.add(Finding(
                        hypothesis_id=hypothesis_id,
                        severity=severity,
                        impact=explanation[:500] or h_rat[:500],
                        review_status="draft",
                    ))
            audit_log(
                s,
                project_id=project_id,
                actor="agent_verifier",
                action=f"hypothesis.auto_verify.{verdict}",
                target=f"hypothesis:{hypothesis_id}",
                result=new_status,
                detail=explanation[:300],
            )
            s.commit()

        await event_bus.publish(project_id, "hypothesis_verified", {
            "hypothesis_id": hypothesis_id,
            "verdict": verdict,
            "status": new_status,
            "reason": explanation,
        })
        return {"hypothesis_id": hypothesis_id, "verdict": verdict, "status": new_status, "reason": explanation}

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

            primary_target = self._resolve_primary_target(state.project_id, allow_rules)

            await self._emit_thought(state, f"Mode: {state.mode.upper()} | Primary target: {primary_target}. Verifying reachability and discovering endpoints...")
            await self._wait_if_paused(state)

            # Probe candidate endpoints + already-mapped endpoints safely
            candidate_paths = [
                "/",
                "/robots.txt",
                "/sitemap.xml",
                "/.well-known/security.txt",
                "/swagger.json",
                "/openapi.json",
                "/api-docs",
                "/graphql",
                "/rest/user/login",
                "/rest/basket/1",
                "/rest/products/search?q=apple",
                "/api/Users",
                "/api/BasketItems/1",
                "/api/Orders",
                "/profile",
            ]
            with get_db_session() as s:
                assets = s.exec(select(Asset).where(Asset.project_id == state.project_id)).all()
                aids = [a.id for a in assets]
                known_eps = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
                for ke in known_eps[:30]:
                    p_str = ke.raw_path_example or ke.path_template
                    if p_str and p_str not in candidate_paths and "{" not in p_str:
                        candidate_paths.append(p_str)

            discovered_count = 0
            surface_observations: list[dict[str, Any]] = []
            from backend.app.agent.guards import FailLoopDetector, PollLoopDetector
            from backend.app.integrations.rate_limiter import rate_limiter
            from backend.app.safety.untrusted import sanitize_for_llm

            fail_guard = FailLoopDetector(threshold=3)
            poll_guard = PollLoopDetector(threshold=4)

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

                    # Safe GET request within scope (governed by noise profile + guards)
                    try:
                        host_key = urlparse(target_url).hostname or ""
                        await rate_limiter.acquire(state.project_id, host=host_key)
                        t0 = datetime.now(timezone.utc)
                        resp = await client.get(target_url)
                        latency_ms = int((datetime.now(timezone.utc) - t0).total_seconds() * 1000)
                        rate_limiter.record_status(host_key, resp.status_code)
                        fail_guard.record_result("http_get", {"url": target_url}, str(resp.status_code), is_error=False)
                        if poll_alert := poll_guard.record_poll("http_get", {"url": target_url}, (resp.text or "")[:300]):
                            await self._emit_thought(state, poll_alert.message)
                            break

                        interesting_headers = {
                            k: v for k, v in resp.headers.items()
                            if k.lower() in ("server", "x-powered-by", "content-type", "access-control-allow-origin", "set-cookie", "location")
                        }
                        safe_snip = sanitize_for_llm((resp.text or "")[:300], source=target_url)
                        surface_observations.append({
                            "method": "GET",
                            "url": target_url,
                            "status": resp.status_code,
                            "headers": interesting_headers,
                            "snippet": safe_snip["content"],
                            "injection_flags": safe_snip["injection_flags"],
                        })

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
                    # Keep all classes in scope of this run, up to top-4 per endpoint for thorough coverage.
                    ranked = [(n, sc, rs) for n, sc, rs in ranked if n in by_name][:4]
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

            await self._emit_thought(state, f"Formulated {len(created_hyps)} playbook hypotheses.")
            await self._wait_if_paused(state)

            if provider != "none" and state.mode == "autonomous":
                state.status = "testing"
                state.active_step = 3
                await event_bus.publish(state.project_id, "status_change", {"status": "testing"})
                await self._emit_thought(
                    state,
                    f"Autonomous mode active ({provider.upper()}): launching closed-loop Planner–Worker engine (zero human interference)...",
                )
                from backend.app.agent.planner import run_closed_loop_planner

                planner_summary = await run_closed_loop_planner(
                    state,
                    primary_target,
                    max_rounds=min(4, max(2, state.max_steps // 2)),
                    concurrency=2,
                )
                await self._emit_thought(
                    state,
                    (
                        f"Closed-loop planner finished: rounds={planner_summary.get('rounds', 0)}, "
                        f"intents_completed={planner_summary.get('intents_completed', 0)}, "
                        f"goal_met={planner_summary.get('goal_met', False)}."
                    ),
                )
            else:
                # ------------------------------------------------------------------
                # Phase 2.2: Deep Iterative LLM Discovery (Hidden & Complex Bugs)
                # ------------------------------------------------------------------
                deep_hyps = await self._deep_llm_discovery(state, provider, surface_observations)
                if deep_hyps:
                    await self._emit_thought(state, f"Deep LLM analysis uncovered {len(deep_hyps)} additional complex bug hypotheses.")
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

                    # Rank hypotheses so Attack Chains and high-risk classes are evaluated first
                    ranked_hyps: list[tuple[float, Hypothesis]] = []
                    for h in active_hyps:
                        vc = s.get(VulnClass, h.vuln_class_id) if h.vuln_class_id else None
                        risk = vc.risk_level if vc else ("high" if h.category == "Attack Chain" else "medium")
                        sc, _ = score_priority(
                            relevance=1.0,
                            evidence_gap=1.0,
                            impact_potential=1.0 if (risk in ("high", "critical") or h.category == "Attack Chain") else 0.75,
                        )
                        ranked_hyps.append((sc, h))
                    ranked_hyps.sort(key=lambda item: item[0], reverse=True)
                    ordered_hyps = [h for _, h in ranked_hyps[: max(1, state.max_steps)]]

                for idx, h in enumerate(ordered_hyps, start=1):
                    if state.status == "stopped":
                        break
                    state.active_step = 3 + idx
                    await self._wait_if_paused(state)
                    with get_db_session() as s:
                        vc = s.get(VulnClass, h.vuln_class_id) if h.vuln_class_id else None
                        ep = s.get(Endpoint, h.endpoint_id) if h.endpoint_id else None
                        tier = vc.tier if vc else 2
                        risk = vc.risk_level if vc else ("high" if h.category == "Attack Chain" else "medium")

                    score, explanation = score_priority(
                        relevance=1.0, evidence_gap=1.0, impact_potential=1.0 if risk in ("high", "critical") else 0.8
                    )
                    await self._emit_thought(state, f"Evaluating hypothesis #{h.id} ({idx}/{len(ordered_hyps)}): '{h.title}'. Priority score={score:.2f} ({explanation})")

                    # If Tier 1 or 2 in supervised mode, trigger human approval gate
                    if state.mode != "autonomous" and tier in (1, 2) and risk in ("medium", "high", "critical"):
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
                    # Phase 4: Execute Scope-Checked Verification & Self-Verdict
                    # --------------------------------------------------------------
                    vres = await self.verify_hypothesis_with_agent(
                        h.id,
                        auto_confirm=(state.mode == "autonomous"),
                        primary_target=primary_target,
                    )
                    await self._emit_thought(
                        state,
                        f"Verification complete for #{h.id}: verdict={vres.get('verdict', '?').upper()} -> status={vres.get('status', '?')} ({vres.get('reason', '')[:140]})",
                    )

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
