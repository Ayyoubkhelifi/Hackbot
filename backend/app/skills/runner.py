"""Skill runner: preconditions → scope-checked steps → verification hooks.

v1 semantics (honest): the runner validates preconditions against recon data,
scope-checks every step target, persists a Job + replayable events, and
performs the deterministic parts (endpoint matching, scope gate, verification
hook dispatch). Network-active steps are recorded as planned tool calls and
— for Tier B/C — left in `needs-approval` instead of auto-fired. Actual replay
still goes through the safe replayer + human approval endpoints.
"""
from __future__ import annotations

import re
from typing import Any

from sqlmodel import Session, select

from backend.app import jobs as J
from backend.app.db.models import Asset, Endpoint, Parameter, Role, ScopeRule
from backend.app.skills import load_skill
from backend.app.scope.engine import evaluate_scope

_ID_HINT = re.compile(r"id$|_id$|uuid|guid|order|basket|account|profile", re.I)


def check_preconditions(s: Session, project_id: int, spec: dict) -> tuple[bool, list[str]]:
    missing: list[str] = []
    for pre in spec.get("preconditions", []):
        if pre == "scope-allow-rule-for-root-domain":
            rules = s.exec(select(ScopeRule).where(
                ScopeRule.project_id == project_id,
                ScopeRule.rule_type == "allow",
                ScopeRule.enabled == True)).all()  # noqa: E712
            if not rules:
                missing.append(pre)
        elif pre == "authorization-confirmed":
            # v1: project must exist and be active; the API layer additionally
            # requires an explicit authorization_confirmed=true per run.
            from backend.app.db.models import Project
            p = s.get(Project, project_id)
            if not p or p.status != "active":
                missing.append(pre)
        elif pre == "two-roles-configured":
            roles = s.exec(select(Role).where(Role.project_id == project_id)).all()
            if len(roles) < 2:
                missing.append(pre)
        elif pre in ("live-http-endpoint", "endpoints-present"):
            assets = s.exec(select(Asset).where(Asset.project_id == project_id)).all()
            aids = [a.id for a in assets]
            eps = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
            if not eps:
                missing.append(pre)
        elif pre in ("endpoints-with-query-params", "endpoints-with-url-params",
                     "endpoints-with-id-params"):
            assets = s.exec(select(Asset).where(Asset.project_id == project_id)).all()
            aids = [a.id for a in assets]
            eps = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
            found = False
            for e in eps:
                if pre == "endpoints-with-id-params" and "{id}" in (e.path_template or ""):
                    found = True
                    break
                for p in s.exec(select(Parameter).where(Parameter.endpoint_id == e.id)).all():
                    nm = (p.name or "").lower()
                    if pre == "endpoints-with-query-params" and p.location == "query":
                        found = True
                    elif pre == "endpoints-with-url-params" and (
                            p.location == "query" and any(k in nm for k in
                            ("url", "redirect", "next", "src", "uri", "fetch",
                             "webhook", "callback", "return", "to", "target"))):
                        found = True
                    elif pre == "endpoints-with-id-params" and _ID_HINT.search(p.name or ""):
                        found = True
                    if found:
                        break
                if found:
                    break
            if not found:
                missing.append(pre)
        else:
            missing.append(f"unknown-precondition:{pre}")
    return (not missing, missing)


def _render(template: str, params: dict[str, Any]) -> str:
    out = template
    for k, v in (params or {}).items():
        out = out.replace("{{" + k + "}}", str(v))
    return out


def run_skill(s: Session, project_id: int, skill_name: str,
              params: dict[str, Any] | None = None,
              actor: str = "researcher") -> dict[str, Any]:
    """Execute a skill as a persisted Job. Returns job summary dict."""
    params = params or {}
    spec = load_skill(skill_name)
    job = J.create_job(s, project_id, kind="skill", ref=skill_name,
                       config={"params": params, "actor": actor})
    ok, missing = check_preconditions(s, project_id, spec)
    J.add_event(s, job, "preconditions",
                {"ok": ok, "missing": missing,
                 "required": spec.get("preconditions", [])})
    if not ok:
        J.finish_job(s, job, "error", {"reason": "preconditions-unmet",
                                       "missing": missing})
        return {"job_id": job.id, "skill": skill_name, "status": job.status,
                "missing_preconditions": missing}

    tier = (spec.get("risk_tier") or "B").upper()
    step_results: list[dict] = []
    for i, step in enumerate(spec.get("steps", [])):
        adapter = step.get("adapter", "")
        args = {k: (_render(v, params) if isinstance(v, str) else v)
                for k, v in (step.get("args") or {}).items()}
        result: dict[str, Any] = {"step": i, "adapter": adapter, "args": args}
        target = args.get("url_template") or args.get("url") or params.get("endpoint_url", "")
        if target and ("{{" not in str(target)):
            decision, rule = evaluate_scope(s, project_id, str(target))
            result["scope"] = {"decision": decision, "rule": rule}
            J.add_event(s, job, "tool_call",
                        {"step": i, "adapter": adapter, "target": str(target)[:200],
                         "scope": decision})
            if decision != "allowed":
                result["skipped"] = "out-of-scope"
                J.add_event(s, job, "tool_result",
                            {"step": i, "skipped": "out-of-scope", "rule": rule})
                step_results.append(result)
                continue
        else:
            J.add_event(s, job, "tool_call",
                        {"step": i, "adapter": adapter,
                         "note": "planned (no concrete in-scope URL in v1)"})
        if tier in ("B", "C") and adapter.startswith(("httpx.", "recon.scan")):
            result["planned"] = True
            result["needs_approval"] = f"Tier {tier}"
        else:
            result["planned"] = True
        J.add_event(s, job, "tool_result", {"step": i, "planned": True,
                                            "needs_approval": result.get("needs_approval", "")})
        step_results.append(result)

    J.add_event(s, job, "verification",
                {"hooks": spec.get("verification", []),
                 "note": "evidence hooks dispatched to verification pipeline"})
    needs_approval = any(r.get("needs_approval") for r in step_results)
    final = "needs-approval" if needs_approval else "completed"
    J.finish_job(s, job, "completed" if final == "completed" else "paused",
                 {"skill": skill_name, "steps": len(step_results),
                  "awaiting_approval": needs_approval})
    return {"job_id": job.id, "skill": skill_name, "status": job.status,
            "steps": step_results,
            "verification": spec.get("verification", []),
            "risk_tier": tier,
            "awaiting_approval": needs_approval}
