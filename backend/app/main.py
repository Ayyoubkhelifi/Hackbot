"""AegisAI FastAPI backend — modular monolith v1. Scope enforced in backend."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlmodel import Session, select
from contextlib import asynccontextmanager

from backend.app.agent import event_bus, orchestrator

from backend.app.audit.service import log as audit_log
from backend.app.core.logging import get_logger
from backend.app.db.models import (
    Asset, Endpoint, Evidence, Hypothesis, Note, Parameter, Project, ProjectSettings, Role, ScopeRule, Test,
)
from backend.app.db.session import get_session, init_db
from backend.app.evidence import redaction as R
from backend.app.evidence import validation as V
from backend.app.mcp.tools import TOOLS
from backend.app.prioritization.ranking import score_priority
from backend.app.reporting.service import draft_project_report, draft_report
from backend.app.scope.engine import (
    evaluate_scope, normalize_path_template, normalize_url, validate_redirect_chain,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    try:
        from backend.app.db.session import engine
        from backend.app.recon.store import mark_interrupted
        with Session(engine) as _s:
            mark_interrupted(_s)
    except Exception:
        pass
    yield


logger = get_logger()
app = FastAPI(title="AegisAI", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def _api_key_gate(request: Request, call_next):
    """HackBot self-security: when HACKBOT_API_KEY is set, every API call
    (except health/root/docs) needs X-API-Key. Unset = localhost dev mode
    (bind to 127.0.0.1 via start.sh — never expose unauthenticated)."""
    import os as _os
    required = _os.environ.get("HACKBOT_API_KEY", "")
    path = request.url.path
    open_paths = ("/health", "/", "/docs", "/openapi.json", "/redoc")
    is_open = path in open_paths or path.startswith(("/docs", "/redoc"))
    if required and not is_open:
        if request.headers.get("x-api-key", "") != required:
            from fastapi.responses import JSONResponse
            return JSONResponse({"detail": "unauthorized:missing-or-wrong-X-API-Key"}, status_code=401)
    return await call_next(request)


try:
    from backend.app.hardening import router as _hardening_router
    app.include_router(_hardening_router)
except Exception as _e:  # pragma: no cover
    logger.warning(f"hardening router not mounted: {_e}")

try:
    from backend.app.artex_features import router as _artex_router
    app.include_router(_artex_router)
except Exception as _e:  # pragma: no cover
    logger.warning(f"artex_features router not mounted: {_e}")


def J(o):
    """Serialize SQLModel rows (FastAPI returns {} for table objects on some versions)."""
    try:
        return o.model_dump(mode="json")
    except Exception:
        return o


def _external_client(request: Request | None) -> str:
    """Voluntary external-agent identification via the X-AI-Client header
    (e.g. opencode, claude-code, gpt-codex, custom-script). Empty for
    dashboard browser calls. The MCP server sets source per tool call;
    direct-REST agents should send this header so the human sees WHO acts."""
    if request is None:
        return ""
    return (request.headers.get("x-ai-client") or "").strip()[:40]


async def _publish_external(pid: int, client: str, action: str, target: str) -> None:
    """One live-terminal line for an external agent's REST action."""
    try:
        await event_bus.publish(pid, "external_api",
                                {"agent": client, "action": action,
                                 "target": (target or "")[:200]})
    except Exception:
        pass


# ---------- schemas ----------
class ProjectIn(BaseModel):
    name: str
    description: str = ""


class ProjectSetupIn(BaseModel):
    name: str
    target_url: str
    out_of_scope_patterns: list[str] = []
    focus_vuln_ids: list[int] = []
    enabled_tools: list[str] = ["httpx"]
    notes: str = ""


class AgentLaunchIn(BaseModel):
    focus_vuln_ids: list[int] = []
    enabled_tools: list[str] = ["httpx"]
    max_steps: int = 15
    mode: str = "supervised"  # supervised | autonomous


class AgentControlIn(BaseModel):
    action: str  # pause | resume | stop


class AgentApproveIn(BaseModel):
    approval_id: str
    approved: bool
    rationale: str = ""


class ScopeRuleIn(BaseModel):
    pattern: str
    rule_type: str  # allow | exclude
    source: str = ""


class ImportItem(BaseModel):
    url: str
    method: str = "GET"
    request: str = ""
    response: str = ""
    status: int = 0
    source: str = "manual"
    role: str = ""


class HypothesisIn(BaseModel):
    endpoint_id: Optional[int] = None
    vuln_class_id: Optional[int] = None
    title: str
    category: str = ""
    rationale: str = ""


class TransitionIn(BaseModel):
    to: str
    human_review: bool = False
    rationale: str = ""


class TestPlanIn(BaseModel):
    endpoint_id: int
    vuln_class_id: Optional[int] = None
    relevance: float = 1
    evidence_gap: float = 1
    impact_potential: float = 1
    novelty: float = 0
    execution_cost: float = 0
    risk_penalty: float = 0


# ---------- projects & scope ----------
@app.post("/projects")
def create_project(body: ProjectIn, s: Session = Depends(get_session)):
    p = Project(name=body.name, description=body.description, scope_confirmed=True)
    s.add(p)
    s.commit()
    s.refresh(p)
    pid, pname = p.id, p.name
    audit_log(s, project_id=pid, actor="researcher", action="project.create", target=pname, result="allowed")
    s.refresh(p)
    return J(p)


@app.get("/projects")
def list_projects(s: Session = Depends(get_session)):
    return [J(x) for x in s.exec(select(Project)).all()]


@app.delete("/projects/{pid}")
def delete_project(pid: int, s: Session = Depends(get_session)):
    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")
    audit_log(s, project_id=pid, actor="researcher", action="project.delete", target=p.name, result="allowed")
    s.delete(p)
    s.commit()
    return {"ok": True, "deleted": pid}


@app.post("/projects/setup")
def setup_project(body: ProjectSetupIn, s: Session = Depends(get_session)):
    """One-click hacker project initialization with target, scope rules, and focus."""
    from urllib.parse import urlparse

    # 1. Create project (auto-parsed scope starts UNCONFIRMED — human must
    # confirm via POST /projects/{id}/scope/confirm before active work)
    p = Project(name=body.name, description=body.notes, scope_confirmed=False)
    s.add(p)
    s.commit()
    s.refresh(p)
    pid = p.id

    # 2. Add allow rule for target URL
    t_url = body.target_url.strip()
    if not t_url.startswith(("http://", "https://")):
        t_url = f"http://{t_url}"
    
    parsed = urlparse(t_url)
    allow_pattern = f"{parsed.scheme}://{parsed.netloc}/*"
    rule_allow = ScopeRule(project_id=pid, pattern=allow_pattern, rule_type="allow", source="wizard")
    s.add(rule_allow)

    # 3. Add out-of-scope rules
    for pat in body.out_of_scope_patterns:
        pat_clean = pat.strip()
        if pat_clean:
            rule_ex = ScopeRule(project_id=pid, pattern=pat_clean, rule_type="exclude", source="wizard_oos")
            s.add(rule_ex)

    s.commit()

    # 4. Validate that target is allowed by scope engine
    decision, rule = evaluate_scope(s, pid, t_url)
    if decision != "allowed":
        raise HTTPException(400, f"Target URL came back {decision} ({rule})")

    # 5. Pre-seed asset
    host = parsed.hostname or "localhost"
    asset = Asset(project_id=pid, host=host, scheme=parsed.scheme or "http", scope_status="in-scope")
    s.add(asset)

    # 6. Pre-seed focus configuration note if provided
    if body.focus_vuln_ids or body.enabled_tools:
        meta_note = Note(
            project_id=pid,
            entity_ref="project_config",
            body=json.dumps({"focus_vuln_ids": body.focus_vuln_ids, "enabled_tools": body.enabled_tools})
        )
        s.add(meta_note)

    s.commit()
    audit_log(s, project_id=pid, actor="researcher", action="project.setup",
              target=f"{body.name}:{t_url}", result="allowed")

    return {
        "project": J(p),
        "target_url": t_url,
        "allow_pattern": allow_pattern,
        "out_of_scope_count": len(body.out_of_scope_patterns),
        "focus_vuln_ids": body.focus_vuln_ids,
        "enabled_tools": body.enabled_tools
    }


@app.post("/projects/{pid}/scope-rules")
def add_scope_rule(pid: int, body: ScopeRuleIn, s: Session = Depends(get_session)):
    if body.rule_type not in ("allow", "exclude"):
        raise HTTPException(400, "rule_type must be allow|exclude")
    r = ScopeRule(project_id=pid, pattern=body.pattern, rule_type=body.rule_type, source=body.source)
    s.add(r)
    s.commit()
    audit_log(s, project_id=pid, actor="researcher", action="scope.rule.add",
              target=f"{body.rule_type}:{body.pattern}", result="allowed")
    return J(r)


@app.get("/projects/{pid}/scope-rules")
def list_scope_rules(pid: int, s: Session = Depends(get_session)):
    return [J(x) for x in s.exec(select(ScopeRule).where(ScopeRule.project_id == pid)).all()]


@app.get("/projects/{pid}/scope-check")
def scope_check(pid: int, url: str, s: Session = Depends(get_session)):
    decision, rule = evaluate_scope(s, pid, url)
    audit_log(s, project_id=pid, actor="api", action="scope.check", target=url,
              result=decision, detail=rule)
    return {"url": normalize_url(url), "decision": decision, "rule": rule}


# ---------- attack surface import ----------
@app.post("/projects/{pid}/import")
async def import_traffic(pid: int, items: list[ImportItem], request: Request,
                         s: Session = Depends(get_session)):
    from backend.app.integrations.ingest import ingest_items

    client = _external_client(request)
    res = ingest_items(s, pid, [it.model_dump() for it in items],
                       actor=f"ext:{client}" if client else "import")
    if client:
        await _publish_external(pid, client, "import",
                                f"{res.get('imported', 0)} imported, {res.get('blocked', 0)} blocked")
    return res


@app.get("/projects/{pid}/endpoints")
def search_endpoints(pid: int, q: str = "", priority: str = "", s: Session = Depends(get_session)):
    from backend.app.assets.intel import display_host, effective_priority

    assets = s.exec(select(Asset).where(Asset.project_id == pid)).all()
    aids = [a.id for a in assets]
    if not aids:
        return []
    amap = {a.id: a for a in assets}
    eps = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all()  # type: ignore[attr-defined]
    if q:
        ql = q.lower()
        eps = [e for e in eps if ql in e.path_template.lower() or ql in e.method.lower()]
    out = []
    for e in eps:
        from backend.app.db.models import Exchange, Hypothesis, Parameter, Role
        params = [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == e.id)).all()]
        pri = effective_priority(e.priority or "", e.method, e.path_template, params)
        if priority and pri != priority:
            continue
        exs = s.exec(select(Exchange).where(Exchange.endpoint_id == e.id)).all()
        codes = sorted({x.status_code for x in exs if x.status_code})
        role_ids = {x.role_id for x in exs if x.role_id}
        roles = [r.name for r in (s.get(Role, rid) for rid in role_ids) if r] if role_ids else []
        hyps = s.exec(select(Hypothesis).where(Hypothesis.endpoint_id == e.id)).all()
        a = amap.get(e.asset_id)
        d = J(e)
        d.update({
            "pattern": e.path_template,
            "asset": f"{display_host(a.host, a.port or 0, a.scheme)}" if a else "",
            "asset_id": e.asset_id,
            "priority": pri,
            "priority_override": bool(e.priority),
            "params": params,
            "observed_count": len(exs) or 1,
            "status_codes": codes or [200],
            "roles_seen": roles,
            "hypothesis_count": len(hyps),
            "hypothesis_statuses": sorted({h.status for h in hyps}),
        })
        out.append(d)
    order = {"critical": 0, "high": 1, "normal": 2, "low": 3}
    out.sort(key=lambda d: (order.get(d["priority"], 9), d.get("pattern", "")))
    return out


@app.get("/projects/{pid}/assets")
def list_assets(pid: int, s: Session = Depends(get_session)):
    """Asset inventory: host:port, service hint, endpoint + priority rollup."""
    from backend.app.assets.intel import display_host, effective_priority

    assets = s.exec(select(Asset).where(Asset.project_id == pid)).all()
    aids = [a.id for a in assets]
    eps: list = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
    from backend.app.db.models import Parameter
    per_asset: dict[int, list] = {}
    for e in eps:
        per_asset.setdefault(e.asset_id, []).append(e)
    out = []
    for a in assets:
        aes = per_asset.get(a.id, [])
        by_pri: dict[str, int] = {}
        for e in aes:
            params = [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == e.id)).all()]
            pri = effective_priority(e.priority or "", e.method, e.path_template, params)
            by_pri[pri] = by_pri.get(pri, 0) + 1
        out.append({"id": a.id, "host": a.host, "scheme": a.scheme, "port": a.port or 0,
                    "display": display_host(a.host, a.port or 0, a.scheme),
                    "service": a.service or "", "scope_status": a.scope_status,
                    "endpoints": len(aes), "by_priority": by_pri})
    return out


@app.get("/projects/{pid}/parameters")
def list_parameters(pid: int, s: Session = Depends(get_session)):
    """Parameter inventory across the attack surface (what carries input)."""
    from backend.app.db.models import Parameter

    assets = s.exec(select(Asset).where(Asset.project_id == pid)).all()
    aids = [a.id for a in assets]
    if not aids:
        return []
    eps = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all()
    emap = {e.id: e for e in eps}
    out = []
    for e in eps:
        for p in s.exec(select(Parameter).where(Parameter.endpoint_id == e.id)).all():
            tested = bool(s.exec(select(Test).where(Test.endpoint_id == e.id)).all())
            out.append({"id": p.id, "name": p.name, "location": p.location,
                        "data_type": p.data_type, "endpoint_id": e.id,
                        "endpoint": f"{e.method} {e.path_template}", "tested": tested})
    _ = emap
    return out


@app.get("/projects/{pid}/attention")
def get_attention(pid: int, limit: int = 15, s: Session = Depends(get_session)):
    """Ranked anti-forget list: uncovered critical endpoints, untested params,
    interesting ports, stalled hypotheses."""
    from backend.app.assets.intel import attention_list

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    return {"project_id": pid, "items": attention_list(s, pid, limit=max(1, min(limit, 50)))}


class PriorityIn(BaseModel):
    priority: str  # critical | high | normal | low | "" (reset to auto)


@app.put("/projects/{pid}/endpoints/{eid}/priority")
def set_endpoint_priority(pid: int, eid: int, body: PriorityIn, s: Session = Depends(get_session)):
    """Operator priority override (empty string resets to auto-suggest)."""
    from backend.app.assets.intel import PRIORITIES, effective_priority
    from backend.app.db.models import Parameter

    ep = s.get(Endpoint, eid)
    if not ep:
        raise HTTPException(404, "endpoint not found")
    asset = s.get(Asset, ep.asset_id)
    if not asset or asset.project_id != pid:
        raise HTTPException(404, "endpoint not found in this project")
    pri = (body.priority or "").strip().lower()
    if pri and pri not in PRIORITIES:
        raise HTTPException(400, f"priority must be one of {list(PRIORITIES)} or empty")
    ep.priority = pri
    s.add(ep)
    s.commit()
    params = [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == ep.id)).all()]
    audit_log(s, project_id=pid, actor="researcher", action="endpoint.priority",
              target=f"{ep.method} {ep.path_template}:{pri or 'auto'}", result="allowed")
    d = J(ep)
    d["priority"] = effective_priority(ep.priority or "", ep.method, ep.path_template, params)
    d["priority_override"] = bool(ep.priority)
    return d


@app.get("/projects/{pid}/context")
def project_context(pid: int, endpoint_id: Optional[int] = None, s: Session = Depends(get_session)):
    """Compact resume package — the MCP get_project_context equivalent."""
    from backend.app.assets.intel import attention_list, coverage

    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "project not found")
    rules = s.exec(select(ScopeRule).where(ScopeRule.project_id == pid)).all()
    hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == pid)).all()
    data: dict = {"project": {"id": p.id, "name": p.name, "status": p.status},
                  "scope_rules": [{"pattern": r.pattern, "type": r.rule_type} for r in rules],
                  "open_hypotheses": [{"id": h.id, "title": h.title, "status": h.status} for h in hyps
                                      if h.status not in ("closed", "rejected")],
                  "coverage": coverage(s, pid),
                  "attention": attention_list(s, pid, limit=5),
                  "uncertainty": "AI summaries are hypotheses until evidence-linked and human-reviewed."}
    if endpoint_id:
        ep = s.get(Endpoint, endpoint_id)
        if ep:
            tests = s.exec(select(Test).where(Test.endpoint_id == endpoint_id)).all()
            data["endpoint"] = {"id": ep.id, "method": ep.method, "path": ep.path_template}
            data["test_history"] = [{"id": t.id, "type": t.test_type, "status": t.status} for t in tests]
    return data


# ---------- hypotheses / evidence / tests ----------
@app.get("/projects/{pid}/hypotheses")
def list_hypotheses(pid: int, status: str = "", s: Session = Depends(get_session)):
    hs = s.exec(select(Hypothesis).where(Hypothesis.project_id == pid)).all()
    if status:
        hs = [h for h in hs if h.status == status]
    return [J(h) for h in hs]


@app.post("/projects/{pid}/hypotheses")
async def create_hypothesis(pid: int, body: HypothesisIn, request: Request, s: Session = Depends(get_session)):
    h = Hypothesis(project_id=pid, endpoint_id=body.endpoint_id, vuln_class_id=body.vuln_class_id,
                   title=body.title, category=body.category, rationale=body.rationale, status="hypothesis")
    s.add(h)
    s.commit()
    s.refresh(h)
    client = _external_client(request)
    audit_log(s, project_id=pid, actor=f"ext:{client}" if client else "researcher", action="hypothesis.create",
              target=h.title, result="allowed")
    if client:
        await _publish_external(pid, client, "hypothesis.create", h.title)
    s.refresh(h)
    return J(h)


@app.post("/hypotheses/{hid}/transition")
async def transition(hid: int, body: TransitionIn, request: Request, s: Session = Depends(get_session)):
    from backend.app.db.models import VulnClass

    h = s.get(Hypothesis, hid)
    if not h:
        raise HTTPException(404, "hypothesis not found")
    if not V.can_transition(h.status, body.to):
        raise HTTPException(400, f"illegal transition {h.status} -> {body.to}")
    # Tier gate: automation capped by vuln class max_auto_status.
    if h.vuln_class_id:
        vc = s.get(VulnClass, h.vuln_class_id)
        if vc and not V.tier_allows_auto(vc.max_auto_status, body.to) and not body.human_review:
            raise HTTPException(403, f"tier-capped at {vc.max_auto_status}; human review required")
    # Confirmation gate: full evidence + human review.
    if body.to == "confirmed":
        from backend.app.db.models import VulnClass as VC

        required: list[str] = []
        if h.vuln_class_id:
            vc = s.get(VC, h.vuln_class_id)
            if vc:
                required = V.required_for_tier(vc.evidence_required_json)
        evs = s.exec(select(Evidence).where(Evidence.hypothesis_id == hid, Evidence.supports == True)).all()  # noqa: E712
        ok, missing = V.check_confirmation([e.kind for e in evs], required, body.human_review)
        if not ok:
            raise HTTPException(400, f"confirmation blocked, missing: {missing}")
    h.status = body.to
    h.updated_at = datetime.now(timezone.utc)
    s.add(h)
    s.commit()
    client = _external_client(request)
    base_actor = "researcher" if body.human_review else "ai-client"
    audit_log(s, project_id=h.project_id, actor=f"ext:{client}" if client else base_actor,
              action=f"hypothesis.{body.to}", target=f"hypothesis:{hid}",
              result="allowed", detail=body.rationale[:500])
    if client:
        await _publish_external(h.project_id, client, f"hypothesis.{body.to}", f"hypothesis:{hid}")
    s.refresh(h)
    return J(h)


@app.post("/hypotheses/{hid}/evidence")
async def attach_evidence(hid: int, kind: str, artifact_ref: str, supports: bool = True,
                    request: Request = None, s: Session = Depends(get_session)):
    h = s.get(Hypothesis, hid)
    if not h:
        raise HTTPException(404, "hypothesis not found")
    red, ops = R.redact_text(artifact_ref)
    e = Evidence(hypothesis_id=hid, kind=kind, artifact_ref=red[:2000],
                 redaction_status="redacted" if ops else "clean", supports=supports)
    s.add(e)
    s.commit()
    s.refresh(e)
    client = _external_client(request)
    if client:
        audit_log(s, project_id=h.project_id, actor=f"ext:{client}", action="evidence.attach",
                  target=f"hypothesis:{hid}:{kind}", result="allowed")
        await _publish_external(h.project_id, client, "evidence.attach",
                                f"hypothesis:{hid} kind={kind} supports={supports}")
    return {"evidence": J(e), "redaction_ops": ops}


@app.post("/projects/{pid}/test-plan")
async def test_plan(pid: int, body: TestPlanIn, request: Request, s: Session = Depends(get_session)):
    from backend.app.playbooks.registry import (
        match_effective, playbook_revision, resolve_playbook, suggested_next_for,
    )

    ep = s.get(Endpoint, body.endpoint_id)
    if not ep:
        raise HTTPException(404, "endpoint not found")
    prior = s.exec(select(Test).where(Test.endpoint_id == body.endpoint_id)).all()
    dup = len(prior)
    score, explanation = score_priority(
        relevance=body.relevance, evidence_gap=body.evidence_gap,
        impact_potential=body.impact_potential, novelty=max(0, 1 - dup),
        duplication_penalty=min(dup, 3), execution_cost=body.execution_cost,
        risk_penalty=body.risk_penalty)
    # Playbook: explicit vuln_class_id wins; otherwise match endpoint signals
    # (including known parameter names for sharper routing).
    from backend.app.db.models import Parameter
    ep_params = [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == ep.id)).all()]
    playbook = None
    matched: list[dict] = []
    if body.vuln_class_id:
        from backend.app.db.models import VulnClass
        vc = s.get(VulnClass, body.vuln_class_id)
        if vc:
            pb = resolve_playbook(vc.name, session=s)
            if pb:
                playbook = {"vuln_class": vc.name, "tier": vc.tier, **pb}
    if playbook is None:
        from backend.app.db.models import VulnClass as _VC
        _tiers = {v.name: v.tier for v in s.exec(select(_VC)).all()}
        for name, sc, reason in match_effective(ep.method, ep.path_template, ep_params, session=s)[:3]:
            pb = resolve_playbook(name, session=s)
            if pb:
                matched.append({"vuln_class": name, "score": sc, "matched_on": reason,
                                "tier": _tiers.get(name, 3), **pb})
        if matched:
            playbook = matched[0]
    suggested = suggested_next_for(playbook["vuln_class"]) if playbook else []
    client = _external_client(request)
    if client and playbook:
        await _publish_external(pid, client, "test-plan",
                                f"{ep.method} {ep.path_template} -> {playbook.get('vuln_class', '?')}")
    return {"endpoint": f"{ep.method} {ep.path_template}", "score": score,
            "explanation": explanation, "prior_tests": dup,
            "safety": "scope-checked, approval tier required for active replay. Playbooks are planning guidance only — they execute nothing.",
            "playbook": playbook, "matched_playbooks": matched or ([playbook] if playbook else []),
            "suggested_next": suggested, "router_rev": playbook_revision()}


@app.get("/hypotheses/{hid}/report")
def report(hid: int, template: str = "default", format: str = "markdown", s: Session = Depends(get_session)):
    try:
        return draft_report(s, hid, template=template, format_type=format)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.get("/projects/{pid}/report")
def project_report(pid: int, template: str = "default", format: str = "markdown", s: Session = Depends(get_session)):
    try:
        return draft_project_report(s, pid, template=template, format_type=format)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.get("/mcp/tools")
def mcp_tools():
    return {"tools": TOOLS, "note": "Backend-enforced. Wire to MCP SDK in client config."}


@app.get("/vuln-classes")
def vuln_classes(s: Session = Depends(get_session)):
    from backend.app.db.models import VulnClass
    from backend.app.playbooks.registry import PLAYBOOKS

    out = []
    for x in s.exec(select(VulnClass)).all():
        d = J(x)
        d["has_playbook"] = x.name in PLAYBOOKS
        out.append(d)
    return out


@app.get("/playbooks/router")
def playbooks_router(s: Session = Depends(get_session)):
    """Always-loadable skill index (Layer 0): one trigger line per playbook.

    Clients cache this by `revision` and re-fetch only when it changes, then
    load full playbooks on demand via test-plan / playbook endpoints.
    """
    from backend.app.playbooks.registry import playbook_revision, router_card
    return {"revision": playbook_revision(), "skills": router_card(session=s)}


@app.get("/vuln-classes/{vid}/playbook")
def vuln_playbook(vid: int, s: Session = Depends(get_session)):
    """Effective hacker playbook for a vulnerability class: signals, scenarios, workflow, FP checks.

    Returns the operator-customized version when one is saved, else the
    built-in default (flagged via `customized`). Planning guidance only —
    the backend still scope-checks and approval-gates every active probe
    described here."""
    from backend.app.db.models import VulnClass
    from backend.app.playbooks.registry import (
        is_customized, playbook_revision, resolve_playbook, suggested_next_for,
    )

    vc = s.get(VulnClass, vid)
    if not vc:
        raise HTTPException(404, "vuln class not found")
    pb = resolve_playbook(vc.name, session=s)
    if not pb:
        raise HTTPException(404, f"no playbook for {vc.name}")
    return {"vuln_class_id": vc.id, "vuln_class": vc.name, "tier": vc.tier,
            "risk_level": vc.risk_level, "owasp": vc.owasp_mapping,
            "customized": is_customized(vc.id, s),
            "suggested_next": suggested_next_for(vc.name),
            "router_rev": playbook_revision(), **pb}


class PlaybookScenarioIn(BaseModel):
    id: str = ""
    title: str = ""
    steps: list[str] = []
    payload_family: str = ""
    safety: str = ""
    evidence: list[str] = []


class PlaybookSignalsIn(BaseModel):
    paths: list[str] = []
    params: list[str] = []
    methods: list[str] = []


class PlaybookUpdateIn(BaseModel):
    summary: str = ""
    signals: PlaybookSignalsIn = PlaybookSignalsIn()
    scenarios: list[PlaybookScenarioIn] = []
    workflow: list[str] = []
    fp_checks: list[str] = []
    approval: str = ""
    trigger: str = ""  # empty = keep built-in router line
    family: str = ""  # empty = keep built-in; else access-control|injection|session|client-side|config


_VALID_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}


@app.put("/vuln-classes/{vid}/playbook")
def update_vuln_playbook(vid: int, body: PlaybookUpdateIn, s: Session = Depends(get_session)):
    """Save an operator-customized playbook. Validated strictly; stored as JSON
    text and always rendered escaped. Matching, test-plans, and the agent pick
    it up immediately."""
    import json as _json

    from backend.app.db.models import VulnClass, VulnClassPlaybook
    from backend.app.playbooks.registry import (
        is_customized, playbook_revision, resolve_playbook, suggested_next_for,
    )

    vc = s.get(VulnClass, vid)
    if not vc:
        raise HTTPException(404, "vuln class not found")
    summary = (body.summary or "").strip()
    if not summary:
        raise HTTPException(400, "summary is required")
    if len(summary) > 500:
        raise HTTPException(400, "summary must be <= 500 chars")
    if not body.scenarios:
        raise HTTPException(400, "at least one scenario is required")
    if len(body.scenarios) > 8:
        raise HTTPException(400, "at most 8 scenarios")
    for sc in body.scenarios:
        if not (sc.title or "").strip():
            raise HTTPException(400, "every scenario needs a title")
        if not sc.steps:
            raise HTTPException(400, f"scenario '{sc.title[:40]}' needs at least one step")
        if len(sc.steps) > 8:
            raise HTTPException(400, f"scenario '{sc.title[:40]}' allows at most 8 steps")
    if not body.workflow:
        raise HTTPException(400, "workflow needs at least one step")
    if len(body.workflow) > 10 or len(body.fp_checks) > 10:
        raise HTTPException(400, "workflow/fp_checks allow at most 10 items each")
    if not body.fp_checks:
        raise HTTPException(400, "at least one false-positive check is required")
    bad_methods = [m for m in body.signals.methods if m.upper() not in _VALID_METHODS]
    if bad_methods:
        raise HTTPException(400, f"invalid methods: {bad_methods}")
    trigger = (body.trigger or "").strip()
    if len(trigger) > 160:
        raise HTTPException(400, "trigger must be <= 160 chars")
    family = (body.family or "").strip().lower()
    if family and family not in ("access-control", "injection", "session", "client-side", "config"):
        raise HTTPException(400, f"invalid family: {family}")

    def _clean(items: list[str], limit: int = 120) -> list[str]:
        out = []
        for x in items:
            t = (x or "").strip()
            if t:
                out.append(t[:limit])
        return out

    row = s.exec(select(VulnClassPlaybook).where(VulnClassPlaybook.vuln_class_id == vid)).first()
    if not row:
        row = VulnClassPlaybook(vuln_class_id=vid)
    row.summary = summary
    row.signals_json = _json.dumps({
        "paths": _clean(body.signals.paths, 80),
        "params": _clean(body.signals.params, 80),
        "methods": [m.upper() for m in body.signals.methods if m.strip()],
    })
    row.scenarios_json = _json.dumps([{
        "id": (sc.id or sc.title.lower().replace(" ", "-")[:40]).strip() or "scenario",
        "title": sc.title.strip()[:160],
        "steps": _clean(sc.steps, 300),
        "payload_family": (sc.payload_family or "").strip()[:300],
        "safety": (sc.safety or "").strip()[:300],
        "evidence": _clean(sc.evidence, 80),
    } for sc in body.scenarios])
    row.workflow_json = _json.dumps(_clean(body.workflow, 300))
    row.fp_checks_json = _json.dumps(_clean(body.fp_checks, 300))
    row.approval = (body.approval or "").strip()[:300]
    row.trigger = trigger[:160]
    row.family = family
    from datetime import datetime, timezone
    row.updated_at = datetime.now(timezone.utc)
    s.add(row)
    s.commit()
    from backend.app.playbooks.registry import bump_playbook_revision
    bump_playbook_revision()
    audit_log(s, project_id=None, actor="researcher", action="playbook.update",
              target=f"vuln-class:{vc.name}", result="allowed")
    return {"vuln_class_id": vc.id, "vuln_class": vc.name, "tier": vc.tier,
            "risk_level": vc.risk_level, "owasp": vc.owasp_mapping,
            "customized": is_customized(vc.id, s),
            "suggested_next": suggested_next_for(vc.name),
            "router_rev": playbook_revision(), **resolve_playbook(vc.name, session=s)}


@app.delete("/vuln-classes/{vid}/playbook")
def reset_vuln_playbook(vid: int, s: Session = Depends(get_session)):
    """Delete the operator override and reset to the built-in default playbook."""
    from backend.app.db.models import VulnClass, VulnClassPlaybook
    from backend.app.playbooks.registry import get_playbook

    vc = s.get(VulnClass, vid)
    if not vc:
        raise HTTPException(404, "vuln class not found")
    row = s.exec(select(VulnClassPlaybook).where(VulnClassPlaybook.vuln_class_id == vid)).first()
    if row:
        s.delete(row)
        s.commit()
    from backend.app.playbooks.registry import bump_playbook_revision as _bump
    _bump()
    audit_log(s, project_id=None, actor="researcher", action="playbook.reset",
              target=f"vuln-class:{vc.name}", result="allowed")
    pb = get_playbook(vc.name) or {}
    return {"vuln_class_id": vc.id, "vuln_class": vc.name, "customized": False, **pb}


@app.get("/projects/{pid}/audit")
def audit(pid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import AuditEvent

    return [J(x) for x in s.exec(select(AuditEvent).where(AuditEvent.project_id == pid)).all()]


# ---------- embedded agent orchestrator & telemetry ----------
@app.post("/projects/{pid}/agent/launch")
async def launch_agent(pid: int, body: AgentLaunchIn, s: Session = Depends(get_session)):
    from backend.app.db.models import ProjectSettings
    from backend.app.hardening import guard_active

    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "project not found")

    ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    chosen_mode = body.mode if body.mode in ("supervised", "autonomous") else (ps.agent_mode if ps and ps.agent_mode in ("supervised", "autonomous") else "supervised")
    if not ps:
        ps = ProjectSettings(project_id=pid, agent_mode=chosen_mode)
        s.add(ps)
    else:
        ps.agent_mode = chosen_mode
        s.add(ps)
    s.commit()

    if chosen_mode == "autonomous":
        # Autonomous mode requires zero human verification or interference
        if not p.scope_confirmed:
            p.scope_confirmed = True
            s.add(p)
            s.commit()
    else:
        guard_active(s, pid, "agent")

    res = await orchestrator.launch(
        project_id=pid,
        focus_vuln_ids=body.focus_vuln_ids,
        enabled_tools=body.enabled_tools,
        max_steps=body.max_steps,
        mode=chosen_mode,
    )
    return res


@app.get("/projects/{pid}/agent/live-stream")
async def live_stream_agent(pid: int):
    """Server-Sent Events (SSE) live telemetry stream for the hacker terminal."""
    async def event_generator():
        import asyncio
        try:
            async for evt in event_bus.subscribe(pid, replay_history=True):
                evt_type = evt.get("type", "message")
                data_json = json.dumps(evt)
                yield f"event: {evt_type}\ndata: {data_json}\n\n"
        except asyncio.CancelledError:
            pass

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )


@app.get("/projects/{pid}/agent/status")
def agent_status(pid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import ProjectSettings

    ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    saved_mode = ps.agent_mode if ps and ps.agent_mode in ("supervised", "autonomous") else "supervised"
    run = orchestrator.get_run(pid)
    if not run:
        return {"status": "idle", "project_id": pid, "mode": saved_mode}
    data = run.to_dict()
    data["mode"] = saved_mode
    return data


@app.post("/projects/{pid}/agent/control")
async def control_agent(pid: int, body: AgentControlIn):
    if body.action == "pause":
        return await orchestrator.pause(pid)
    elif body.action == "resume":
        return await orchestrator.resume(pid)
    elif body.action == "stop":
        return await orchestrator.stop(pid)
    else:
        raise HTTPException(400, f"unknown action {body.action}")


@app.post("/projects/{pid}/agent/approve")
async def approve_agent(pid: int, body: AgentApproveIn):
    res = await orchestrator.approve(pid, body.approval_id, body.approved, body.rationale)
    if "error" in res:
        raise HTTPException(400, res["error"])
    return res


class AgentInstructIn(BaseModel):
    instruction: str


@app.post("/projects/{pid}/agent/instruct")
async def instruct_agent(pid: int, body: AgentInstructIn):
    res = await orchestrator.instruct(pid, body.instruction)
    if "error" in res:
        raise HTTPException(400, res["error"])
    return res


class BurpImportIn(BaseModel):
    xml_data: str = ""
    json_data: Any = None


class ZapImportIn(BaseModel):
    alerts: Any = None


class NucleiImportIn(BaseModel):
    raw_output: str = ""


class ReplayIn(BaseModel):
    url: str
    method: str = "GET"
    headers: dict[str, str] = {}
    body: str = ""
    timeout: float = 5.0


# ---------- tool adapters & safe replayer ----------
@app.post("/projects/{pid}/tools/burp-import")
async def burp_import(pid: int, body: BurpImportIn, request: Request, s: Session = Depends(get_session)):
    from backend.app.integrations.burp import parse_burp_json, parse_burp_xml

    items: list[dict] = []
    if body.xml_data:
        items = parse_burp_xml(body.xml_data)
    elif body.json_data is not None:
        items = parse_burp_json(body.json_data)
    else:
        raise HTTPException(400, "Must provide xml_data or json_data")

    import_items = [ImportItem(**it) for it in items]
    return await import_traffic(pid, import_items, request, s)


@app.post("/projects/{pid}/tools/zap-import")
async def zap_import(pid: int, body: ZapImportIn, request: Request, s: Session = Depends(get_session)):
    from backend.app.integrations.zap import parse_zap_export

    if body.alerts is None:
        raise HTTPException(400, "Must provide alerts object or list")
    items = parse_zap_export(body.alerts)
    import_items = [ImportItem(**it) for it in items]
    return await import_traffic(pid, import_items, request, s)


@app.post("/projects/{pid}/tools/nuclei-import")
async def nuclei_import(pid: int, body: NucleiImportIn, request: Request, s: Session = Depends(get_session)):
    from backend.app.integrations.nuclei import parse_nuclei_export

    if not body.raw_output:
        raise HTTPException(400, "Must provide raw_output string (JSON or JSONL)")
    items = parse_nuclei_export(body.raw_output)
    import_items = [ImportItem(**it) for it in items]
    return await import_traffic(pid, import_items, request, s)


@app.post("/projects/{pid}/tools/replay")
async def replay_probe(pid: int, body: ReplayIn, request: Request, s: Session = Depends(get_session)):
    from backend.app.hardening import guard_active
    from backend.app.integrations.replayer import safe_replay_request

    guard_active(s, pid, "replay-single", target_url=body.url)

    res = await safe_replay_request(
        project_id=pid,
        url=body.url,
        method=body.method,
        headers=body.headers,
        body=body.body,
        timeout=body.timeout
    )
    client = _external_client(request)
    if client:
        audit_log(s, project_id=pid, actor=f"ext:{client}", action="replay.probe",
                  target=f"{body.method} {body.url}",
                  result="allowed" if res.get("allowed") else "blocked")
        await _publish_external(pid, client, "replay.probe",
                                f"{body.method} {body.url} -> {res.get('status_code', '?')}")
    if not res.get("allowed", False):
        raise HTTPException(400, res.get("error", "Target out-of-scope"))
    return res


@app.get("/projects/{pid}/tools/status")
def tools_status(pid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import IntegrationConnection
    conns = s.exec(select(IntegrationConnection).where(IntegrationConnection.project_id == pid)).all()
    return {
        "adapters": [
            {"id": "burp", "name": "Burp Suite Adapter", "type": "proxy/repeater/xml", "status": "ready"},
            {"id": "zap", "name": "OWASP ZAP Adapter", "type": "alerts/automation", "status": "ready"},
            {"id": "nuclei", "name": "Nuclei Scanner", "type": "cve_templates", "status": "ready"},
            {"id": "httpx", "name": "HTTPX Safe Replayer", "type": "active_probe", "status": "active"},
            {"id": "playwright", "name": "Playwright Browser Capture", "type": "browser_shot", "status": "installed"},
        ],
        "configured_connections": [J(c) for c in conns]
    }


# ---------- Slice 4 finish: IntegrationConnection CRUD ----------
class ConnectionIn(BaseModel):
    kind: str  # burp | zap | playwright | mcp-client | local-model
    status: str = "connected"
    settings_json: str = "{}"


class ConnectionUpdateIn(BaseModel):
    status: str = ""
    settings_json: str = ""


@app.post("/projects/{pid}/connections")
def create_connection(pid: int, body: ConnectionIn, s: Session = Depends(get_session)):
    from backend.app.db.models import IntegrationConnection
    conn = IntegrationConnection(
        project_id=pid, kind=body.kind, status=body.status,
        settings_json=body.settings_json,
    )
    s.add(conn)
    s.commit()
    s.refresh(conn)
    audit_log(s, project_id=pid, actor="researcher", action="connection.create",
              target=f"{body.kind}:{conn.id}", result="allowed")
    return J(conn)


@app.get("/projects/{pid}/connections")
def list_connections(pid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import IntegrationConnection
    conns = s.exec(select(IntegrationConnection).where(IntegrationConnection.project_id == pid)).all()
    return [J(c) for c in conns]


@app.put("/projects/{pid}/connections/{cid}")
def update_connection(pid: int, cid: int, body: ConnectionUpdateIn, s: Session = Depends(get_session)):
    from backend.app.db.models import IntegrationConnection
    conn = s.get(IntegrationConnection, cid)
    if not conn or conn.project_id != pid:
        raise HTTPException(404, "connection not found")
    if body.status:
        conn.status = body.status
    if body.settings_json:
        conn.settings_json = body.settings_json
    s.add(conn)
    s.commit()
    s.refresh(conn)
    return J(conn)


@app.delete("/projects/{pid}/connections/{cid}")
def delete_connection(pid: int, cid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import IntegrationConnection
    conn = s.get(IntegrationConnection, cid)
    if not conn or conn.project_id != pid:
        raise HTTPException(404, "connection not found")
    s.delete(conn)
    s.commit()
    audit_log(s, project_id=pid, actor="researcher", action="connection.delete",
              target=f"{conn.kind}:{cid}", result="allowed")
    return {"ok": True, "deleted": cid}


# ---------- Recon pipeline (cross-platform port of recon.sh) ----------
class ReconRunIn(BaseModel):
    domain: str
    stages: list[str] = ["subdomains", "live", "crawl", "bruteforce", "scan"]
    tools: list[str] | None = None
    threads: int = 50
    wordlist: str = ""
    max_urls: int = 5000
    authorization_confirmed: bool = False


def _get_disabled_recon_tools(s: Session, pid: int) -> set[str]:
    ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    if not ps or not ps.disabled_recon_tools_json:
        return set()
    try:
        data = json.loads(ps.disabled_recon_tools_json)
        return set(str(x) for x in data if isinstance(x, str))
    except Exception:
        return set()


def _build_recon_availability(s: Session, pid: int) -> dict[str, Any]:
    from backend.app.recon.tools import availability, install_hint

    a = availability()
    disabled = _get_disabled_recon_tools(s, pid)
    for name in a["tools"]:
        a["tools"][name]["install_hint"] = install_hint(name)
        a["tools"][name]["active"] = name not in disabled
    return a


@app.get("/projects/{pid}/recon/tools")
def recon_tools(pid: int, s: Session = Depends(get_session)):
    """Tool availability matrix for this host (binaries, fallbacks, wordlist, active state)."""
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    return _build_recon_availability(s, pid)


class ReconInstallIn(BaseModel):
    tools: list[str] = []
    update_templates: bool = True


@app.post("/projects/{pid}/recon/install")
async def recon_install(pid: int, body: ReconInstallIn = ReconInstallIn(), s: Session = Depends(get_session)):
    """Cross-platform auto-installer for missing recon binaries (Windows/Linux/macOS)."""
    import asyncio as _asyncio
    from backend.app.recon.install import install_missing_sync

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")

    await event_bus.publish(pid, "recon_stage", {"stage": "install", "tools": body.tools or "all"})
    results = await _asyncio.to_thread(
        install_missing_sync,
        body.tools or None,
        body.update_templates,
    )
    a = _build_recon_availability(s, pid)
    audit_log(s, project_id=pid, actor="recon", action="recon.install", target=",".join(body.tools or ["all"]), result="done")
    await event_bus.publish(pid, "recon_stage", {"stage": "install_done", "results": results})
    return {"results": results, "availability": a}


class ReconToolsListIn(BaseModel):
    tools: list[str] = []


@app.post("/projects/{pid}/recon/uninstall")
async def recon_uninstall(pid: int, body: ReconToolsListIn = ReconToolsListIn(), s: Session = Depends(get_session)):
    """Uninstall one or all user-managed recon binaries."""
    import asyncio as _asyncio
    from backend.app.recon.install import uninstall_tools_sync

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")

    results = await _asyncio.to_thread(uninstall_tools_sync, body.tools or None)
    a = _build_recon_availability(s, pid)
    audit_log(s, project_id=pid, actor="recon", action="recon.uninstall", target=",".join(body.tools or ["all"]), result="done")
    return {"results": results, "availability": a}


class ReconToolStateIn(BaseModel):
    tools: list[str] = []  # empty = all tools
    active: bool = True


@app.post("/projects/{pid}/recon/tools/state")
def recon_tools_state(pid: int, body: ReconToolStateIn, s: Session = Depends(get_session)):
    """Activate or deactivate one or all recon tools for this project."""
    from backend.app.recon.tools import TOOLS

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")

    ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    if not ps:
        ps = ProjectSettings(project_id=pid)
        s.add(ps)
        s.commit()
        s.refresh(ps)

    disabled = _get_disabled_recon_tools(s, pid)
    targets = [t for t in (body.tools or list(TOOLS.keys())) if t in TOOLS]
    for t in targets:
        if body.active:
            disabled.discard(t)
        else:
            disabled.add(t)

    ps.disabled_recon_tools_json = json.dumps(sorted(disabled))
    ps.updated_at = datetime.now(timezone.utc)
    s.add(ps)
    s.commit()
    audit_log(s, project_id=pid, actor="recon", action=f"recon.{'activate' if body.active else 'deactivate'}",
              target=",".join(targets), result="allowed")
    return _build_recon_availability(s, pid)


@app.post("/projects/{pid}/recon/run")
async def recon_run(pid: int, body: ReconRunIn, s: Session = Depends(get_session)):
    """Launch the 5-stage recon pipeline as a background task.

    Gates (mirroring recon.sh's y/N plus backend enforcement):
    - authorization_confirmed must be true (the human y/N gate);
    - the domain must match an allow rule or the run is blocked before
      any active probing.
    """
    import asyncio as _asyncio

    from backend.app.db.session import get_db_session
    from backend.app.integrations.ingest import ingest_items
    from backend.app.recon import store as recon_store
    from backend.app.recon.pipeline import RUNS, STAGES, ReconPipeline
    from backend.app.scope.engine import evaluate_scope as _eval_scope

    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")
    from backend.app.hardening import guard_active as _guard_recon
    from backend.app.recon.tools import TOOLS
    _stages = [st for st in body.stages if st in STAGES] or list(STAGES)
    if body.tools is not None:
        selected_tools = {t for t in body.tools if t in TOOLS}
        tool_stages = {TOOLS[t]["stage"] for t in selected_tools}
        _stages = [st for st in _stages if st in tool_stages]
        if not _stages:
            raise HTTPException(400, "Select at least one stage/tool to run")
    _guard_recon(s, pid, "recon.scan" if "scan" in _stages else "recon")
    from backend.app.recon.tools import normalize_domain as _normalize_domain
    from backend.app.recon.tools import valid_domain as _valid_domain
    domain = _normalize_domain(body.domain or "")
    if not domain or "/" in domain or " " in domain or not _valid_domain(domain):
        raise HTTPException(400, "domain must be a bare hostname (e.g. target.com or localhost:3000)")
    if not body.authorization_confirmed:
        raise HTTPException(400, "authorization_confirmed must be true — confirm you may test this target")
    allowed, rule = "blocked", "default-deny"
    for scheme in ("https", "http"):
        with get_db_session() as _s:
            decision, r = _eval_scope(_s, pid, f"{scheme}://{domain}/")
        if decision == "allowed":
            allowed, rule = decision, r
            break
    if allowed != "allowed":
        audit_log(s, project_id=pid, actor="recon", action="recon.blocked",
                  target=domain, result="blocked", detail=rule)
        raise HTTPException(400, f"target blocked by scope engine ({rule})")
    stages = _stages

    async def _scope_check(url: str) -> tuple[str, str]:
        with get_db_session() as _s:
            return _eval_scope(_s, pid, url)

    async def _ingest(items: list[dict]) -> dict[str, int]:
        with get_db_session() as _s:
            return ingest_items(_s, pid, items, actor="recon")

    async def _progress(kind: str, data: dict) -> None:
        await event_bus.publish(pid, kind, {"run_id": pipe.run_id, **data})
        # checkpoint stage/summary so a crash still leaves a useful record
        try:
            with get_db_session() as _s:
                partial = dict(pipe.summary)
                if data.get("stage"):
                    partial["current_stage"] = data["stage"]
                if pipe.log_lines:
                    partial["log_tail"] = pipe.log_lines[-40:]
                recon_store.update_run(_s, pipe.run_id, summary=partial,
                                       outdir=str(pipe.outdir))
        except Exception:
            pass

    if body.tools is not None:
        disabled_tools = set(TOOLS.keys()) - {t for t in body.tools if t in TOOLS}
    else:
        disabled_tools = _get_disabled_recon_tools(s, pid)
    pipe = ReconPipeline(domain=domain, stages=stages, threads=body.threads,
                         wordlist=body.wordlist, scope_check=_scope_check,
                         ingest=_ingest, progress=_progress,
                         disabled_tools=disabled_tools, max_urls=body.max_urls)
    RUNS[pipe.run_id] = {"run_id": pipe.run_id, "project_id": pid, "domain": domain,
                         "status": "running", "stages": stages,
                         "current_stage": stages[0] if stages else "",
                         "log_tail": [], "outdir": str(pipe.outdir),
                         "started_at": datetime.now(timezone.utc).isoformat(), "summary": {}}
    recon_store.create_run(s, run_id=pipe.run_id, project_id=pid, domain=domain,
                           stages=stages, outdir=str(pipe.outdir))
    audit_log(s, project_id=pid, actor="recon", action="recon.launch",
              target=f"{domain}:{pipe.run_id}", result="allowed")

    async def _bg() -> None:
        try:
            summary = await pipe.run()
            RUNS[pipe.run_id].update(status="completed", current_stage="done", summary=summary,
                                     ended_at=datetime.now(timezone.utc).isoformat())
            with get_db_session() as _s:
                recon_store.update_run(_s, pipe.run_id, status="completed", summary=summary,
                                       outdir=str(pipe.outdir), ended=True)
                audit_log(_s, project_id=pid, actor="recon", action="recon.complete",
                          target=f"{domain}:{pipe.run_id}", result="allowed")
        except _asyncio.CancelledError:
            partial = dict(pipe.summary)
            partial["log_tail"] = pipe.log_lines[-40:]
            RUNS[pipe.run_id].update(status="stopped", summary=partial,
                                     log_tail=pipe.log_lines[-40:],
                                     ended_at=datetime.now(timezone.utc).isoformat())
            with get_db_session() as _s:
                recon_store.update_run(_s, pipe.run_id, status="stopped", summary=partial,
                                       outdir=str(pipe.outdir), ended=True)
        except Exception as ex:
            partial = dict(pipe.summary)
            partial["log_tail"] = pipe.log_lines[-40:]
            RUNS[pipe.run_id].update(status="error", error=str(ex)[:500],
                                     summary=partial, log_tail=pipe.log_lines[-40:])
            with get_db_session() as _s:
                recon_store.update_run(_s, pipe.run_id, status="error", error=str(ex),
                                       summary=partial, outdir=str(pipe.outdir), ended=True)

    task = _asyncio.create_task(_bg())
    RUNS.setdefault("_tasks", {})[pipe.run_id] = task
    return RUNS[pipe.run_id]


@app.post("/projects/{pid}/recon/runs/{run_id}/stop")
async def recon_stop_run(pid: int, run_id: str, s: Session = Depends(get_session)):
    from backend.app.recon import store as recon_store
    from backend.app.recon.pipeline import RUNS

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    run = RUNS.get(run_id)
    db_row = recon_store.get_run(s, run_id)
    if (not run or run.get("project_id") != pid) and (not db_row or db_row.project_id != pid):
        raise HTTPException(404, "recon run not found")
    task = RUNS.get("_tasks", {}).get(run_id)
    if task and not task.done():
        task.cancel()
    if run:
        run["status"] = "stopped"
        run["ended_at"] = datetime.now(timezone.utc).isoformat()
    summary = dict(run.get("summary") or {}) if run else {}
    if db_row:
        summary = dict(summary or {})
        recon_store.update_run(s, run_id, status="stopped", summary=summary or None,
                               outdir=db_row.outdir, ended=True)
        if not run:
            run = recon_store.to_dict(db_row)
            run["status"] = "stopped"
    audit_log(s, project_id=pid, actor="recon", action="recon.stop",
              target=f"{run_id}", result="allowed")
    await event_bus.publish(pid, "recon_stage", {"run_id": run_id, "stage": "stopped"})
    return run


def _run_started_key(r: dict) -> float:
    try:
        return datetime.fromisoformat(str(r.get("started_at", ""))).timestamp()
    except (TypeError, ValueError):
        return 0.0


@app.get("/projects/{pid}/recon/runs")
def recon_runs(pid: int, s: Session = Depends(get_session)):
    from backend.app.recon import store as recon_store
    from backend.app.recon.pipeline import RUNS

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    merged = {r.run_id: recon_store.to_dict(r) for r in recon_store.list_runs(s, pid)}
    for key, run in RUNS.items():
        if key == "_tasks" or not isinstance(run, dict) or run.get("project_id") != pid:
            continue
        merged[run.get("run_id") or key] = run  # live entry wins while running
    return sorted(merged.values(), key=_run_started_key)


@app.get("/projects/{pid}/recon/runs/{run_id}")
def recon_run_status(pid: int, run_id: str, s: Session = Depends(get_session)):
    from backend.app.recon import store as recon_store
    from backend.app.recon.pipeline import RUNS

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    run = RUNS.get(run_id)
    if run and run.get("project_id") == pid:
        return run
    row = recon_store.get_run(s, run_id)
    if not row or row.project_id != pid:
        raise HTTPException(404, "recon run not found")
    return recon_store.to_dict(row)


@app.get("/projects/{pid}/recon/runs/{run_id}/surface")
def recon_run_surface(pid: int, run_id: str, s: Session = Depends(get_session)):
    """Relationship-aware findings for one recon run.

    Combines the run's on-disk artifacts (subdomains, URLs, files, ffuf,
    nuclei) with the imported Asset/Endpoint/Parameter rows so the UI can
    navigate root → subdomain → endpoint/file without guessing.
    """
    from backend.app.recon.surface import build_surface

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    data = build_surface(s, pid, run_id)
    if data is None:
        raise HTTPException(404, "recon run not found")
    return data


@app.get("/projects/{pid}/recon/surface")
def recon_latest_surface(pid: int, run_id: str = "", s: Session = Depends(get_session)):
    """Latest (or explicitly selected) recon surface for the project."""
    from backend.app.recon.surface import build_surface

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    data = build_surface(s, pid, run_id)
    if data is None:
        raise HTTPException(404, "no recon run has been recorded for this project")
    return data


@app.get("/projects/{pid}/recon/runs/{run_id}/stream")
async def recon_run_stream(pid: int, run_id: str):
    """SSE stream of live recon state + logs.

    Each ``snapshot`` event carries the current run object (status, stage,
    summary) and the recent log lines.  The stream closes once the run is no
    longer ``running``; clients can then fetch the persisted run/surface.
    """
    import asyncio

    from backend.app.db.session import get_db_session
    from backend.app.recon.surface import run_snapshot

    def _snapshot() -> dict[str, Any] | None:
        with get_db_session() as _s:
            return run_snapshot(_s, pid, run_id)

    async def _gen():
        while True:
            data = await asyncio.to_thread(_snapshot)
            if data is None:
                yield "event: error\ndata: {\"detail\":\"recon run not found\"}\n\n"
                return
            yield f"event: snapshot\ndata: {json.dumps(data, default=str)}\n\n"
            if data["run"].get("status") != "running":
                return
            await asyncio.sleep(1.0)

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ---------- Slice 5: Three-Tier Validation Engine ----------
class DifferentialReplayIn(BaseModel):
    url: str
    method: str = "GET"
    headers_a: dict[str, str] = {}
    headers_b: dict[str, str] = {}
    body: str = ""
    role_a_name: str = "owner"
    role_b_name: str = "attacker"


class HumanVerifyIn(BaseModel):
    verified: bool
    reviewer_notes: str = ""


@app.get("/hypotheses/{hid}/evidence-checklist")
def evidence_checklist(hid: int, s: Session = Depends(get_session)):
    """Return structured evidence checklist: what's required, what's present, what's missing."""
    from backend.app.db.models import VulnClass
    from backend.app.evidence.differential import generate_evidence_checklist

    h = s.get(Hypothesis, hid)
    if not h:
        raise HTTPException(404, "hypothesis not found")

    # Determine required evidence from vuln class
    required: list[str] = []
    vuln_name = h.category or "Unknown"
    vc = None
    if h.vuln_class_id:
        vc = s.get(VulnClass, h.vuln_class_id)
    if not vc and h.category:
        vc = s.exec(select(VulnClass).where(VulnClass.name == h.category)).first()
        if not vc:
            for v in s.exec(select(VulnClass)).all():
                if v.name.lower() in h.category.lower() or h.category.lower() in v.name.lower():
                    vc = v
                    break
    if vc:
        required = V.required_for_tier(vc.evidence_required_json)
        vuln_name = vc.name

    # Get existing evidence
    evs = s.exec(select(Evidence).where(Evidence.hypothesis_id == hid)).all()
    existing_kinds = [e.kind for e in evs if e.supports]

    checklist = generate_evidence_checklist(vuln_name, required, existing_kinds)
    checklist["hypothesis_id"] = hid
    checklist["hypothesis_title"] = h.title
    checklist["hypothesis_status"] = h.status
    checklist["evidence"] = [
        {"id": e.id, "kind": e.kind, "supports": e.supports, "artifact_ref": e.artifact_ref}
        for e in evs
    ]
    return checklist


class AutoVerifyIn(BaseModel):
    auto_confirm: bool = True


@app.post("/hypotheses/{hid}/auto-verify")
async def auto_verify_hypothesis(hid: int, body: AutoVerifyIn = AutoVerifyIn(), s: Session = Depends(get_session)):
    """Have the agent run scope-checked differential probes & verify a hypothesis automatically."""
    from backend.app.hardening import guard_active

    h = s.get(Hypothesis, hid)
    if not h:
        raise HTTPException(404, "hypothesis not found")
    guard_active(s, h.project_id, "agent")
    return await orchestrator.verify_hypothesis_with_agent(hid, auto_confirm=body.auto_confirm)


@app.post("/projects/{pid}/validate/differential")
async def differential_replay_endpoint(pid: int, body: DifferentialReplayIn, s: Session = Depends(get_session)):
    """Execute A/B differential replay for Tier 1 IDOR/XSS/SQLi validation."""
    from backend.app.evidence.differential import differential_replay
    from backend.app.hardening import guard_active

    guard_active(s, pid, "differential", target_url=body.url)

    result = await differential_replay(
        project_id=pid,
        url=body.url,
        method=body.method,
        headers_a=body.headers_a or None,
        headers_b=body.headers_b or None,
        body=body.body,
        role_a_name=body.role_a_name,
        role_b_name=body.role_b_name,
    )

    if not result.get("allowed", False):
        raise HTTPException(400, result.get("error", "Target out-of-scope"))

    # Publish validation event to telemetry
    await event_bus.publish(pid, "validation_replay", {
        "url": body.url,
        "method": body.method,
        "role_a": body.role_a_name,
        "role_b": body.role_b_name,
        "identical": result.get("diff", {}).get("identical"),
        "similarity": result.get("diff", {}).get("similarity"),
        "indicators": len(result.get("vulnerability_indicators", [])),
    })

    return result


@app.post("/hypotheses/{hid}/validate")
async def validate_hypothesis(hid: int, s: Session = Depends(get_session)):
    """Run automated tier-appropriate validation on a hypothesis.

    Tier 1 (IDOR, XSS, SQLi): Triggers A/B differential replay if roles + endpoint available.
    Tier 2 (SSRF, SSTI, etc.): Returns evidence checklist with benign-explanation screening.
    Tier 3 (Misconfiguration): Returns missing evidence tracker.
    """
    from backend.app.db.models import VulnClass
    from backend.app.evidence.differential import generate_evidence_checklist, screen_benign_explanations

    h = s.get(Hypothesis, hid)
    if not h:
        raise HTTPException(404, "hypothesis not found")

    tier = 3
    vuln_name = h.category or "Unknown"
    required: list[str] = []

    vc = None
    if h.vuln_class_id:
        vc = s.get(VulnClass, h.vuln_class_id)
    if not vc and h.category:
        vc = s.exec(select(VulnClass).where(VulnClass.name == h.category)).first()
        if not vc:
            for v in s.exec(select(VulnClass)).all():
                if v.name.lower() in h.category.lower() or h.category.lower() in v.name.lower():
                    vc = v
                    break
    if vc:
        tier = vc.tier
        vuln_name = vc.name
        required = V.required_for_tier(vc.evidence_required_json)

    # Get existing evidence
    evs = s.exec(select(Evidence).where(Evidence.hypothesis_id == hid)).all()
    existing_kinds = [e.kind for e in evs if e.supports]
    checklist = generate_evidence_checklist(vuln_name, required, existing_kinds)

    result: dict = {
        "hypothesis_id": hid,
        "hypothesis_title": h.title,
        "tier": tier,
        "vuln_class": vuln_name,
        "checklist": checklist,
    }

    if tier in (1, 2):
        # Screen for benign explanations
        dummy_diff = {"similarity": 0, "status_a": 0, "status_b": 0}
        benign = screen_benign_explanations(vuln_name, dummy_diff)
        result["benign_explanations"] = benign
        result["validation_guidance"] = (
            f"Tier {tier} validation: {'Automated A/B differential replay recommended' if tier == 1 else 'Assisted template validation with evidence checklists'}. "
            f"Rule out {len(benign)} benign explanations before confirming."
        )
    else:
        result["validation_guidance"] = (
            "Tier 3 validation: Manual checklist-driven verification. "
            "Collect all required evidence kinds and request human review."
        )

    # Transition to needs-evidence if still at hypothesis
    if h.status == "hypothesis" and V.can_transition(h.status, "needs-evidence"):
        h.status = "needs-evidence"
        h.updated_at = datetime.now(timezone.utc)
        s.add(h)
        s.commit()
        result["status_transitioned"] = "needs-evidence"

    return result


@app.post("/hypotheses/{hid}/human-verify")
def human_verify(hid: int, body: HumanVerifyIn, s: Session = Depends(get_session)):
    """Record human verification of a hypothesis. Required before confirmation."""
    h = s.get(Hypothesis, hid)
    if not h:
        raise HTTPException(404, "hypothesis not found")

    # Attach human review as evidence
    from backend.app.db.models import Finding

    review_artifact = f"Human review by researcher: {'VERIFIED' if body.verified else 'REJECTED'}. Notes: {body.reviewer_notes or 'None'}"
    e = Evidence(
        hypothesis_id=hid, kind="human-review",
        artifact_ref=review_artifact[:2000],
        redaction_status="clean", supports=body.verified,
    )
    s.add(e)

    if body.verified:
        # If all required evidence present, allow transition to confirmed
        from backend.app.db.models import VulnClass
        required: list[str] = []
        if h.vuln_class_id:
            vc = s.get(VulnClass, h.vuln_class_id)
            if vc:
                required = V.required_for_tier(vc.evidence_required_json)

        evs = s.exec(select(Evidence).where(Evidence.hypothesis_id == hid, Evidence.supports == True)).all()  # noqa: E712
        all_kinds = [ev.kind for ev in evs] + ["human-review"]
        ok, missing = V.check_confirmation(all_kinds, required, True)

        if ok and h.status in ("testing", "needs-evidence"):
            h.status = "confirmed"
            h.updated_at = datetime.now(timezone.utc)
            s.add(h)

            # Auto-create finding for confirmed hypothesis
            existing_finding = s.exec(select(Finding).where(Finding.hypothesis_id == hid)).first()
            if not existing_finding:
                finding = Finding(hypothesis_id=hid, severity="info", review_status="draft")
                s.add(finding)

        s.commit()
        audit_log(s, project_id=h.project_id, actor="researcher",
                  action="hypothesis.human_verify", target=f"hypothesis:{hid}",
                  result="verified", detail=body.reviewer_notes[:500])
        return {"ok": True, "verified": True, "evidence_complete": ok, "missing": missing,
                "hypothesis_status": h.status}
    else:
        # Rejection
        if V.can_transition(h.status, "rejected"):
            h.status = "rejected"
            h.updated_at = datetime.now(timezone.utc)
            s.add(h)
        s.commit()
        audit_log(s, project_id=h.project_id, actor="researcher",
                  action="hypothesis.human_reject", target=f"hypothesis:{hid}",
                  result="rejected", detail=body.reviewer_notes[:500])
        return {"ok": True, "verified": False, "hypothesis_status": h.status}


# ---------- Slice 6: Universal External AI Bridge ----------
@app.get("/mcp/config/{client}")
def mcp_config(client: str):
    """Generate a ready-to-paste MCP configuration for the specified AI client."""
    from backend.app.mcp.config_generator import generate_config
    import os
    project_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return generate_config(client, base_url="http://localhost:8000", project_dir=project_dir)


@app.get("/mcp/clients")
def mcp_supported_clients():
    """List all supported MCP client platforms."""
    from backend.app.mcp.config_generator import list_supported_clients
    return {"clients": list_supported_clients()}


@app.get("/mcp/connections")
def mcp_connections(s: Session = Depends(get_session)):
    """List active MCP client connections across all projects."""
    from backend.app.db.models import IntegrationConnection
    conns = s.exec(select(IntegrationConnection).where(IntegrationConnection.kind == "mcp-client")).all()
    return [J(c) for c in conns]


@app.post("/mcp/connections")
def register_mcp_connection(pid: int, client_name: str = "unknown",
                            s: Session = Depends(get_session)):
    """Register a new MCP client connection (called when external AI connects)."""
    from backend.app.db.models import IntegrationConnection
    conn = IntegrationConnection(
        project_id=pid, kind="mcp-client", status="connected",
        settings_json=json.dumps({"client": client_name}),
    )
    s.add(conn)
    s.commit()
    s.refresh(conn)
    audit_log(s, project_id=pid, actor="mcp-bridge", action="mcp.connect",
              target=client_name, result="allowed")
    return J(conn)


class McpEventIn(BaseModel):
    project_id: int = 0
    hypothesis_id: int = 0  # alternative anchor: backend resolves the project
    type: str = "mcp_tool_call"  # mcp_tool_call | thought | mcp_session
    data: dict = {}
    source: str = "mcp-external-client"


@app.post("/mcp/events")
async def mcp_events(body: McpEventIn, s: Session = Depends(get_session)):
    """Cross-process telemetry bridge: the MCP stdio server runs in its own
    process with a dead in-memory bus, so it POSTs here and the backend
    re-publishes into the live SSE stream + audit trail. Best-effort sized
    caps + secret redaction; never trusts content."""
    from backend.app.evidence import redaction as R

    pid = body.project_id
    if not pid and body.hypothesis_id:
        h = s.get(Hypothesis, body.hypothesis_id)
        if h:
            pid = h.project_id
    if not pid or not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    etype = (body.type or "mcp_tool_call").strip()[:40] or "mcp_tool_call"
    if etype not in ("mcp_tool_call", "thought", "mcp_session"):
        raise HTTPException(400, f"unsupported event type: {etype}")
    try:
        raw = json.dumps(body.data or {})[:4000]
        clean, _ = R.redact_text(raw)
        data = json.loads(clean)
    except Exception:
        data = {"note": "unparseable payload dropped"}
    await event_bus.publish(pid, etype, {"source": (body.source or "")[:80], **data})
    label = str(data.get("tool") or data.get("thought", "") or etype)[:160]
    audit_log(s, project_id=pid, actor="mcp-bridge", action=f"mcp.{etype}",
              target=label, result="allowed")
    return {"ok": True, "type": etype}


@app.get("/mcp/activity")
def mcp_activity(project_id: int = 0, limit: int = 50, s: Session = Depends(get_session)):
    """Polling fallback: recent external-agent activity (MCP + API-key REST)
    from the audit trail, newest first. The SSE stream is live; this is for
    catch-up and for clients that can't hold SSE."""
    from backend.app.db.models import AuditEvent

    q = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(max(1, min(limit, 200)))  # type: ignore[attr-defined]
    if project_id:
        q = q.where(AuditEvent.project_id == project_id)
    rows = s.exec(q).all()
    out = [J(r) for r in rows
           if r.actor in ("mcp-bridge",) or r.actor.startswith("ext:") or r.action.startswith("mcp.")]
    return {"project_id": project_id, "items": out}


# ---------- Slice 7: CVSS Calculator ----------
class CvssIn(BaseModel):
    vector: str = ""
    attack_vector: str = "N"
    attack_complexity: str = "L"
    privileges_required: str = "N"
    user_interaction: str = "N"
    scope: str = "U"
    confidentiality: str = "H"
    integrity: str = "N"
    availability: str = "N"


@app.post("/cvss/calculate")
def cvss_calculate(body: CvssIn):
    from backend.app.reporting.cvss import calculate_cvss_v31, parse_cvss_vector
    if body.vector and ":" in body.vector:
        return parse_cvss_vector(body.vector)
    return calculate_cvss_v31(
        attack_vector=body.attack_vector,
        attack_complexity=body.attack_complexity,
        privileges_required=body.privileges_required,
        user_interaction=body.user_interaction,
        scope=body.scope,
        confidentiality=body.confidentiality,
        integrity=body.integrity,
        availability=body.availability,
    )


# ---------- Slice 8: Lab Benchmark & Evaluation Suite ----------
class BenchmarkRunIn(BaseModel):
    project_name: str = "eval-juice-pack"


@app.get("/eval/benchmark/tasks")
def benchmark_tasks():
    from backend.app.eval.service import get_benchmark_tasks
    return {"tasks": get_benchmark_tasks()}


@app.post("/eval/benchmark/run")
def benchmark_run(body: BenchmarkRunIn = BenchmarkRunIn(), s: Session = Depends(get_session)):
    from backend.app.eval.service import run_benchmark_suite
    return run_benchmark_suite(s, project_name=body.project_name)


@app.get("/eval/benchmark/results")
def benchmark_results():
    from backend.app.eval.service import get_latest_benchmark_results
    return get_latest_benchmark_results()


# ---------- AI Model Settings & API Key Configuration ----------
class LlmSettingsIn(BaseModel):
    provider: str  # openai | anthropic | gemini | openrouter | custom | none
    api_key: str = ""
    model: str = ""
    base_url: str = ""
    persist: bool = True


class LlmTestIn(BaseModel):
    provider: str
    api_key: str = ""
    model: str = ""
    base_url: str = ""


@app.get("/settings/llm")
def get_llm_settings():
    from backend.app.agent.llm import get_llm_status
    return get_llm_status()


@app.post("/settings/llm")
def update_llm_settings(body: LlmSettingsIn):
    from backend.app.agent.llm import set_runtime_llm_config
    try:
        return set_runtime_llm_config(
            body.provider,
            body.api_key,
            body.model,
            persist_env=body.persist,
            base_url=body.base_url,
        )
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/settings/llm/test")
async def test_llm_settings(body: LlmTestIn):
    from backend.app.agent.llm import test_llm_connection
    return await test_llm_connection(body.provider, body.api_key, body.model, base_url=body.base_url)


@app.delete("/settings/llm")
def delete_llm_settings(persist: bool = False):
    from backend.app.agent.llm import clear_runtime_llm_config
    return clear_runtime_llm_config(clear_persisted=persist)


@app.get("/settings/llm/providers")
def list_llm_providers():
    from backend.app.agent.llm import get_supported_providers
    return {"providers": get_supported_providers()}


@app.get("/settings/llm/openrouter/models")
async def list_llm_openrouter_models(q: str = "", refresh: bool = False, limit: int = 500):
    """Live OpenRouter catalog proxy (no key needed) so the UI can pick any model.

    Optional ?q= filters by substring, ?refresh=true bypasses the hourly
    cache, ?limit= caps rows for large catalogs.
    """
    from backend.app.agent.llm import list_openrouter_models
    catalog = await list_openrouter_models(force_refresh=refresh)
    models: list[str] = catalog.get("models", [])
    if q.strip():
        needle = q.strip().lower()
        models = [m for m in models if needle in m.lower()]
    total = len(models)
    capped = models[: max(1, min(limit, 2000))]
    return {"models": capped, "count": total, "source": catalog.get("source", "live")}


# ---------- Per-project settings (LLM override + MCP connections) ----------
class ProjectLlmSettingsIn(BaseModel):
    provider: str = ""  # openai | anthropic | gemini | openrouter | none
    api_key: str = ""
    model: str = ""
    use_global_llm: bool = False


@app.get("/projects/{pid}/settings")
def get_project_settings(pid: int, s: Session = Depends(get_session)):
    """Effective per-project settings: LLM (override or global fallback) + MCP connections."""
    from backend.app.agent.llm import get_llm_status
    from backend.app.db.models import IntegrationConnection

    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")
    llm = get_llm_status(project_id=pid, session=s)
    conns = s.exec(select(IntegrationConnection).where(IntegrationConnection.project_id == pid)).all()
    return {
        "project_id": pid,
        "llm": llm,
        "connections": [J(c) for c in conns],
    }


@app.put("/projects/{pid}/settings/llm")
def update_project_llm_settings(pid: int, body: ProjectLlmSettingsIn, s: Session = Depends(get_session)):
    """Set or clear a per-project LLM override. Keys are stored server-side,
    only ever returned masked, and never written to audit detail."""
    from backend.app.agent.llm import _default_model_for, get_llm_status
    from backend.app.db.models import ProjectSettings

    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")

    prov = (body.provider or "").lower().strip()
    if prov and prov not in ("openai", "anthropic", "gemini", "openrouter", "custom", "none"):
        raise HTTPException(400, f"Unsupported provider: {body.provider}")
    if not body.use_global_llm and prov not in ("openai", "anthropic", "gemini", "openrouter", "custom"):
        raise HTTPException(400, "provider must be openai|anthropic|gemini|openrouter|custom when use_global_llm=false")

    row = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    if not row:
        row = ProjectSettings(project_id=pid)
    effective_key = body.api_key.strip() or (row.llm_api_key if row.llm_provider == prov else "")
    if not body.use_global_llm and not effective_key:
        raise HTTPException(400, "api_key is required when use_global_llm=false")

    if body.use_global_llm:
        row.use_global_llm = True
        row.llm_provider = ""
        row.llm_api_key = ""
        row.llm_model = ""
    else:
        row.use_global_llm = False
        row.llm_provider = prov
        row.llm_api_key = effective_key
        row.llm_model = body.model.strip() or _default_model_for(prov)
    from datetime import datetime, timezone
    row.updated_at = datetime.now(timezone.utc)
    s.add(row)
    s.commit()
    audit_log(s, project_id=pid, actor="researcher", action="settings.llm.update",
              target=f"provider:{prov or 'global'}", result="allowed")
    return get_llm_status(project_id=pid, session=s)


@app.delete("/projects/{pid}/settings/llm")
def delete_project_llm_settings(pid: int, s: Session = Depends(get_session)):
    """Revert a project to the global LLM config (clears any stored override key)."""
    from backend.app.agent.llm import get_llm_status
    from backend.app.db.models import ProjectSettings

    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")
    row = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    if row:
        s.delete(row)
        s.commit()
    audit_log(s, project_id=pid, actor="researcher", action="settings.llm.revert_global",
              target="llm", result="allowed")
    return get_llm_status(project_id=pid, session=s)


@app.post("/projects/{pid}/settings/llm/test")
async def test_project_llm_settings(pid: int, body: LlmTestIn, s: Session = Depends(get_session)):
    """Test a key for a project without saving it (key never persisted or logged)."""
    from backend.app.agent.llm import test_llm_connection

    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")
    return await test_llm_connection(body.provider, body.api_key, body.model, base_url=body.base_url)


# ---------- HackBot body: skills, recon profiles, jobs, chat, surface graph, OOB ----------
class SkillRunIn(BaseModel):
    skill: str
    params: dict = {}
    actor: str = "researcher"


@app.get("/skills")
def list_skills():
    from backend.app.skills import list_skills as _list
    return {"skills": _list()}


@app.post("/projects/{pid}/skills/run")
def skill_run(pid: int, body: SkillRunIn, s: Session = Depends(get_session)):
    from backend.app.hardening import guard_active
    from backend.app.skills.runner import run_skill
    guard_active(s, pid, "skill")
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    try:
        res = run_skill(s, pid, body.skill, body.params, body.actor)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit_log(s, project_id=pid, actor=body.actor or "researcher",
              action=f"skill.run:{body.skill}", target=f"job:{res.get('job_id')}",
              result="allowed")
    return res


class ReconProfileIn(BaseModel):
    name: str = "custom"
    tools: dict = {}
    phase_order: list[str] = ["subdomains", "live", "crawl", "bruteforce", "scan"]


@app.get("/projects/{pid}/recon-profiles")
def list_recon_profiles(pid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import ReconProfile
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    rows = s.exec(select(ReconProfile).where(
        (ReconProfile.project_id == pid) | (ReconProfile.project_id == None))).all()  # noqa: E712
    return [J(r) for r in rows]


@app.post("/projects/{pid}/recon-profiles")
def create_recon_profile(pid: int, body: ReconProfileIn, s: Session = Depends(get_session)):
    import json as _json
    from backend.app.db.models import ReconProfile
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    name = (body.name or "custom").strip().lower()[:40] or "custom"
    allowed_phases = {"subdomains", "live", "crawl", "bruteforce", "scan"}
    phases = [p for p in body.phase_order if p in allowed_phases] or \
        ["subdomains", "live", "crawl", "bruteforce", "scan"]
    row = ReconProfile(project_id=pid, name=name,
                       tools_json=_json.dumps(body.tools or {})[:4000],
                       phase_order_json=_json.dumps(phases))
    s.add(row)
    s.commit()
    s.refresh(row)
    audit_log(s, project_id=pid, actor="researcher", action="recon.profile.create",
              target=f"{name}:{row.id}", result="allowed")
    return J(row)


@app.get("/projects/{pid}/jobs")
def list_jobs(pid: int, kind: str = "", s: Session = Depends(get_session)):
    from backend.app.db.models import Job
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    rows = s.exec(select(Job).where(Job.project_id == pid)
                  .order_by(Job.id.desc()).limit(100)).all()  # type: ignore[attr-defined]
    if kind:
        rows = [r for r in rows if r.kind == kind]
    return [J(r) for r in rows]


@app.get("/projects/{pid}/jobs/{jid}")
def job_detail(pid: int, jid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import Job
    from backend.app.jobs import get_job_timeline
    job = s.get(Job, jid)
    if not job or job.project_id != pid:
        raise HTTPException(404, "job not found")
    d = J(job)
    d["events"] = get_job_timeline(s, jid)
    return d


@app.post("/projects/{pid}/jobs/{jid}/control")
def job_control(pid: int, jid: int, body: AgentControlIn, s: Session = Depends(get_session)):
    from backend.app.db.models import Job
    from backend.app.jobs import add_event
    job = s.get(Job, jid)
    if not job or job.project_id != pid:
        raise HTTPException(404, "job not found")
    action = (body.action or "").lower()
    mapping = {"pause": "paused", "resume": "running", "stop": "cancelled"}
    if action not in mapping:
        raise HTTPException(400, f"unknown action {body.action}")
    job.status = mapping[action]
    s.add(job)
    s.commit()
    add_event(s, job, "control", {"action": action, "status": job.status})
    audit_log(s, project_id=pid, actor="researcher", action=f"job.{action}",
              target=f"job:{jid}", result="allowed")
    return J(job)


class ChatIn(BaseModel):
    role: str = "user"
    content: str = ""
    linked_job_id: Optional[int] = None


@app.get("/projects/{pid}/chat")
def list_chat(pid: int, session_id: int = 0, limit: int = 100, s: Session = Depends(get_session)):
    from backend.app.db.models import ChatMessage
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    stmt = select(ChatMessage).where(ChatMessage.project_id == pid)
    if session_id > 0:
        stmt = stmt.where(ChatMessage.session_id == session_id)
    rows = s.exec(stmt.order_by(ChatMessage.id.desc()).limit(max(1, min(limit, 200)))).all()  # type: ignore[attr-defined]
    return [J(r) for r in reversed(rows)]


@app.post("/projects/{pid}/chat")
def post_chat(pid: int, body: ChatIn, s: Session = Depends(get_session)):
    from backend.app.db.models import ChatMessage
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    role = (body.role or "user").lower()
    if role not in ("user", "agent", "system"):
        raise HTTPException(400, "role must be user|agent|system")
    if not body.content.strip():
        raise HTTPException(400, "content is required")
    msg = ChatMessage(project_id=pid, role=role,
                      content=body.content.strip()[:4000],
                      linked_job_id=body.linked_job_id)
    s.add(msg)
    s.commit()
    s.refresh(msg)
    return J(msg)


@app.get("/projects/{pid}/surface/graph")
def surface_graph(pid: int, s: Session = Depends(get_session)):
    """Attack-surface graph: root → subdomains → hosts → endpoints → params."""
    from backend.app.db.models import Parameter
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    assets = s.exec(select(Asset).where(Asset.project_id == pid)).all()
    nodes: list[dict] = [{"id": f"project:{pid}", "type": "root",
                          "label": (s.get(Project, pid).name if s.get(Project, pid) else f"project:{pid}")}]
    edges: list[dict] = []
    for a in assets:
        aid = f"asset:{a.id}"
        nodes.append({"id": aid, "type": "host",
                      "label": f"{a.scheme}://{a.host}" + (f":{a.port}" if a.port else ""),
                      "service": a.service, "scope_status": a.scope_status})
        edges.append({"from": f"project:{pid}", "to": aid})
        eps = s.exec(select(Endpoint).where(Endpoint.asset_id == a.id)).all()
        for e in eps:
            eid = f"endpoint:{e.id}"
            nodes.append({"id": eid, "type": "endpoint",
                          "label": f"{e.method} {e.path_template}"})
            edges.append({"from": aid, "to": eid})
            for p in s.exec(select(Parameter).where(Parameter.endpoint_id == e.id)).all():
                parid = f"param:{p.id}"
                nodes.append({"id": parid, "type": "param",
                              "label": f"{p.location}:{p.name}"})
                edges.append({"from": eid, "to": parid})
    return {"project_id": pid, "nodes": nodes, "edges": edges,
            "counts": {"hosts": len(assets),
                       "endpoints": sum(1 for n in nodes if n["type"] == "endpoint"),
                       "params": sum(1 for n in nodes if n["type"] == "param")}}


@app.get("/projects/{pid}/recon/diff")
def recon_diff(pid: int, since_job_id: int = 0, s: Session = Depends(get_session)):
    """Diffing over time: endpoints first seen after a job (default: all, grouped by asset)."""
    from backend.app.db.models import Job
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    since = None
    if since_job_id:
        job = s.get(Job, since_job_id)
        if job and job.project_id == pid and job.finished_at:
            since = job.finished_at
        elif job and job.project_id == pid:
            since = job.created_at
    assets = s.exec(select(Asset).where(Asset.project_id == pid)).all()
    amap = {a.id: a for a in assets}
    new_eps = []
    for a in assets:
        for e in s.exec(select(Endpoint).where(Endpoint.asset_id == a.id)).all():
            if since and e.first_seen_at < since:
                continue
            new_eps.append({"endpoint_id": e.id, "method": e.method,
                            "path": e.path_template,
                            "asset": f"{a.scheme}://{a.host}",
                            "first_seen": e.first_seen_at.isoformat()})
    _ = amap
    return {"project_id": pid, "since_job_id": since_job_id,
            "new_endpoints": new_eps, "count": len(new_eps)}


class VerifyCandidateIn(BaseModel):
    vuln_class: str = ""
    baseline: dict = {}
    candidate: dict = {}
    extra: dict = {}
    human_review: bool = False


@app.post("/hypotheses/{hid}/verify")
def verify_candidate_orchestrated(hid: int, body: VerifyCandidateIn, s: Session = Depends(get_session)):
    """Run the verification pipeline over a candidate and record the outcome.

    Never auto-confirms: pipeline-pass + human_review only marks the
    hypothesis eligible; the confirmed transition still goes through
    POST /hypotheses/{hid}/transition with evidence + human review.
    """
    from backend.app.evidence.verification import verify_candidate
    h = s.get(Hypothesis, hid)
    if not h:
        raise HTTPException(404, "hypothesis not found")
    res = verify_candidate(body.vuln_class or h.category or "",
                           body.baseline or {}, body.candidate or {},
                           body.extra or {}, body.human_review)
    audit_log(s, project_id=h.project_id, actor="verification-pipeline",
              action=f"verify.{res['verdict']}", target=f"hypothesis:{hid}",
              result="allowed", detail=res["reason"][:300])
    return {"hypothesis_id": hid, **res}


@app.post("/projects/{pid}/oob/issue")
def oob_issue(pid: int, hypothesis_id: int = 0, s: Session = Depends(get_session)):
    from backend.app.evidence import oob as OOB
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    rec = OOB.issue_token(pid, hypothesis_id)
    audit_log(s, project_id=pid, actor="verification-pipeline",
              action="oob.issue", target=f"hypothesis:{hypothesis_id}",
              result="allowed")
    return rec


@app.post("/oob/{token}/callback")
def oob_callback(token: str, data: dict = {}):
    from backend.app.evidence import oob as OOB
    return OOB.register_callback(token, data or {})


@app.get("/oob/{token}/check")
def oob_check(token: str):
    from backend.app.evidence import oob as OOB
    return OOB.check(token)


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/")
def index():
    return {
        "app": "AegisAI",
        "version": "0.1.0",
        "docs": "/docs",
        "health": "/health",
        "dashboard": "cd frontend && npm run dev  ->  http://localhost:5173",
        "mcp_tools": "/mcp/tools",
    }
