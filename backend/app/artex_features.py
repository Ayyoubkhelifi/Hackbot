"""ARTEX-parity & superiority endpoints for HackBot:
- Target Noise Governor (profiles + scanner flags)
- Traffic Store search, HAR 1.2 import/export, and direct Exchange replay
- POE verbatim quote verification, SHA-256 finding fingerprinting, and Retest loop
- Coverage Ledger (surface x risk_area outcomes + gap tracking)
- Interception Rules (string, regex, argv_prefix)
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session, select

from backend.app.agent.guards import evaluate_interception
from backend.app.audit.service import log as audit_log
from backend.app.db.models import (
    Asset,
    CoverageEntry,
    Endpoint,
    Evidence,
    Exchange,
    Hypothesis,
    InterceptRule,
    Project,
    ProjectSettings,
    VulnClass,
)
from backend.app.db.session import get_session
from backend.app.evidence.fingerprint import compute_finding_fingerprint
from backend.app.evidence.poe import evaluate_retest_outcome, verify_verbatim_quotes
from backend.app.integrations.har import _parse_stored_request, export_har, import_har
from backend.app.integrations.noise_profile import (
    NOISE_PROFILES,
    VALID_PROFILE_NAMES,
    get_noise_profile,
    scanner_flags,
)
from backend.app.integrations.replayer import safe_replay_request
from backend.app.prioritization.coverage_ledger import compute_coverage_ledger, record_coverage_entry

router = APIRouter()


def _require_project(s: Session, pid: int) -> Project:
    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "project not found")
    return p


# ---------- 1. Noise Governor ----------
class NoiseProfileIn(BaseModel):
    profile: str


@router.get("/projects/{pid}/noise-profile")
def get_project_noise_profile(pid: int, s: Session = Depends(get_session)):
    _require_project(s, pid)
    ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    active_name = (ps.noise_profile if ps and ps.noise_profile else "balanced")
    p = get_noise_profile(active_name)
    return {
        "project_id": pid,
        "active": p.name,
        "profile": {
            "name": p.name,
            "rps": p.rps,
            "burst": p.burst,
            "max_per_host": p.max_per_host,
            "jitter_ms": p.jitter_ms,
            "backoff_base_s": p.backoff_base_s,
        },
        "scanner_flags": scanner_flags(p.name),
        "available": list(VALID_PROFILE_NAMES),
        "profiles": {
            k: {
                "rps": v.rps,
                "burst": v.burst,
                "max_per_host": v.max_per_host,
                "jitter_ms": v.jitter_ms,
                "backoff_base_s": v.backoff_base_s,
            }
            for k, v in NOISE_PROFILES.items()
        },
    }


@router.put("/projects/{pid}/noise-profile")
def set_project_noise_profile(pid: int, body: NoiseProfileIn, s: Session = Depends(get_session)):
    _require_project(s, pid)
    name = (body.profile or "").strip().lower()
    if name not in VALID_PROFILE_NAMES:
        raise HTTPException(400, f"invalid noise profile '{body.profile}'; expected one of {VALID_PROFILE_NAMES}")
    ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    if not ps:
        ps = ProjectSettings(project_id=pid, noise_profile=name)
        s.add(ps)
    else:
        ps.noise_profile = name
        ps.updated_at = datetime.now(timezone.utc)
        s.add(ps)
    audit_log(s, project_id=pid, actor="operator", action="noise_profile.update", target=name, result="allowed")
    s.commit()
    return get_project_noise_profile(pid, s)


# ---------- 2. Traffic Store, HAR Import/Export & Replay ----------
class HarImportIn(BaseModel):
    har: dict[str, Any]
    max_entries: int = 2000


@router.get("/projects/{pid}/traffic")
def list_traffic(
    pid: int,
    q: str = "",
    method: str = "",
    status_code: int = 0,
    source: str = "",
    limit: int = 100,
    offset: int = 0,
    s: Session = Depends(get_session),
):
    _require_project(s, pid)
    rows = s.exec(
        select(Exchange, Endpoint, Asset)
        .join(Endpoint, Exchange.endpoint_id == Endpoint.id)
        .join(Asset, Endpoint.asset_id == Asset.id)
        .where(Asset.project_id == pid)
        .order_by(Exchange.id.desc())
    ).all()

    method_f = method.strip().upper()
    source_f = source.strip().lower()
    q_f = q.strip().lower()

    matched: list[dict[str, Any]] = []
    for exch, ep, asset in rows:
        if method_f and ep.method.upper() != method_f:
            continue
        if status_code and exch.status_code != status_code:
            continue
        if source_f and (exch.source or "").lower() != source_f:
            continue
        url = f"{asset.scheme}://{asset.host}" + (f":{asset.port}" if asset.port else "") + (ep.raw_path_example or ep.path_template)
        if q_f:
            hay = f"{url} {exch.request_ref} {exch.response_ref}".lower()
            if q_f not in hay:
                continue
        matched.append({
            "id": exch.id,
            "endpoint_id": ep.id,
            "method": ep.method,
            "url": url,
            "host": asset.host,
            "path_template": ep.path_template,
            "status_code": exch.status_code,
            "source": exch.source,
            "request_preview": (exch.request_ref or "")[:300],
            "response_preview": (exch.response_ref or "")[:300],
            "created_at": exch.created_at.isoformat() if exch.created_at else None,
        })

    total = len(matched)
    page = matched[offset : offset + max(1, min(limit, 500))]
    return {"total": total, "items": page}


@router.get("/projects/{pid}/traffic/export-har")
def export_project_har(
    pid: int,
    q: str = "",
    method: str = "",
    status_code: int = 0,
    limit: int = 1000,
    s: Session = Depends(get_session),
):
    _require_project(s, pid)
    return export_har(s, pid, limit=limit, method=method, status_code=status_code, q=q)


@router.post("/projects/{pid}/traffic/import-har")
def import_project_har(pid: int, body: HarImportIn, s: Session = Depends(get_session)):
    _require_project(s, pid)
    try:
        res = import_har(s, pid, body.har, max_entries=min(max(1, body.max_entries), 2000))
    except ValueError as ex:
        raise HTTPException(400, str(ex))
    audit_log(
        s,
        project_id=pid,
        actor="operator",
        action="traffic.import_har",
        target=f"imported={res['imported']}",
        result="allowed",
    )
    return res


@router.get("/projects/{pid}/traffic/{eid}")
def get_traffic_detail(pid: int, eid: int, s: Session = Depends(get_session)):
    _require_project(s, pid)
    row = s.exec(
        select(Exchange, Endpoint, Asset)
        .join(Endpoint, Exchange.endpoint_id == Endpoint.id)
        .join(Asset, Endpoint.asset_id == Asset.id)
        .where(Asset.project_id == pid, Exchange.id == eid)
    ).first()
    if not row:
        raise HTTPException(404, "exchange not found")
    exch, ep, asset = row
    url = f"{asset.scheme}://{asset.host}" + (f":{asset.port}" if asset.port else "") + (ep.raw_path_example or ep.path_template)
    return {
        "id": exch.id,
        "endpoint_id": ep.id,
        "method": ep.method,
        "url": url,
        "host": asset.host,
        "path_template": ep.path_template,
        "status_code": exch.status_code,
        "source": exch.source,
        "request_ref": exch.request_ref,
        "response_ref": exch.response_ref,
        "created_at": exch.created_at.isoformat() if exch.created_at else None,
    }


@router.post("/projects/{pid}/traffic/{eid}/replay")
async def replay_stored_exchange(pid: int, eid: int, s: Session = Depends(get_session)):
    _require_project(s, pid)
    row = s.exec(
        select(Exchange, Endpoint, Asset)
        .join(Endpoint, Exchange.endpoint_id == Endpoint.id)
        .join(Asset, Endpoint.asset_id == Asset.id)
        .where(Asset.project_id == pid, Exchange.id == eid)
    ).first()
    if not row:
        raise HTTPException(404, "exchange not found")
    exch, ep, asset = row
    fallback_url = f"{asset.scheme}://{asset.host}" + (f":{asset.port}" if asset.port else "") + (ep.raw_path_example or ep.path_template)
    method, url, headers, req_body = _parse_stored_request(exch.request_ref, ep.method, fallback_url)
    return await safe_replay_request(
        project_id=pid,
        url=url,
        method=method,
        headers=headers or None,
        body=req_body,
    )


# ---------- 3. POE Quote Verification, Fingerprinting & Retest ----------
class PoeVerifyIn(BaseModel):
    exchange_id: Optional[int] = None
    quotes: list[str] = []


class RetestIn(BaseModel):
    exchange_id: Optional[int] = None
    quotes: list[str] = []
    auto_mark_fixed: bool = True


def _resolve_hypothesis_exchange(s: Session, hyp: Hypothesis, exchange_id: int | None) -> tuple[Exchange, Endpoint, Asset] | None:
    if exchange_id:
        row = s.exec(
            select(Exchange, Endpoint, Asset)
            .join(Endpoint, Exchange.endpoint_id == Endpoint.id)
            .join(Asset, Endpoint.asset_id == Asset.id)
            .where(Asset.project_id == hyp.project_id, Exchange.id == exchange_id)
        ).first()
        if row:
            return row
    if hyp.endpoint_id:
        row = s.exec(
            select(Exchange, Endpoint, Asset)
            .join(Endpoint, Exchange.endpoint_id == Endpoint.id)
            .join(Asset, Endpoint.asset_id == Asset.id)
            .where(Asset.project_id == hyp.project_id, Endpoint.id == hyp.endpoint_id)
            .order_by(Exchange.id.desc())
        ).first()
        if row:
            return row
    return None


@router.post("/hypotheses/{hid}/poe-verify")
def verify_hypothesis_poe(hid: int, body: PoeVerifyIn, s: Session = Depends(get_session)):
    hyp = s.get(Hypothesis, hid)
    if not hyp:
        raise HTTPException(404, "hypothesis not found")
    row = _resolve_hypothesis_exchange(s, hyp, body.exchange_id)
    if not row:
        return {
            "hypothesis_id": hid,
            "poe_level": "none",
            "all_matched": False,
            "matched": [],
            "missing": body.quotes,
            "error": "no bound HTTP exchange found for hypothesis",
        }
    exch, _ep, _asset = row
    res = verify_verbatim_quotes(body.quotes, exchange_request=exch.request_ref, exchange_response=exch.response_ref)
    hyp.poe_level = res["poe_level"]
    hyp.updated_at = datetime.now(timezone.utc)
    s.add(hyp)
    if res["poe_level"] in ("verified", "strong"):
        s.add(Evidence(
            hypothesis_id=hid,
            artifact_ref=f"exchange:{exch.id} poe:{res['poe_level']} matched={len(res['matched'])}",
            kind="response",
            supports=True,
        ))
    audit_log(
        s,
        project_id=hyp.project_id,
        actor="verifier",
        action="hypothesis.poe_verify",
        target=f"hyp:{hid}",
        result="allowed",
        detail=f"poe_level={res['poe_level']}",
    )
    s.commit()
    return {"hypothesis_id": hid, "exchange_id": exch.id, **res}


@router.post("/hypotheses/{hid}/fingerprint")
def fingerprint_hypothesis(hid: int, s: Session = Depends(get_session)):
    hyp = s.get(Hypothesis, hid)
    if not hyp:
        raise HTTPException(404, "hypothesis not found")
    host = ""
    path_tpl = ""
    asset_id = None
    if hyp.endpoint_id:
        ep = s.get(Endpoint, hyp.endpoint_id)
        if ep:
            path_tpl = ep.path_template
            asset = s.get(Asset, ep.asset_id)
            if asset:
                host = asset.host
                asset_id = asset.id
    vc_name = hyp.category
    if not vc_name and hyp.vuln_class_id:
        vc = s.get(VulnClass, hyp.vuln_class_id)
        if vc:
            vc_name = vc.name

    fp = compute_finding_fingerprint(
        vuln_class=vc_name or hyp.title,
        title=hyp.title,
        rationale=hyp.rationale,
        host=host,
        asset_id=asset_id,
        path_template=path_tpl,
    )
    hyp.fingerprint = fp
    hyp.updated_at = datetime.now(timezone.utc)
    s.add(hyp)
    s.commit()

    dups = []
    if fp:
        others = s.exec(
            select(Hypothesis).where(
                Hypothesis.project_id == hyp.project_id,
                Hypothesis.fingerprint == fp,
                Hypothesis.id != hid,
            )
        ).all()
        dups = [{"id": o.id, "title": o.title, "status": o.status} for o in others]

    return {"hypothesis_id": hid, "fingerprint": fp, "duplicates": dups}


@router.post("/hypotheses/{hid}/retest")
async def retest_hypothesis(hid: int, body: RetestIn, s: Session = Depends(get_session)):
    hyp = s.get(Hypothesis, hid)
    if not hyp:
        raise HTTPException(404, "hypothesis not found")
    row = _resolve_hypothesis_exchange(s, hyp, body.exchange_id)
    if not row:
        raise HTTPException(400, "no bound HTTP exchange available to retest")
    exch, ep, asset = row
    fallback_url = f"{asset.scheme}://{asset.host}" + (f":{asset.port}" if asset.port else "") + (ep.raw_path_example or ep.path_template)
    method, url, headers, req_body = _parse_stored_request(exch.request_ref, ep.method, fallback_url)

    replay_res = await safe_replay_request(
        project_id=hyp.project_id,
        url=url,
        method=method,
        headers=headers or None,
        body=req_body,
    )
    if not replay_res.get("allowed"):
        raise HTTPException(403, replay_res.get("error", "retest blocked by scope/egress"))

    outcome = evaluate_retest_outcome(
        original_status=exch.status_code,
        original_body=exch.response_ref or "",
        retest_status=int(replay_res.get("status_code") or 0),
        retest_body=replay_res.get("response_body") or "",
        quotes=body.quotes,
    )
    hyp.retest_status = outcome["retest_status"]
    if outcome["retest_status"] == "fixed" and body.auto_mark_fixed:
        hyp.status = "fixed"
    hyp.updated_at = datetime.now(timezone.utc)
    s.add(hyp)
    s.add(Evidence(
        hypothesis_id=hid,
        artifact_ref=f"retest:{outcome['retest_status']} exchange:{replay_res.get('exchange_id')} ({outcome['reason']})",
        kind="diff",
        supports=(outcome["retest_status"] == "still_reproducible"),
    ))
    audit_log(
        s,
        project_id=hyp.project_id,
        actor="retester",
        action="hypothesis.retest",
        target=f"hyp:{hid}",
        result="allowed",
        detail=f"{outcome['retest_status']}: {outcome['reason']}",
    )
    s.commit()
    return {
        "hypothesis_id": hid,
        "original_exchange_id": exch.id,
        "retest_exchange_id": replay_res.get("exchange_id"),
        "status_code": replay_res.get("status_code"),
        **outcome,
    }


# ---------- 4. Coverage Ledger ----------
class CoverageEntryIn(BaseModel):
    surface: str
    risk_area: str
    outcome: str = "needs_follow_up"
    evidence: str = ""
    reason: str = ""


@router.get("/projects/{pid}/coverage/ledger")
def get_coverage_ledger(pid: int, s: Session = Depends(get_session)):
    _require_project(s, pid)
    return compute_coverage_ledger(s, pid)


@router.post("/projects/{pid}/coverage/ledger")
def post_coverage_ledger(pid: int, body: CoverageEntryIn, s: Session = Depends(get_session)):
    _require_project(s, pid)
    try:
        res = record_coverage_entry(
            s,
            project_id=pid,
            surface=body.surface,
            risk_area=body.risk_area,
            outcome=body.outcome,
            evidence=body.evidence,
            reason=body.reason,
        )
    except ValueError as ex:
        raise HTTPException(400, str(ex))
    audit_log(
        s,
        project_id=pid,
        actor="operator",
        action="coverage.record",
        target=f"{body.surface} [{body.risk_area}]",
        result="allowed",
        detail=body.outcome,
    )
    return res


# ---------- 5. Interception Rules ----------
class InterceptRuleIn(BaseModel):
    name: str = ""
    match_type: str = "argv_prefix"  # string | regex | argv_prefix
    pattern: str
    action: str = "ask"  # allow | deny | ask


class InterceptEvalIn(BaseModel):
    command: str


@router.get("/projects/{pid}/intercept-rules")
def list_intercept_rules(pid: int, s: Session = Depends(get_session)):
    _require_project(s, pid)
    rows = s.exec(
        select(InterceptRule)
        .where((InterceptRule.project_id == pid) | (InterceptRule.project_id == None))  # noqa: E711
        .order_by(InterceptRule.id.desc())
    ).all()
    return {"items": [r.model_dump(mode="json") for r in rows]}


@router.post("/projects/{pid}/intercept-rules")
def create_intercept_rule(pid: int, body: InterceptRuleIn, s: Session = Depends(get_session)):
    _require_project(s, pid)
    if body.match_type not in ("string", "regex", "argv_prefix"):
        raise HTTPException(400, "match_type must be string, regex, or argv_prefix")
    if body.action not in ("allow", "deny", "ask"):
        raise HTTPException(400, "action must be allow, deny, or ask")
    if body.match_type == "argv_prefix":
        try:
            arr = json.loads(body.pattern)
            if not isinstance(arr, list) or not (1 <= len(arr) <= 8):
                raise ValueError
        except Exception:
            raise HTTPException(400, "argv_prefix pattern must be a JSON array of 1..8 tokens")
    row = InterceptRule(
        project_id=pid,
        name=body.name or body.pattern,
        match_type=body.match_type,
        pattern=body.pattern,
        action=body.action,
    )
    s.add(row)
    s.commit()
    s.refresh(row)
    return row.model_dump(mode="json")


@router.delete("/projects/{pid}/intercept-rules/{rid}")
def delete_intercept_rule(pid: int, rid: int, s: Session = Depends(get_session)):
    _require_project(s, pid)
    row = s.get(InterceptRule, rid)
    if not row or (row.project_id not in (pid, None)):
        raise HTTPException(404, "intercept rule not found")
    s.delete(row)
    s.commit()
    return {"deleted": rid}


@router.post("/projects/{pid}/intercept-rules/evaluate")
def evaluate_project_intercept(pid: int, body: InterceptEvalIn, s: Session = Depends(get_session)):
    _require_project(s, pid)
    rules = s.exec(
        select(InterceptRule).where(
            (InterceptRule.project_id == pid) | (InterceptRule.project_id == None)  # noqa: E711
        )
    ).all()
    return evaluate_interception(rules, body.command)


# ---------- 6. Immutable Traffic Snapshots ----------
class SnapshotIn(BaseModel):
    exchange_id: Optional[int] = None
    role: str = "supporting"
    note: str = ""


@router.post("/hypotheses/{hid}/snapshot")
def create_hypothesis_snapshot(hid: int, body: SnapshotIn, s: Session = Depends(get_session)):
    from backend.app.evidence.poe import bind_snapshot_to_hypothesis, create_traffic_snapshot

    hyp = s.get(Hypothesis, hid)
    if not hyp:
        raise HTTPException(404, "hypothesis not found")
    row = _resolve_hypothesis_exchange(s, hyp, body.exchange_id)
    if not row:
        raise HTTPException(400, "no HTTP exchange found to snapshot")
    exch, ep, asset = row
    url = f"{asset.scheme}://{asset.host}" + (f":{asset.port}" if asset.port else "") + (ep.raw_path_example or ep.path_template)
    snap = create_traffic_snapshot(s, hyp.project_id, exch, url=url, method=ep.method)
    binding = bind_snapshot_to_hypothesis(s, hid, snap.id, role=body.role, note=body.note)
    return {"snapshot": snap.model_dump(mode="json"), "binding": binding.model_dump(mode="json")}


@router.get("/hypotheses/{hid}/snapshots")
def list_hypothesis_snapshots(hid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import FindingTrafficBinding, TrafficSnapshot

    hyp = s.get(Hypothesis, hid)
    if not hyp:
        raise HTTPException(404, "hypothesis not found")
    rows = s.exec(
        select(FindingTrafficBinding, TrafficSnapshot)
        .join(TrafficSnapshot, FindingTrafficBinding.snapshot_id == TrafficSnapshot.id)
        .where(FindingTrafficBinding.hypothesis_id == hid)
        .order_by(FindingTrafficBinding.id.desc())
    ).all()
    return {
        "items": [
            {"binding": b.model_dump(mode="json"), "snapshot": sn.model_dump(mode="json")}
            for b, sn in rows
        ]
    }


# ---------- 7. Shared Browser Take-over / Hand-back ----------
class BrowserTakeoverIn(BaseModel):
    operator: str = "operator"
    reason: str = "manual_auth"


@router.get("/projects/{pid}/browser/status")
def get_browser_status(pid: int, s: Session = Depends(get_session)):
    from backend.app.integrations.playwright_capture import browser_takeover

    _require_project(s, pid)
    return browser_takeover.status(pid)


@router.post("/projects/{pid}/browser/takeover")
def browser_take_over(pid: int, body: BrowserTakeoverIn, s: Session = Depends(get_session)):
    from backend.app.integrations.playwright_capture import browser_takeover

    _require_project(s, pid)
    res = browser_takeover.take_over(pid, operator=body.operator, reason=body.reason)
    audit_log(s, project_id=pid, actor=body.operator, action="browser.takeover", target=body.reason, result="allowed")
    return res


@router.post("/projects/{pid}/browser/handback")
def browser_hand_back(pid: int, s: Session = Depends(get_session)):
    from backend.app.integrations.playwright_capture import browser_takeover

    _require_project(s, pid)
    res = browser_takeover.hand_back(pid)
    audit_log(s, project_id=pid, actor="operator", action="browser.handback", target="browser", result="allowed")
    return res


# ---------- 8. Exploration Graph, Lineage & Durable Chain Todos ----------
class ExplorationNodeIn(BaseModel):
    kind: str = "intent"
    title: str
    state: str = "open"
    priority: int = 0
    run_id: str = ""
    worker: str = ""
    payload: dict[str, Any] = {}
    asset_id: Optional[int] = None
    endpoint_id: Optional[int] = None


class ExplorationEdgeIn(BaseModel):
    src_id: int
    dst_id: int
    rel: str = "spawns"


class ChainTodoIn(BaseModel):
    title: str
    prerequisite: str = ""
    step_order: int = 0
    run_id: str = ""


class ChainTodoPatchIn(BaseModel):
    status: str
    result_note: str = ""


@router.get("/projects/{pid}/exploration/graph")
def get_project_exploration_graph(pid: int, s: Session = Depends(get_session)):
    from backend.app.agent.exploration import get_exploration_graph

    _require_project(s, pid)
    return get_exploration_graph(s, pid)


@router.post("/projects/{pid}/exploration/nodes")
def post_exploration_node(pid: int, body: ExplorationNodeIn, s: Session = Depends(get_session)):
    from backend.app.agent.exploration import add_exploration_node

    _require_project(s, pid)
    node = add_exploration_node(
        s,
        project_id=pid,
        kind=body.kind,
        title=body.title,
        state=body.state,
        priority=body.priority,
        run_id=body.run_id,
        worker=body.worker,
        payload=body.payload,
        asset_id=body.asset_id,
        endpoint_id=body.endpoint_id,
    )
    return node.model_dump(mode="json")


@router.post("/projects/{pid}/exploration/edges")
def post_exploration_edge(pid: int, body: ExplorationEdgeIn, s: Session = Depends(get_session)):
    from backend.app.agent.exploration import add_exploration_edge

    _require_project(s, pid)
    edge = add_exploration_edge(s, project_id=pid, src_id=body.src_id, dst_id=body.dst_id, rel=body.rel)
    if not edge:
        raise HTTPException(400, "self-edge not allowed")
    return edge.model_dump(mode="json")


@router.get("/projects/{pid}/exploration/lineage/{node_id}")
def get_project_finding_lineage(pid: int, node_id: int, s: Session = Depends(get_session)):
    from backend.app.agent.exploration import get_finding_lineage

    _require_project(s, pid)
    return get_finding_lineage(s, pid, node_id)


@router.get("/projects/{pid}/chain-todos")
def list_project_chain_todos(pid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import ChainTodo

    _require_project(s, pid)
    rows = s.exec(
        select(ChainTodo).where(ChainTodo.project_id == pid).order_by(ChainTodo.step_order.asc(), ChainTodo.id.asc())
    ).all()
    return {"items": [r.model_dump(mode="json") for r in rows]}


@router.post("/projects/{pid}/chain-todos")
def create_project_chain_todo(pid: int, body: ChainTodoIn, s: Session = Depends(get_session)):
    from backend.app.db.models import ChainTodo

    _require_project(s, pid)
    row = ChainTodo(
        project_id=pid,
        run_id=body.run_id,
        step_order=body.step_order,
        title=body.title,
        prerequisite=body.prerequisite,
    )
    s.add(row)
    s.commit()
    s.refresh(row)
    return row.model_dump(mode="json")


@router.patch("/projects/{pid}/chain-todos/{tid}")
def update_project_chain_todo(pid: int, tid: int, body: ChainTodoPatchIn, s: Session = Depends(get_session)):
    from backend.app.db.models import ChainTodo

    _require_project(s, pid)
    row = s.get(ChainTodo, tid)
    if not row or row.project_id != pid:
        raise HTTPException(404, "chain todo not found")
    row.status = body.status
    if body.result_note:
        row.result_note = body.result_note
    row.updated_at = datetime.now(timezone.utc)
    s.add(row)
    s.commit()
    s.refresh(row)
    return row.model_dump(mode="json")


# ---------- 9. LLM Call Records & Side-Question ----------
class SideQuestionIn(BaseModel):
    question: str


@router.get("/projects/{pid}/llm-records")
def get_project_llm_records(pid: int, limit: int = 100, s: Session = Depends(get_session)):
    from backend.app.agent.llm_pool import get_llm_records_summary

    _require_project(s, pid)
    return get_llm_records_summary(s, project_id=pid, limit=limit)


@router.post("/projects/{pid}/side-question")
def ask_side_question(pid: int, body: SideQuestionIn, s: Session = Depends(get_session)):
    """Non-blocking operator Q&A over current project surface, findings, and coverage."""
    _require_project(s, pid)
    hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == pid)).all()
    ledger = compute_coverage_ledger(s, pid)
    return {
        "project_id": pid,
        "question": body.question,
        "context_summary": {
            "hypotheses_total": len(hyps),
            "confirmed_total": sum(1 for h in hyps if h.status == "confirmed"),
            "coverage_completeness_pct": ledger["completeness_pct"],
            "coverage_gaps": ledger["gap_count"],
        },
        "answer": (
            f"Project #{pid} currently has {len(hyps)} hypotheses "
            f"({sum(1 for h in hyps if h.status == 'confirmed')} confirmed), "
            f"{ledger['completeness_pct']}% endpoint coverage, and {ledger['gap_count']} coverage gaps."
        ),
    }


# ---------- 10. Live Traffic Ingest (Extension/Proxy) & Rewrite Rules ----------
class TrafficIngestIn(BaseModel):
    entries: list[dict[str, Any]]
    source: str = "extension"


class RewriteRuleIn(BaseModel):
    name: str = ""
    host_pattern: str = "*"
    path_pattern: str = "*"
    method: str = "*"
    target: str = "request_header"
    key: str
    value: str = ""


@router.post("/projects/{pid}/traffic/ingest")
def ingest_live_traffic(pid: int, body: TrafficIngestIn, s: Session = Depends(get_session)):
    from backend.app.integrations.mitm_proxy import ingest_traffic_batch

    _require_project(s, pid)
    return ingest_traffic_batch(s, pid, body.entries, default_source=body.source)


@router.get("/projects/{pid}/rewrite-rules")
def list_rewrite_rules(pid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import TrafficRewriteRule

    _require_project(s, pid)
    rows = s.exec(
        select(TrafficRewriteRule).where(TrafficRewriteRule.project_id == pid).order_by(TrafficRewriteRule.id.desc())
    ).all()
    return {"items": [r.model_dump(mode="json") for r in rows]}


@router.post("/projects/{pid}/rewrite-rules")
def create_rewrite_rule(pid: int, body: RewriteRuleIn, s: Session = Depends(get_session)):
    from backend.app.db.models import TrafficRewriteRule

    _require_project(s, pid)
    row = TrafficRewriteRule(
        project_id=pid,
        name=body.name or f"{body.target}:{body.key}",
        host_pattern=body.host_pattern,
        path_pattern=body.path_pattern,
        method=body.method,
        target=body.target,
        key=body.key,
        value=body.value,
    )
    s.add(row)
    s.commit()
    s.refresh(row)
    return row.model_dump(mode="json")


@router.delete("/projects/{pid}/rewrite-rules/{rid}")
def delete_rewrite_rule(pid: int, rid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import TrafficRewriteRule

    _require_project(s, pid)
    row = s.get(TrafficRewriteRule, rid)
    if not row or row.project_id != pid:
        raise HTTPException(404, "rewrite rule not found")
    s.delete(row)
    s.commit()
    return {"deleted": rid}


# ---------- 11. Project Archive Export & Restore ----------
class ArchiveRestoreIn(BaseModel):
    archive: dict[str, Any]
    new_name: str = ""


@router.get("/projects/{pid}/archive")
def export_archive_endpoint(pid: int, s: Session = Depends(get_session)):
    from backend.app.reporting.archive import export_project_archive

    try:
        return export_project_archive(s, pid)
    except ValueError as ex:
        raise HTTPException(404, str(ex))


@router.post("/projects/restore")
def restore_archive_endpoint(body: ArchiveRestoreIn, s: Session = Depends(get_session)):
    from backend.app.reporting.archive import restore_project_archive

    try:
        return restore_project_archive(s, body.archive, new_name=body.new_name)
    except ValueError as ex:
        raise HTTPException(400, str(ex))


# ---------- 12. Interactive Streaming Agent Chat & Multi-Chat Sessions ----------
class ChatSessionIn(BaseModel):
    title: str = "New chat"


class ChatStreamIn(BaseModel):
    message: str
    session_id: Optional[int] = None
    hypothesis_id: Optional[int] = None
    endpoint_id: Optional[int] = None
    recon_note: str = ""
    action: str = "chat"  # chat | verify
    retry: bool = False


@router.get("/projects/{pid}/chats")
def list_chat_sessions(pid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import ChatMessage, ChatSession

    _require_project(s, pid)
    # Migrate any legacy un-sessioned messages into a default session
    orphans = s.exec(
        select(ChatMessage).where(ChatMessage.project_id == pid, ChatMessage.session_id == None)  # noqa: E711
    ).all()
    if orphans:
        first_user = next((m.content for m in orphans if m.role == "user" and m.content.strip()), "Previous chat")
        migrated = ChatSession(project_id=pid, title=first_user.splitlines()[0][:48])
        s.add(migrated)
        s.commit()
        s.refresh(migrated)
        for m in orphans:
            m.session_id = migrated.id
            s.add(m)
        s.commit()

    sessions = s.exec(
        select(ChatSession).where(ChatSession.project_id == pid).order_by(ChatSession.updated_at.desc(), ChatSession.id.desc())
    ).all()
    items = []
    for cs in sessions:
        msgs = s.exec(
            select(ChatMessage).where(ChatMessage.session_id == cs.id).order_by(ChatMessage.id.asc())
        ).all()
        last_msg = msgs[-1].content if msgs else ""
        if last_msg:
            import re as _re
            clean_preview = _re.sub(r"<!--THINKING-->[\s\S]*?(?:<!--/THINKING-->|$)\s*", "", last_msg)
            clean_preview = _re.sub(r"<!--TOOLS-->[\s\S]*?(?:<!--/TOOLS-->|$)\s*", "", clean_preview).strip()
            preview = clean_preview.splitlines()[0][:80] if clean_preview else ""
        else:
            preview = ""
        items.append({
            **cs.model_dump(mode="json"),
            "message_count": len(msgs),
            "preview": preview,
        })
    return {"items": items}


@router.post("/projects/{pid}/chats")
def create_chat_session(pid: int, body: ChatSessionIn, s: Session = Depends(get_session)):
    from backend.app.db.models import ChatSession

    _require_project(s, pid)
    cs = ChatSession(project_id=pid, title=(body.title or "New chat").strip()[:80] or "New chat")
    s.add(cs)
    s.commit()
    s.refresh(cs)
    return {**cs.model_dump(mode="json"), "message_count": 0, "preview": ""}


@router.patch("/projects/{pid}/chats/{sid}")
def rename_chat_session(pid: int, sid: int, body: ChatSessionIn, s: Session = Depends(get_session)):
    from backend.app.db.models import ChatSession

    _require_project(s, pid)
    cs = s.get(ChatSession, sid)
    if not cs or cs.project_id != pid:
        raise HTTPException(404, "chat session not found")
    cs.title = (body.title or cs.title).strip()[:80] or cs.title
    cs.updated_at = datetime.now(timezone.utc)
    s.add(cs)
    s.commit()
    s.refresh(cs)
    return cs.model_dump(mode="json")


@router.delete("/projects/{pid}/chats/{sid}")
def delete_chat_session(pid: int, sid: int, s: Session = Depends(get_session)):
    from backend.app.db.models import ChatMessage, ChatSession

    _require_project(s, pid)
    cs = s.get(ChatSession, sid)
    if not cs or cs.project_id != pid:
        raise HTTPException(404, "chat session not found")
    msgs = s.exec(select(ChatMessage).where(ChatMessage.session_id == sid)).all()
    for m in msgs:
        s.delete(m)
    s.delete(cs)
    s.commit()
    return {"deleted": sid}


@router.delete("/projects/{pid}/chat")
def clear_project_chat(pid: int, session_id: int = 0, s: Session = Depends(get_session)):
    from backend.app.db.models import ChatMessage

    _require_project(s, pid)
    stmt = select(ChatMessage).where(ChatMessage.project_id == pid)
    if session_id > 0:
        stmt = stmt.where(ChatMessage.session_id == session_id)
    rows = s.exec(stmt).all()
    for r in rows:
        s.delete(r)
    s.commit()
    return {"cleared": len(rows)}


@router.post("/projects/{pid}/chat/stream")
async def stream_project_chat(pid: int, body: ChatStreamIn, s: Session = Depends(get_session)):
    import asyncio
    from fastapi.responses import StreamingResponse
    from backend.app.agent.llm import get_configured_provider, stream_llm_chat
    from backend.app.db.models import ChatMessage, ChatSession, ScopeRule

    proj = _require_project(s, pid)
    user_text = (body.message or "").strip()
    if not user_text:
        raise HTTPException(400, "message is required")

    # Resolve or auto-create ChatSession
    chat_sess = s.get(ChatSession, body.session_id) if body.session_id else None
    if not chat_sess or chat_sess.project_id != pid:
        chat_sess = ChatSession(project_id=pid, title=user_text.splitlines()[0][:48])
        s.add(chat_sess)
        s.commit()
        s.refresh(chat_sess)
    elif chat_sess.title in ("New chat", "Previous chat", ""):
        chat_sess.title = user_text.splitlines()[0][:48]
    chat_sess.updated_at = datetime.now(timezone.utc)
    s.add(chat_sess)
    s.commit()
    active_session_id = chat_sess.id

    # Build attached context summary
    ctx_parts: list[str] = []
    attached_hyp = s.get(Hypothesis, body.hypothesis_id) if body.hypothesis_id else None
    if attached_hyp and attached_hyp.project_id == pid:
        ctx_parts.append(
            f"[Attached Hypothesis #{attached_hyp.id}] Title: {attached_hyp.title} | "
            f"Category: {attached_hyp.category} | Status: {attached_hyp.status} | "
            f"POE: {attached_hyp.poe_level} | Rationale: {(attached_hyp.rationale or '')[:600]}"
        )
    attached_ep = s.get(Endpoint, body.endpoint_id) if body.endpoint_id else None
    if attached_ep:
        asset = s.get(Asset, attached_ep.asset_id)
        if asset and asset.project_id == pid:
            ctx_parts.append(
                f"[Attached Endpoint #{attached_ep.id}] {attached_ep.method} "
                f"{asset.scheme}://{asset.host}{attached_ep.path_template} (example: {attached_ep.raw_path_example})"
            )
    if body.recon_note.strip():
        ctx_parts.append(f"[Attached Recon Context] {body.recon_note.strip()[:800]}")

    display_user = user_text
    if ctx_parts and not body.retry:
        display_user = f"{user_text}\n\n" + "\n".join(ctx_parts)

    if not body.retry:
        s.add(ChatMessage(project_id=pid, session_id=active_session_id, role="user", content=display_user[:4000]))
        s.commit()

    # Load recent chat history for THIS session (strip UI-only thinking/tool blocks before sending to LLM)
    import re as _re_hist
    history_rows = s.exec(
        select(ChatMessage)
        .where(ChatMessage.project_id == pid, ChatMessage.session_id == active_session_id)
        .order_by(ChatMessage.id.desc())
        .limit(12)
    ).all()
    llm_messages = []
    for r in reversed(history_rows):
        if r.role not in ("user", "agent", "assistant"):
            continue
        clean_c = _re_hist.sub(r"<!--THINKING-->[\s\S]*?(?:<!--/THINKING-->|$)\s*", "", r.content or "")
        clean_c = _re_hist.sub(r"<!--TOOLS-->[\s\S]*?(?:<!--/TOOLS-->|$)\s*", "", clean_c).strip()
        if clean_c:
            llm_messages.append({"role": "assistant" if r.role == "agent" else r.role, "content": clean_c})
    if not llm_messages:
        llm_messages = [{"role": "user", "content": display_user}]

    ps_mode = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    is_autonomous = bool(ps_mode and ps_mode.agent_mode == "autonomous")

    scope_rules = s.exec(select(ScopeRule).where(ScopeRule.project_id == pid)).all()
    hyps_all = s.exec(select(Hypothesis).where(Hypothesis.project_id == pid)).all()
    eps_rows = s.exec(
        select(Endpoint, Asset).join(Asset, Endpoint.asset_id == Asset.id).where(Asset.project_id == pid)
    ).all()
    eps_count = len(eps_rows)
    ep_preview = ", ".join(f"{e.method} {a.scheme}://{a.host}{e.path_template}" for e, a in eps_rows[:8])

    system_prompt = (
        f"You are HackBot, an autonomous offensive security agent inside project '{proj.name}' (#{pid}).\n"
        f"Scope rules: {', '.join(f'{r.rule_type}:{r.pattern}' for r in scope_rules[:10]) or 'none'}.\n"
        f"Mapped surface: {eps_count} endpoints ({ep_preview or 'none yet'}), {len(hyps_all)} hypotheses "
        f"({sum(1 for h in hyps_all if h.status == 'confirmed')} confirmed).\n"
        "You HAVE real tools available: list_endpoints, list_hypotheses, get_traffic, http_request (supports optional 'role' with auto-refresh), ab_differential_test, refresh_auth, browser_navigate_capture, browser_interact, run_skill, run_scanner, create_hypothesis, record_finding, verify_poe, record_coverage.\n"
        "ALWAYS use your tools to inspect project data and send live scope-enforced HTTP requests when investigating or proving a bug. "
        "Never claim you lack network/project access; use http_request and list_endpoints/get_traffic directly. "
        "Never fabricate HTTP responses or mark a finding confirmed without real tool evidence."
    )

    def _sse(event_name: str, data_obj: dict[str, Any]) -> str:
        return f"event: {event_name}\ndata: {json.dumps(data_obj)}\n\n"

    async def event_generator():
        import time as _time
        t_start = _time.monotonic()
        yield _sse("session", {"session_id": active_session_id, "title": chat_sess.title})
        tool_notes: list[str] = []
        full_reply_parts: list[str] = []
        full_thinking_parts: list[str] = []
        executed_tools: list[dict[str, Any]] = []

        def _persist_agent_turn(reply_override: str = "") -> Optional[int]:
            final_text = (reply_override or "".join(full_reply_parts)).strip()[:16000]
            thinking_text = "".join(full_thinking_parts).strip()[:16000]
            if not (final_text or thinking_text or executed_tools):
                return None
            parts: list[str] = []
            if thinking_text:
                parts.append(f"<!--THINKING-->{thinking_text}<!--/THINKING-->")
            if executed_tools:
                tools_json = json.dumps(executed_tools[:30], ensure_ascii=False)[:6000]
                parts.append(f"<!--TOOLS-->{tools_json}<!--/TOOLS-->")
            if final_text:
                parts.append(final_text)
            persisted_body = "\n".join(parts)
            with get_session_direct() as db_s:
                msg = ChatMessage(project_id=pid, session_id=active_session_id, role="agent", content=persisted_body)
                db_s.add(msg)
                db_s.commit()
                db_s.refresh(msg)
                return msg.id

        # Optional inline verification / probe step when requested or when verifying an attached hypothesis
        wants_verify = (
            body.action == "verify"
            or (attached_hyp is not None and any(w in user_text.lower() for w in ("verify", "retest", "check", "prove", "test")))
        )
        if wants_verify and attached_hyp is not None:
            yield _sse("thinking", {"text": f"Running deterministic verification for Hypothesis #{attached_hyp.id} ({attached_hyp.title})...\n"})
            full_thinking_parts.append(f"Running deterministic verification for Hypothesis #{attached_hyp.id} ({attached_hyp.title})...\n")
            yield _sse("tool_call", {
                "id": f"tc-{attached_hyp.id}",
                "tool": "verify_hypothesis",
                "target": f"Hypothesis #{attached_hyp.id}: {attached_hyp.title}",
            })
            try:
                from backend.app.agent.orchestrator import orchestrator
                is_auto = is_autonomous
                v_res = await orchestrator.verify_hypothesis_with_agent(attached_hyp.id, auto_confirm=is_auto)
                tool_notes.append(f"Verification result: {json.dumps(v_res)}")
                v_summary = f"Status: {v_res.get('status', 'checked')} · {v_res.get('summary', v_res.get('verdict', 'completed'))}"
                executed_tools.append({
                    "id": f"tc-{attached_hyp.id}",
                    "tool": "verify_hypothesis",
                    "target": f"Hypothesis #{attached_hyp.id}: {attached_hyp.title}"[:140],
                    "status": "ok",
                    "summary": v_summary[:240],
                })
                yield _sse("tool_result", {
                    "id": f"tc-{attached_hyp.id}",
                    "status": "ok",
                    "summary": v_summary,
                    "detail": v_res,
                })
            except Exception as ex:
                executed_tools.append({
                    "id": f"tc-{attached_hyp.id}",
                    "tool": "verify_hypothesis",
                    "target": f"Hypothesis #{attached_hyp.id}: {attached_hyp.title}"[:140],
                    "status": "error",
                    "summary": str(ex)[:240],
                })
                yield _sse("tool_result", {
                    "id": f"tc-{attached_hyp.id}",
                    "status": "error",
                    "summary": str(ex),
                })

        # Stream LLM response with retry loop on transient failures
        prov, key, model = get_configured_provider(pid, s)
        if prov == "none" or not key:
            think_text = (
                f"Inspecting project #{pid} ({proj.name}): {len(scope_rules)} scope rule(s), "
                f"{eps_count} mapped endpoint(s), {len(hyps_all)} hypothesis/hypotheses.\n"
            )
            full_thinking_parts.append(think_text)
            yield _sse("thinking", {"text": think_text})
            await asyncio.sleep(0.05)

            fallback_lines = [
                f"### Analysis for **{proj.name}**\n",
                f"- **Scope**: {len(scope_rules)} rule(s) configured\n",
                f"- **Attack Surface**: {eps_count} endpoint(s) discovered\n",
                f"- **Findings**: {len(hyps_all)} hypothesis/hypotheses ({sum(1 for h in hyps_all if h.status == 'confirmed')} confirmed)\n",
            ]
            if attached_hyp:
                fallback_lines.append(
                    f"\n#### Attached Hypothesis #{attached_hyp.id}\n"
                    f"- **Status**: `{attached_hyp.status}` · **POE**: `{attached_hyp.poe_level}`\n"
                    f"- **Rationale**: {attached_hyp.rationale or 'No rationale recorded yet.'}\n"
                )
            if attached_ep:
                fallback_lines.append(
                    f"\n#### Attached Endpoint #{attached_ep.id}\n"
                    f"`{attached_ep.method} {attached_ep.path_template}`\n"
                )
            if tool_notes:
                fallback_lines.append(f"\n#### Verification Output\n```json\n{tool_notes[0]}\n```\n")
            fallback_lines.append(
                "\n> *Heuristic mode active (no LLM API key configured in Settings).*"
            )
            text = "".join(fallback_lines)
            for i in range(0, len(text), 32):
                chunk = text[i : i + 32]
                full_reply_parts.append(chunk)
                yield _sse("delta", {"text": chunk})
                await asyncio.sleep(0.01)
        else:
            from backend.app.agent.chat_tools import call_llm_chat_step, execute_chat_tool
            from backend.app.agent.exploration import compact_context_messages

            augmented_msgs: list[dict[str, Any]] = list(llm_messages)
            if tool_notes:
                augmented_msgs.append({"role": "system", "content": "\n".join(tool_notes)})

            max_rounds = 24 if is_autonomous else 10
            max_attempts = 4
            last_err = ""
            succeeded = False

            def _is_non_retryable(err_msg: str) -> bool:
                low = err_msg.lower()
                return any(tok in low for tok in ("http 401", "http 403", "invalid_api_key", "not configured"))

            for _round in range(max_rounds):
                augmented_msgs = compact_context_messages(augmented_msgs, max_chars=28000, keep_recent=8)
                step_res = None
                for attempt in range(1, max_attempts + 1):
                    try:
                        step_res = await call_llm_chat_step(augmented_msgs, system_prompt, project_id=pid)
                        last_err = ""
                        break
                    except Exception as ex:
                        last_err = str(ex)
                        if attempt < max_attempts and not _is_non_retryable(last_err):
                            delay = min(8.0, 1.5 * (2 ** (attempt - 1)))
                            yield _sse("retry", {"attempt": attempt, "max_attempts": max_attempts, "reason": last_err})
                            await asyncio.sleep(delay)
                        else:
                            break
                if step_res is None:
                    break

                if step_res.get("thinking"):
                    t_txt = step_res["thinking"]
                    full_thinking_parts.append(t_txt)
                    yield _sse("thinking", {"text": t_txt})

                if step_res.get("type") == "tool_calls":
                    augmented_msgs.append(step_res["assistant_msg"])
                    for tc in step_res["calls"]:
                        tc_id = tc["id"]
                        tc_name = tc["name"]
                        tc_args = tc["arguments"]
                        tc_target = json.dumps(tc_args)[:140]
                        yield _sse("tool_call", {
                            "id": tc_id,
                            "tool": tc_name,
                            "target": tc_target,
                        })
                        try:
                            t_out = await execute_chat_tool(s, pid, tc_name, tc_args)
                        except Exception as tool_ex:
                            t_out = {"ok": False, "summary": f"Tool execution error: {tool_ex}", "data": {}}
                        tc_status = "ok" if t_out.get("ok") else "error"
                        tc_summary = str(t_out.get("summary", ""))
                        executed_tools.append({
                            "id": tc_id,
                            "tool": tc_name,
                            "target": tc_target,
                            "status": tc_status,
                            "summary": tc_summary[:240],
                        })
                        yield _sse("tool_result", {
                            "id": tc_id,
                            "status": tc_status,
                            "summary": tc_summary,
                            "detail": t_out.get("data"),
                        })
                        augmented_msgs.append({
                            "role": "tool",
                            "tool_call_id": tc_id,
                            "name": tc_name,
                            "content": json.dumps(t_out)[:6000],
                        })
                    continue

                # Final answer
                final_answer = step_res.get("text") or ""
                # Strip any <think>...</think> if provider embedded them in text
                import re as _re
                think_matches = _re.findall(r"<think>([\s\S]*?)</think>", final_answer)
                if think_matches:
                    for tm in think_matches:
                        full_thinking_parts.append(tm)
                        yield _sse("thinking", {"text": tm})
                    final_answer = _re.sub(r"<think>[\s\S]*?</think>\s*", "", final_answer)

                for i in range(0, len(final_answer), 40):
                    chunk = final_answer[i : i + 40]
                    full_reply_parts.append(chunk)
                    yield _sse("delta", {"text": chunk})
                    await asyncio.sleep(0.008)
                succeeded = True
                break

            if not succeeded and not last_err:
                # Tool rounds exhausted cleanly; synthesize final answer from gathered tool results
                augmented_msgs.append({
                    "role": "user",
                    "content": "Summarize your investigation findings and verdict clearly based on the tool outputs above.",
                })
                try:
                    async for item in stream_llm_chat(augmented_msgs, system_prompt, project_id=pid):
                        kind = item.get("kind", "delta")
                        txt = item.get("text", "")
                        if not txt:
                            continue
                        if kind == "thinking":
                            full_thinking_parts.append(txt)
                            yield _sse("thinking", {"text": txt})
                        else:
                            full_reply_parts.append(txt)
                            yield _sse("delta", {"text": txt})
                    succeeded = True
                except Exception as ex:
                    last_err = str(ex)

            if not succeeded:
                err_msg = last_err or "LLM tool loop failed"
                partial_reply = "".join(full_reply_parts).strip()
                err_note = f"\n\n> **Agent Error:** {err_msg}" if partial_reply else f"> **Agent Error:** {err_msg}"
                _persist_agent_turn(reply_override=(partial_reply + err_note))
                yield _sse("error", {
                    "error": err_msg,
                    "retryable": not _is_non_retryable(err_msg),
                    "session_id": active_session_id,
                })
                return

        latency_ms = int((_time.monotonic() - t_start) * 1000)
        msg_id = _persist_agent_turn()
        yield _sse("done", {
            "message_id": msg_id,
            "session_id": active_session_id,
            "provider": prov,
            "model": model or "heuristic",
            "latency_ms": latency_ms,
        })

    return StreamingResponse(event_generator(), media_type="text/event-stream")


def get_session_direct():
    from backend.app.db.session import get_db_session
    return get_db_session()


# ---------- 13. Persisted Agent Mode (supervised | autonomous) ----------
class AgentModeIn(BaseModel):
    mode: str


@router.get("/projects/{pid}/settings/agent-mode")
def get_agent_mode(pid: int, s: Session = Depends(get_session)):
    _require_project(s, pid)
    ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    mode = ps.agent_mode if ps and ps.agent_mode in ("supervised", "autonomous") else "supervised"
    return {"project_id": pid, "mode": mode}


@router.put("/projects/{pid}/settings/agent-mode")
def set_agent_mode(pid: int, body: AgentModeIn, s: Session = Depends(get_session)):
    p = _require_project(s, pid)
    mode = (body.mode or "").strip().lower()
    if mode not in ("supervised", "autonomous"):
        raise HTTPException(400, "mode must be 'supervised' or 'autonomous'")
    ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == pid)).first()
    if not ps:
        ps = ProjectSettings(project_id=pid, agent_mode=mode)
        s.add(ps)
    else:
        ps.agent_mode = mode
        ps.updated_at = datetime.now(timezone.utc)
        s.add(ps)
    # Autonomous mode requires zero human confirmation/interference
    if mode == "autonomous" and not p.scope_confirmed:
        p.scope_confirmed = True
        s.add(p)
    audit_log(s, project_id=pid, actor="operator", action="agent_mode.update", target=mode, result="allowed")
    s.commit()
    return {"project_id": pid, "mode": mode}
