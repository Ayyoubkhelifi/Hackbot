"""Hardening-phase API: scope confirmation, program policy, vault, flows,
app-model imports, budgets, kill switch, novelty, targets, platforms,
watchers, replay/resume. Mounted from main.py — same backend gates everywhere.
"""
from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session, select

from backend.app.audit.service import log as audit_log
from backend.app.db.models import (
    Asset, Endpoint, Evidence, Flow, Hypothesis, KnownIssue, LoginMacro,
    Parameter, ProgramPolicy, Project, Role, ScopeRule, Test, Watcher,
)
from backend.app.db.session import get_session

router = APIRouter()


def _J(o):
    try:
        return o.model_dump(mode="json")
    except Exception:
        return o


# --------------------------------------------------------------------------
# Shared active-operation guard: kill switch -> scope confirm -> program policy
# --------------------------------------------------------------------------
def guard_active(s: Session, project_id: int, action: str,
                 target_url: str = "", test_type: str = "") -> None:
    from backend.app.core import killswitch as KS
    from backend.app.scope import policy as POL
    from backend.app.scope.engine import require_scope_confirmed

    p = s.get(Project, project_id)
    if not p:
        raise HTTPException(404, "Project not found")
    ok, reason = KS.check()
    if not ok:
        raise HTTPException(403, reason)
    ok, reason = require_scope_confirmed(s, project_id)
    if not ok:
        raise HTTPException(403, reason)
    ok, reason = POL.check_policy(s, project_id, action,
                                  target_url=target_url, test_type=test_type)
    if not ok:
        audit_log(s, project_id=project_id, actor="policy",
                  action=f"policy.block:{action}", target=target_url or test_type,
                  result="blocked", detail=reason)
        raise HTTPException(403, reason)


# --------------------------------------------------------------------------
# Scope confirmation + program policy
# --------------------------------------------------------------------------
class ConfirmIn(BaseModel):
    confirmed: bool = True
    notes: str = ""


@router.post("/projects/{pid}/scope/confirm")
def scope_confirm(pid: int, body: ConfirmIn, s: Session = Depends(get_session)):
    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")
    if not body.confirmed:
        raise HTTPException(400, "confirmation declined — scope stays unconfirmed; no active work allowed")
    rules = s.exec(select(ScopeRule).where(ScopeRule.project_id == pid)).all()
    if not any(r.rule_type == "allow" and r.enabled for r in rules):
        raise HTTPException(400, "cannot confirm: no enabled allow rule — add scope first")
    p.scope_confirmed = True
    s.add(p)
    s.commit()
    audit_log(s, project_id=pid, actor="researcher", action="scope.confirm",
              target=f"{len(rules)}-rules", result="allowed", detail=body.notes[:300])
    return {"project_id": pid, "scope_confirmed": True, "rules": len(rules)}


@router.get("/projects/{pid}/scope/status")
def scope_status(pid: int, s: Session = Depends(get_session)):
    from backend.app.scope import policy as POL
    p = s.get(Project, pid)
    if not p:
        raise HTTPException(404, "Project not found")
    rules = s.exec(select(ScopeRule).where(ScopeRule.project_id == pid)).all()
    pol = POL.get_policy(s, pid)
    return {"project_id": pid, "scope_confirmed": bool(p.scope_confirmed),
            "allow_rules": sum(1 for r in rules if r.rule_type == "allow" and r.enabled),
            "exclude_rules": sum(1 for r in rules if r.rule_type == "exclude" and r.enabled),
            "program_policy": bool(pol),
            "no_automated_scanning": bool(pol and pol.no_automated_scanning)}


class DnsCheckIn(BaseModel):
    url: str


@router.post("/projects/{pid}/scope/check-dns")
def scope_check_dns(pid: int, body: DnsCheckIn, s: Session = Depends(get_session)):
    from urllib.parse import urlparse

    from backend.app.scope import dns as DNS
    from backend.app.scope.engine import evaluate_scope, normalize_url

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    norm = normalize_url(body.url)
    decision, rule = evaluate_scope(s, pid, norm or body.url)
    host = (urlparse(norm).hostname if norm else "") or ""
    try:
        resolved = DNS.resolve_host(host) if host else []
        dns_error = ""
    except ValueError as ex:
        resolved, dns_error = [], str(ex)
    return {"url": norm, "scope": {"decision": decision, "rule": rule},
            "host": host, "resolved": resolved, "dns_error": dns_error,
            "shared_hosting_flag": any(r.get("shared_hosting") for r in resolved)}


class PolicyIn(BaseModel):
    banned_test_types: list[str] = []
    no_automated_scanning: bool = False
    protected_paths: list[str] = []
    notes: str = ""


@router.get("/projects/{pid}/policy")
def get_policy(pid: int, s: Session = Depends(get_session)):
    from backend.app.scope import policy as POL
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    pol = POL.get_policy(s, pid)
    return _J(pol) if pol else {"project_id": pid, "notes": "no-program-policy:defaults-apply"}


@router.put("/projects/{pid}/policy")
def put_policy(pid: int, body: PolicyIn, s: Session = Depends(get_session)):
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    pol = s.exec(select(ProgramPolicy).where(ProgramPolicy.project_id == pid)).first()
    if not pol:
        pol = ProgramPolicy(project_id=pid)
    pol.banned_test_types_json = json.dumps([b.strip().lower() for b in body.banned_test_types if b.strip()])[:2000]
    pol.no_automated_scanning = bool(body.no_automated_scanning)
    pol.protected_paths_json = json.dumps([p.strip() for p in body.protected_paths if p.strip()])[:2000]
    pol.notes = body.notes[:2000]
    s.add(pol)
    s.commit()
    s.refresh(pol)
    audit_log(s, project_id=pid, actor="researcher", action="policy.update",
              target=f"banned={body.banned_test_types}:auto={body.no_automated_scanning}",
              result="allowed")
    return _J(pol)


# --------------------------------------------------------------------------
# Credential vault + login macros + role-differential
# --------------------------------------------------------------------------
class CredentialIn(BaseModel):
    label: str
    username: str
    password: str
    role_id: Optional[int] = None


@router.get("/projects/{pid}/credentials")
def list_credentials(pid: int, s: Session = Depends(get_session)):
    from backend.app.auth import masked_list
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    return {"project_id": pid, "credentials": masked_list(s, pid)}


@router.post("/projects/{pid}/credentials")
def store_credential(pid: int, body: CredentialIn, s: Session = Depends(get_session)):
    from backend.app.auth import store_credential as _store
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    if not body.label.strip() or not body.password:
        raise HTTPException(400, "label and password are required")
    row, dev = _store(s, pid, body.label.strip().lower(), body.username, body.password, body.role_id)
    audit_log(s, project_id=pid, actor="researcher", action="vault.store",
              target=f"role:{row.label}", result="allowed",
              detail="dev-ephemeral-key" if dev else "env-key")
    return {"id": row.id, "label": row.label, "username": row.username,
            "secret": "***stored-encrypted***",
            "warning": "dev-ephemeral-key:set-HACKBOT_VAULT_KEY" if dev else ""}


@router.delete("/projects/{pid}/credentials/{label}")
def delete_credential(pid: int, label: str, s: Session = Depends(get_session)):
    from backend.app.db.models import RoleCredential
    row = s.exec(select(RoleCredential).where(
        RoleCredential.project_id == pid, RoleCredential.label == label)).first()
    if not row:
        raise HTTPException(404, "credential not found")
    s.delete(row)
    s.commit()
    audit_log(s, project_id=pid, actor="researcher", action="vault.delete",
              target=f"role:{label}", result="allowed")
    return {"ok": True, "deleted": label}


class MacroIn(BaseModel):
    name: str
    steps: list[dict] = []
    extract: dict = {}
    refresh_on_401: bool = True


@router.get("/projects/{pid}/macros")
def list_macros(pid: int, s: Session = Depends(get_session)):
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    return [_J(m) for m in s.exec(select(LoginMacro).where(LoginMacro.project_id == pid)).all()]


@router.post("/projects/{pid}/macros")
def create_macro(pid: int, body: MacroIn, s: Session = Depends(get_session)):
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    if not body.name.strip() or not body.steps:
        raise HTTPException(400, "name and at least one step are required")
    for st in body.steps:
        if not str(st.get("url", "")).strip():
            raise HTTPException(400, "every macro step needs a url")
    m = LoginMacro(project_id=pid, name=body.name.strip()[:120],
                   steps_json=json.dumps(body.steps)[:8000],
                   extract_json=json.dumps(body.extract or {})[:2000],
                   refresh_on_401=bool(body.refresh_on_401))
    s.add(m)
    s.commit()
    s.refresh(m)
    audit_log(s, project_id=pid, actor="researcher", action="macro.create",
              target=m.name, result="allowed")
    d = _J(m)
    d["steps_json"] = "redacted-placeholders-only"
    return d


class MacroLoginIn(BaseModel):
    label: str
    macro_id: int = 0


@router.post("/projects/{pid}/macros/login")
async def macro_login(pid: int, body: MacroLoginIn, s: Session = Depends(get_session)):
    from backend.app.auth import run_macro
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    guard_active(s, pid, "auth.login")
    mid = body.macro_id or (s.exec(select(LoginMacro).where(
        LoginMacro.project_id == pid)).first() or LoginMacro()).id or 0
    res = await run_macro(s, pid, mid, body.label.strip().lower())
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "macro-login-failed"))
    res.pop("headers", None)  # agents get headers via differential, never raw here
    audit_log(s, project_id=pid, actor="vault-macro", action="macro.login",
              target=f"role:{body.label}", result="allowed")
    return {"ok": True, "role": body.label, "username": res.get("username"),
            "headers_issued": True}


class DifferentialIn(BaseModel):
    role_a: str = "owner"
    role_b: str = "attacker"
    macro_id: int = 0


@router.post("/projects/{pid}/roles/differential")
async def role_differential(pid: int, body: DifferentialIn, s: Session = Depends(get_session)):
    from backend.app.auth import resolve_role_headers
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    guard_active(s, pid, "auth.differential")
    return await resolve_role_headers(s, pid, body.role_a.strip().lower(),
                                      body.role_b.strip().lower(), body.macro_id)


# --------------------------------------------------------------------------
# Flows (business-logic modeling) + app-model imports + coverage
# --------------------------------------------------------------------------
class FlowIn(BaseModel):
    name: str
    steps: list[dict] = []
    notes: str = ""


@router.get("/projects/{pid}/flows")
def list_flows(pid: int, s: Session = Depends(get_session)):
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    return [_J(f) for f in s.exec(select(Flow).where(Flow.project_id == pid)).all()]


@router.post("/projects/{pid}/flows")
def create_flow(pid: int, body: FlowIn, s: Session = Depends(get_session)):
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    if not body.name.strip():
        raise HTTPException(400, "name is required")
    f = Flow(project_id=pid, name=body.name.strip()[:160],
             steps_json=json.dumps(body.steps or [])[:8000], notes=body.notes[:2000])
    s.add(f)
    s.commit()
    s.refresh(f)
    return _J(f)


@router.post("/projects/{pid}/flows/{fid}/tested")
def mark_flow_tested(pid: int, fid: int, tested: bool = True, s: Session = Depends(get_session)):
    f = s.get(Flow, fid)
    if not f or f.project_id != pid:
        raise HTTPException(404, "flow not found")
    f.tested = bool(tested)
    s.add(f)
    s.commit()
    return _J(f)


@router.delete("/projects/{pid}/flows/{fid}")
def delete_flow(pid: int, fid: int, s: Session = Depends(get_session)):
    f = s.get(Flow, fid)
    if not f or f.project_id != pid:
        raise HTTPException(404, "flow not found")
    s.delete(f)
    s.commit()
    return {"ok": True, "deleted": fid}


class OpenApiIn(BaseModel):
    base_url: str = ""
    spec: dict = {}


@router.post("/projects/{pid}/import/openapi")
async def import_openapi(pid: int, body: OpenApiIn, s: Session = Depends(get_session)):
    """Parse an OpenAPI spec into endpoints+params via the scope-checked ingest choke point."""
    from backend.app.integrations.ingest import ingest_items

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    paths = (body.spec or {}).get("paths", {})
    if not paths:
        raise HTTPException(400, "spec.paths is empty")
    base = (body.base_url or "").rstrip("/")
    items = []
    for path, ops in paths.items():
        for method, op in (ops or {}).items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head"):
                continue
            url = f"{base}{path}" if base else path
            params = " ".join(p.get("name", "") for p in (op or {}).get("parameters", []))
            items.append({"url": url, "method": method.upper(),
                          "request": f"{method.upper()} {path} {params}".strip(),
                          "response": "", "status": 0, "source": "openapi"})
    res = ingest_items(s, pid, items, actor="openapi-import")
    audit_log(s, project_id=pid, actor="openapi-import", action="appmodel.import",
              target=f"{len(paths)}-paths", result="allowed")
    return res


class GraphqlIn(BaseModel):
    endpoint_url: str = ""
    introspection: dict = {}


@router.post("/projects/{pid}/import/graphql")
async def import_graphql(pid: int, body: GraphqlIn, s: Session = Depends(get_session)):
    """Parse GraphQL introspection into import items (one per operation field).

    Endpoint inventory dedups by method+path, so all operations land on the
    POST GraphQL endpoint with the operation named in the stored request —
    the operation list itself is the coverage record agents query."""
    from backend.app.integrations.ingest import ingest_items

    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    schema = (body.introspection or {}).get("data", {}).get("__schema", body.introspection.get("__schema", {}))
    types = {t.get("name"): t for t in schema.get("types", [])}
    items = []
    for root in ("Query", "Mutation"):
        t = types.get(root)
        for f in (t or {}).get("fields", []) or []:
            fname = f.get("name", "")
            args = " ".join(a.get("name", "") for a in f.get("args", []) or [])
            url = (body.endpoint_url or "/graphql").strip() or "/graphql"
            items.append({"url": url, "method": "POST",
                          "request": f"graphql {root}.{fname} ({args})".strip(),
                          "response": "", "status": 0, "source": "graphql-introspection"})
    if not items:
        raise HTTPException(400, "no Query/Mutation fields found in introspection")
    res = ingest_items(s, pid, items, actor="graphql-import")
    audit_log(s, project_id=pid, actor="graphql-import", action="appmodel.import",
              target=f"{len(items)}-operations", result="allowed")
    return res


@router.get("/projects/{pid}/coverage")
def coverage(pid: int, s: Session = Depends(get_session)):
    """What did I already test here: per-endpoint tests + hypotheses + flows."""
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    assets = s.exec(select(Asset).where(Asset.project_id == pid)).all()
    rows = []
    for a in assets:
        for e in s.exec(select(Endpoint).where(Endpoint.asset_id == a.id)).all():
            tests = s.exec(select(Test).where(Test.endpoint_id == e.id)).all()
            hyps = s.exec(select(Hypothesis).where(Hypothesis.endpoint_id == e.id)).all()
            rows.append({"endpoint_id": e.id, "endpoint": f"{e.method} {e.path_template}",
                         "tested": bool(tests), "tests": len(tests),
                         "hypotheses": len(hyps),
                         "open": [h.status for h in hyps if h.status not in ("closed", "rejected")]})
    flows = s.exec(select(Flow).where(Flow.project_id == pid)).all()
    return {"project_id": pid, "endpoints": rows,
            "untested": [r["endpoint"] for r in rows if not r["tested"]],
            "flows": {"total": len(flows), "tested": sum(1 for f in flows if f.tested)}}


@router.get("/projects/{pid}/endpoints/summary")
def endpoints_summary(pid: int, s: Session = Depends(get_session)):
    """Query-style summary for LLM context: counts, never dumps."""
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    assets = s.exec(select(Asset).where(Asset.project_id == pid)).all()
    aids = [a.id for a in assets]
    eps = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
    by_method: dict[str, int] = {}
    tested = 0
    for e in eps:
        by_method[e.method] = by_method.get(e.method, 0) + 1
        if s.exec(select(Test).where(Test.endpoint_id == e.id)).all():
            tested += 1
    hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == pid)).all()
    return {"project_id": pid, "hosts": len(assets), "endpoints": len(eps),
            "by_method": by_method, "tested": tested, "untested": len(eps) - tested,
            "hypotheses": len(hyps),
            "hint": "use ?q= / coverage / graph for drill-down; summaries keep LLM context small"}


# --------------------------------------------------------------------------
# Budgets + model routing
# --------------------------------------------------------------------------
class BudgetIn(BaseModel):
    token_limit: int = 0
    cost_limit_usd: float = 0.0
    triage_model: str = ""
    reasoning_model: str = ""


@router.get("/projects/{pid}/budget")
def get_budget(pid: int, s: Session = Depends(get_session)):
    from backend.app import budgets as B
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    b = B.get_budget(s, pid)
    return _J(b)


@router.put("/projects/{pid}/budget")
def put_budget(pid: int, body: BudgetIn, s: Session = Depends(get_session)):
    from backend.app import budgets as B
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    b = B.get_budget(s, pid)
    b.token_limit = max(0, body.token_limit)
    b.cost_limit_usd = max(0.0, body.cost_limit_usd)
    b.triage_model = body.triage_model[:120]
    b.reasoning_model = body.reasoning_model[:120]
    s.add(b)
    s.commit()
    return _J(b)


class SpendIn(BaseModel):
    tokens: int = 0
    tier: str = "triage"


@router.post("/projects/{pid}/budget/spend")
def budget_spend(pid: int, body: SpendIn, s: Session = Depends(get_session)):
    from backend.app import budgets as B
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    res = B.spend(s, pid, body.tokens, body.tier)
    if not res.get("ok"):
        raise HTTPException(402, res["reason"])
    return res


@router.get("/projects/{pid}/budget/route")
def budget_route(pid: int, task: str = "reasoning", s: Session = Depends(get_session)):
    from backend.app import budgets as B
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    return B.route_model(task, s, pid)


# --------------------------------------------------------------------------
# Approval tiers + kill switch
# --------------------------------------------------------------------------
ACTION_TIERS = {
    "search": "A-passive", "context": "A-passive", "diff-captured": "A-passive",
    "replay-single": "B-active", "differential": "B-active", "skill": "B-active",
    "scan": "C-state-changing", "fuzz": "C-state-changing", "macro-login": "B-active",
    "ssrf": "C-destructive", "sqli-time": "C-destructive", "dos": "C-destructive",
    "delete": "C-destructive", "mass-fuzz": "C-destructive",
}


@router.get("/approvals/tiers")
def approval_tiers():
    return {"tiers": ACTION_TIERS,
            "policy": "A auto-allow if in-scope; B one-click approval; "
                      "C explicit params + approval + rate limit + audit; kill switch halts all"}


class KillIn(BaseModel):
    reason: str = ""
    by: str = "operator"


@router.get("/admin/kill")
def kill_status():
    from backend.app.core import killswitch as KS
    return KS.status()


@router.post("/admin/kill")
def kill_engage(body: KillIn):
    from backend.app.core import killswitch as KS
    return KS.engage(body.reason, body.by)


@router.post("/admin/resume")
def kill_release():
    from backend.app.core import killswitch as KS
    return KS.release()


# --------------------------------------------------------------------------
# Novelty + known issues + target selection
# --------------------------------------------------------------------------
class NoveltyIn(BaseModel):
    title: str
    vuln_class: str = ""
    endpoint_pattern: str = ""
    evidence: str = ""


@router.post("/projects/{pid}/novelty-check")
def novelty(pid: int, body: NoveltyIn, s: Session = Depends(get_session)):
    from backend.app import novelty as N
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    if not body.title.strip():
        raise HTTPException(400, "title is required")
    return N.novelty_check(s, pid, body.title, body.vuln_class,
                           body.endpoint_pattern, body.evidence)


class KnownIssueIn(BaseModel):
    title: str
    vuln_class: str = ""
    endpoint_pattern: str = ""
    source: str = "program-note"
    url: str = ""


@router.get("/projects/{pid}/known-issues")
def list_known(pid: int, s: Session = Depends(get_session)):
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    return [_J(k) for k in s.exec(select(KnownIssue).where(KnownIssue.project_id == pid)).all()]


@router.post("/projects/{pid}/known-issues")
def add_known(pid: int, body: KnownIssueIn, s: Session = Depends(get_session)):
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    if not body.title.strip():
        raise HTTPException(400, "title is required")
    k = KnownIssue(project_id=pid, title=body.title.strip()[:300],
                   vuln_class=body.vuln_class[:120],
                   endpoint_pattern=body.endpoint_pattern[:300],
                   source=body.source[:80], url=body.url[:500])
    s.add(k)
    s.commit()
    s.refresh(k)
    return _J(k)


class TargetScoreIn(BaseModel):
    name: str = ""
    features: dict = {}


@router.post("/targets/score")
def target_score(body: TargetScoreIn):
    from backend.app import targets as T
    if not body.name.strip():
        raise HTTPException(400, "name is required")
    return T.score_program(body.name.strip(), body.features or {})


# --------------------------------------------------------------------------
# Platform scope import
# --------------------------------------------------------------------------
class PlatformScopeIn(BaseModel):
    platform: str = "generic"
    payload: Any = None
    apply: bool = False


@router.post("/platforms/scope/parse")
def platform_parse(body: PlatformScopeIn):
    from backend.app import platforms as P
    if (body.platform or "").lower() not in P.PLATFORMS:
        raise HTTPException(400, f"platform must be one of {P.PLATFORMS}")
    return P.parse_platform_scope(body.platform, body.payload)


@router.post("/projects/{pid}/scope/import-platform")
def platform_import(pid: int, body: PlatformScopeIn, s: Session = Depends(get_session)):
    from backend.app import platforms as P
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    parsed = P.parse_platform_scope(body.platform, body.payload)
    if not body.apply:
        return {**parsed, "applied": 0, "hint": "set apply=true to write rules (still needs human confirm)"}
    n = 0
    for pat in parsed["allows"]:
        s.add(ScopeRule(project_id=pid, pattern=pat, rule_type="allow",
                        source=f"platform:{body.platform}"))
        n += 1
    for pat in parsed["excludes"]:
        s.add(ScopeRule(project_id=pid, pattern=pat, rule_type="exclude",
                        source=f"platform:{body.platform}"))
        n += 1
    s.commit()
    audit_log(s, project_id=pid, actor="researcher", action="scope.platform-import",
              target=f"{body.platform}:{n}-rules", result="allowed")
    return {**parsed, "applied": n}


# --------------------------------------------------------------------------
# Watchers (continuous monitoring) + job replay/resume + sanitize
# --------------------------------------------------------------------------
class WatcherIn(BaseModel):
    name: str = ""
    domain: str = ""
    interval_hours: int = 24
    webhook_url: str = ""
    enabled: bool = True


@router.get("/projects/{pid}/watchers")
def list_watchers(pid: int, s: Session = Depends(get_session)):
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    out = []
    for w in s.exec(select(Watcher).where(Watcher.project_id == pid)).all():
        d = _J(w)
        d["webhook_url_enc"] = "***stored-encrypted***" if w.webhook_url_enc else ""
        out.append(d)
    return out


@router.post("/projects/{pid}/watchers")
def create_watcher(pid: int, body: WatcherIn, s: Session = Depends(get_session)):
    from backend.app.auth import encrypt_secret
    if not s.get(Project, pid):
        raise HTTPException(404, "Project not found")
    if not body.domain.strip():
        raise HTTPException(400, "domain is required")
    enc, _dev = encrypt_secret(body.webhook_url or "") if body.webhook_url else ("", False)
    w = Watcher(project_id=pid, name=body.name.strip()[:120] or body.domain.strip(),
                domain=body.domain.strip().lower(),
                interval_hours=max(1, min(body.interval_hours, 24 * 30)),
                webhook_url_enc=enc, enabled=bool(body.enabled))
    s.add(w)
    s.commit()
    s.refresh(w)
    audit_log(s, project_id=pid, actor="researcher", action="watcher.create",
              target=w.domain, result="allowed")
    d = _J(w)
    d["webhook_url_enc"] = "***stored-encrypted***" if w.webhook_url_enc else ""
    return d


@router.post("/watchers/{wid}/check")
def watcher_check(wid: int, s: Session = Depends(get_session)):
    """Diff current surface vs the watcher's snapshot; alert on new endpoints."""
    import httpx
    from datetime import datetime, timezone

    from backend.app.auth import decrypt_secret

    w = s.get(Watcher, wid)
    if not w:
        raise HTTPException(404, "watcher not found")
    assets = s.exec(select(Asset).where(Asset.project_id == w.project_id)).all()
    current = sorted(f"{e.method} {e.path_template}"
                     for a in assets
                     for e in s.exec(select(Endpoint).where(Endpoint.asset_id == a.id)).all())
    try:
        last = json.loads(w.last_summary_json or "{}")
    except Exception:
        last = {}
    prev = set(last.get("endpoints", []))
    new = [e for e in current if e not in prev]
    w.last_summary_json = json.dumps({"endpoints": current, "count": len(current)})[:8000]
    w.last_checked_at = datetime.now(timezone.utc)
    s.add(w)
    s.commit()
    alert = {"ok": False, "reason": "no-webhook-configured"}
    if w.webhook_url_enc and new:
        try:
            hook = decrypt_secret(w.webhook_url_enc)
        except ValueError:
            hook = ""
        if hook:
            try:
                msg = {"text": f"[!] {w.domain}: {len(new)} new endpoint(s): {', '.join(new[:10])}"}
                r = httpx.post(hook, json=msg, timeout=8)
                alert = {"ok": 200 <= r.status_code < 300, "status": r.status_code}
            except Exception as ex:
                alert = {"ok": False, "reason": f"webhook-failed:{ex}"}
    audit_log(s, project_id=w.project_id, actor="watcher", action="watcher.check",
              target=f"{w.domain}:+{len(new)}", result="allowed")
    return {"watcher_id": wid, "domain": w.domain, "new_endpoints": new,
            "total": len(current), "alert": alert}


@router.post("/projects/{pid}/jobs/{jid}/replay")
def job_replay(pid: int, jid: int, s: Session = Depends(get_session)):
    """Regression-harness replay: re-execute a skill job's plan, diff outcomes.

    Tells you whether a change made the agent better or worse: same skill,
    same params, fresh run — compare status, step count, approvals.
    """
    from backend.app.db.models import Job

    job = s.get(Job, jid)
    if not job or job.project_id != pid:
        raise HTTPException(404, "job not found")
    if job.kind != "skill":
        raise HTTPException(400, "replay supports skill jobs in v1")
    guard_active(s, pid, "skill")
    from backend.app.skills.runner import run_skill
    try:
        cfg = json.loads(job.config_json or "{}")
    except Exception:
        cfg = {}
    res = run_skill(s, pid, job.ref, (cfg.get("params") or {}), "replay-harness")
    audit_log(s, project_id=pid, actor="replay-harness", action="job.replay",
              target=f"job:{jid}->{res.get('job_id')}", result="allowed")
    return {"original_job": jid, "original_status": job.status,
            "replay": {"job_id": res.get("job_id"), "status": res.get("status"),
                       "steps": len(res.get("steps", [])),
                       "awaiting_approval": res.get("awaiting_approval")},
            "same_outcome": res.get("status") == job.status}


@router.post("/projects/{pid}/jobs/{jid}/resume")
def job_resume(pid: int, jid: int, s: Session = Depends(get_session)):
    """Crash recovery: resume a paused/error skill job by re-running its plan."""
    from backend.app.db.models import Job
    from backend.app.jobs import add_event

    job = s.get(Job, jid)
    if not job or job.project_id != pid:
        raise HTTPException(404, "job not found")
    if job.status not in ("paused", "error", "needs-approval", "cancelled"):
        raise HTTPException(400, f"job is {job.status} — nothing to resume")
    guard_active(s, pid, "skill")
    from backend.app.skills.runner import run_skill
    try:
        cfg = json.loads(job.config_json or "{}")
    except Exception:
        cfg = {}
    add_event(s, job, "resumed", {"by": "operator"})
    res = run_skill(s, pid, job.ref, (cfg.get("params") or {}), "resume")
    return {"resumed_from": jid, "new_job": res.get("job_id"), "status": res.get("status")}


class SanitizeIn(BaseModel):
    text: str = ""
    source: str = "tool"


@router.post("/context/sanitize")
def context_sanitize(body: SanitizeIn):
    """Wrap hostile tool output for LLM context: redacted, truncated, flagged."""
    from backend.app.safety import untrusted as U
    try:
        U.assert_no_secrets(body.text)
    except ValueError as ex:
        raise HTTPException(400, str(ex))
    return U.sanitize_for_llm(body.text, body.source)
