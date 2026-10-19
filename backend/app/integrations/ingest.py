"""Shared observation ingest: single choke point for attack-surface writes.

Used by the REST import endpoint AND the recon pipeline so CLI, dashboard,
MCP, and recon can never diverge on scope/audit semantics.
"""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse

from sqlmodel import Session, select

from backend.app.audit.service import log as audit_log
from backend.app.assets.intel import default_port, extract_query_params, suggest_priority
from backend.app.db.models import Asset, Endpoint, Exchange, Parameter, Role
from backend.app.integrations.normalize import normalize_observation
from backend.app.scope.engine import evaluate_scope, normalize_path_template, normalize_url


def ingest_items(
    s: Session,
    project_id: int,
    items: list[dict],
    actor: str = "import",
) -> dict[str, int]:
    """Store normalized observations with default-deny scope enforcement.

    Each item: {url, method, request, response, status, source, role}.
    Out-of-scope items are blocked + audited, never stored.
    Returns {"imported": n, "blocked": m}.
    """
    imported, blocked = 0, 0
    for it in items:
        url = it.get("url", "")
        method = (it.get("method") or "GET").upper()
        decision, rule = evaluate_scope(s, project_id, url)
        if decision != "allowed":
            blocked += 1
            audit_log(s, project_id=project_id, actor=actor, action="import.blocked",
                      target=url, result="blocked", detail=rule)
            continue
        norm = normalize_url(url)
        parsed = urlparse(norm)
        host = parsed.hostname or ""
        scheme = parsed.scheme or "http"
        try:
            port = parsed.port or default_port(scheme)
        except ValueError:
            port = default_port(scheme)
        # same host + different explicit port = distinct asset (don't merge :8080 into :80)
        candidates = s.exec(select(Asset).where(Asset.project_id == project_id, Asset.host == host)).all()
        asset = next((a for a in candidates if (a.port or default_port(a.scheme)) == port
                      and (a.scheme or "http") == scheme), None)
        service = str(it.get("service") or "")[:120]
        if not asset:
            asset = Asset(project_id=project_id, host=host, scheme=scheme, port=port,
                          service=service, scope_status="in-scope")
            s.add(asset)
            s.commit()
            s.refresh(asset)
        elif service and not asset.service:
            asset.service = service
            s.add(asset)
            s.commit()
        template = normalize_path_template(parsed.path or "/")
        ep = s.exec(select(Endpoint).where(
            Endpoint.asset_id == asset.id, Endpoint.method == method,
            Endpoint.path_template == template)).first()
        params = [name for name, _ in extract_query_params(norm)]
        if not ep:
            ep = Endpoint(asset_id=asset.id, method=method,
                          path_template=template, raw_path_example=parsed.path,
                          priority=suggest_priority(method, template, params))
            s.add(ep)
            s.commit()
            s.refresh(ep)
        else:
            ep.last_seen_at = datetime.now(timezone.utc)
            s.add(ep)
            s.commit()
        for pname, loc in extract_query_params(norm):
            exists = s.exec(select(Parameter).where(
                Parameter.endpoint_id == ep.id, Parameter.name == pname,
                Parameter.location == loc)).first()
            if not exists:
                s.add(Parameter(endpoint_id=ep.id, name=pname, location=loc))
        s.commit()
        role_id = None
        role_name = it.get("role") or ""
        if role_name:
            role = s.exec(select(Role).where(Role.project_id == project_id, Role.name == role_name)).first()
            if not role:
                role = Role(project_id=project_id, name=role_name)
                s.add(role)
                s.commit()
                s.refresh(role)
            role_id = role.id
        obs = normalize_observation(source=it.get("source", "manual"), target=norm, operation=method,
                                    status_code=int(it.get("status") or 0),
                                    request_excerpt=it.get("request", ""),
                                    response_excerpt=it.get("response", ""))
        s.add(Exchange(endpoint_id=ep.id, role_id=role_id, request_ref=obs["request_excerpt"][:2000],
                       response_ref=obs["response_excerpt"][:2000], source=it.get("source", "manual"),
                       status_code=int(it.get("status") or 0)))
        s.commit()
        imported += 1
    audit_log(s, project_id=project_id, actor=actor, action="import.batch",
              target=f"imported={imported} blocked={blocked}", result="allowed")
    return {"imported": imported, "blocked": blocked}
