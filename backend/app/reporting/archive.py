"""Portable Project Archive Export & Restore (inspired by ARTEX archivestore/)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlmodel import Session, select

from backend.app.db.models import (
    Asset,
    CoverageEntry,
    Endpoint,
    Evidence,
    Hypothesis,
    Project,
    ScopeRule,
    TrafficSnapshot,
)


def export_project_archive(session: Session, project_id: int) -> dict[str, Any]:
    """Export a project's full state (scope, surface, hypotheses, evidence, snapshots, coverage)."""
    proj = session.get(Project, project_id)
    if not proj:
        raise ValueError("project not found")

    scope_rules = session.exec(select(ScopeRule).where(ScopeRule.project_id == project_id)).all()
    assets = session.exec(select(Asset).where(Asset.project_id == project_id)).all()
    aids = [a.id for a in assets if a.id is not None]
    endpoints = session.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
    hyps = session.exec(select(Hypothesis).where(Hypothesis.project_id == project_id)).all()
    hids = [h.id for h in hyps if h.id is not None]
    evidences = session.exec(select(Evidence).where(Evidence.hypothesis_id.in_(hids))).all() if hids else []
    snapshots = session.exec(select(TrafficSnapshot).where(TrafficSnapshot.project_id == project_id)).all()
    coverage = session.exec(select(CoverageEntry).where(CoverageEntry.project_id == project_id)).all()

    return {
        "archive_version": "1.0",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "project": proj.model_dump(mode="json"),
        "scope_rules": [r.model_dump(mode="json") for r in scope_rules],
        "assets": [a.model_dump(mode="json") for a in assets],
        "endpoints": [e.model_dump(mode="json") for e in endpoints],
        "hypotheses": [h.model_dump(mode="json") for h in hyps],
        "evidence": [ev.model_dump(mode="json") for ev in evidences],
        "traffic_snapshots": [sn.model_dump(mode="json") for sn in snapshots],
        "coverage_ledger": [c.model_dump(mode="json") for c in coverage],
    }


def restore_project_archive(session: Session, archive: dict[str, Any], new_name: str = "") -> dict[str, Any]:
    """Restore an exported project archive into a fresh Project row."""
    p_data = archive.get("project") or {}
    if not isinstance(p_data, dict) or not p_data.get("name"):
        raise ValueError("Invalid archive: missing project metadata")

    proj = Project(
        name=new_name.strip() or f"{p_data['name']} (Restored)",
        description=p_data.get("description", ""),
        status="active",
        scope_confirmed=bool(p_data.get("scope_confirmed", False)),
    )
    session.add(proj)
    session.commit()
    session.refresh(proj)

    for sr in archive.get("scope_rules") or []:
        session.add(ScopeRule(
            project_id=proj.id,
            pattern=sr.get("pattern", ""),
            rule_type=sr.get("rule_type", "allow"),
            enabled=bool(sr.get("enabled", True)),
            source=sr.get("source", "archive"),
        ))

    asset_id_map: dict[int, int] = {}
    for a in archive.get("assets") or []:
        na = Asset(
            project_id=proj.id,
            host=a.get("host", ""),
            scheme=a.get("scheme", "http"),
            port=int(a.get("port", 0) or 0),
            service=a.get("service", ""),
            scope_status=a.get("scope_status", "unknown"),
        )
        session.add(na)
        session.commit()
        session.refresh(na)
        if a.get("id") is not None:
            asset_id_map[int(a["id"])] = na.id

    ep_id_map: dict[int, int] = {}
    for ep in archive.get("endpoints") or []:
        mapped_aid = asset_id_map.get(int(ep.get("asset_id") or 0))
        if not mapped_aid:
            continue
        nep = Endpoint(
            asset_id=mapped_aid,
            method=ep.get("method", "GET"),
            path_template=ep.get("path_template", "/"),
            raw_path_example=ep.get("raw_path_example", ""),
            priority=ep.get("priority", ""),
        )
        session.add(nep)
        session.commit()
        session.refresh(nep)
        if ep.get("id") is not None:
            ep_id_map[int(ep["id"])] = nep.id

    for h in archive.get("hypotheses") or []:
        session.add(Hypothesis(
            project_id=proj.id,
            endpoint_id=ep_id_map.get(int(h.get("endpoint_id") or 0)),
            title=h.get("title", "Restored finding"),
            category=h.get("category", ""),
            status=h.get("status", "observed"),
            rationale=h.get("rationale", ""),
            fingerprint=h.get("fingerprint", ""),
            poe_level=h.get("poe_level", "none"),
            retest_status=h.get("retest_status", ""),
        ))

    for c in archive.get("coverage_ledger") or []:
        session.add(CoverageEntry(
            project_id=proj.id,
            surface=c.get("surface", ""),
            risk_area=c.get("risk_area", ""),
            outcome=c.get("outcome", "needs_follow_up"),
            evidence=c.get("evidence", ""),
            reason=c.get("reason", ""),
        ))

    session.commit()
    return {"project_id": proj.id, "name": proj.name}
