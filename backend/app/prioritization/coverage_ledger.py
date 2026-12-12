"""Coverage Ledger & Gap Tracking (inspired by ARTEX agent/coverage_ledger.go).

Tracks (surface, risk_area, outcome) across a project so that an untested
surface/vuln-class never reads as 'clean', and negative findings ('no_issue_found',
'ruled_out', 'not_applicable') require supporting evidence or rationale.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlmodel import Session, select

from backend.app.db.models import Asset, CoverageEntry, Endpoint, VulnClass

VALID_OUTCOMES = (
    "reported",
    "no_issue_found",
    "ruled_out",
    "not_applicable",
    "needs_follow_up",
)


def record_coverage_entry(
    session: Session,
    project_id: int,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str = "",
    reason: str = "",
) -> dict[str, Any]:
    """Upsert a CoverageEntry for (project_id, surface, risk_area) and report any gap."""
    norm_outcome = (outcome or "needs_follow_up").strip().lower()
    if norm_outcome not in VALID_OUTCOMES:
        raise ValueError(f"Invalid outcome '{outcome}'. Must be one of: {', '.join(VALID_OUTCOMES)}")

    surf = (surface or "").strip()
    risk = (risk_area or "").strip().lower()
    if not surf or not risk:
        raise ValueError("Both surface and risk_area are required")

    existing = session.exec(
        select(CoverageEntry).where(
            CoverageEntry.project_id == project_id,
            CoverageEntry.surface == surf,
            CoverageEntry.risk_area == risk,
        )
    ).first()

    if existing:
        existing.outcome = norm_outcome
        existing.evidence = (evidence or "").strip()
        existing.reason = (reason or "").strip()
        existing.updated_at = datetime.now(timezone.utc)
        session.add(existing)
        session.commit()
        session.refresh(existing)
        row = existing
    else:
        row = CoverageEntry(
            project_id=project_id,
            surface=surf,
            risk_area=risk,
            outcome=norm_outcome,
            evidence=(evidence or "").strip(),
            reason=(reason or "").strip(),
        )
        session.add(row)
        session.commit()
        session.refresh(row)

    gap = _entry_gap(row)
    return {
        "entry": row.model_dump(mode="json"),
        "gap": gap,
    }


def _entry_gap(entry: CoverageEntry) -> dict[str, str] | None:
    if entry.outcome in ("reported", "no_issue_found") and not entry.evidence.strip():
        return {
            "kind": "missing_evidence",
            "surface": entry.surface,
            "risk_area": entry.risk_area,
            "detail": f"{entry.outcome} recorded without supporting evidence reference",
        }
    if entry.outcome in ("ruled_out", "not_applicable") and not entry.reason.strip():
        return {
            "kind": "missing_reason",
            "surface": entry.surface,
            "risk_area": entry.risk_area,
            "detail": f"{entry.outcome} recorded without rationale",
        }
    if entry.outcome == "needs_follow_up":
        return {
            "kind": "needs_follow_up",
            "surface": entry.surface,
            "risk_area": entry.risk_area,
            "detail": "marked as needs_follow_up",
        }
    return None


def compute_coverage_ledger(session: Session, project_id: int) -> dict[str, Any]:
    """Compute the full Coverage Ledger, outcome counts, and remaining gaps."""
    entries = session.exec(
        select(CoverageEntry)
        .where(CoverageEntry.project_id == project_id)
        .order_by(CoverageEntry.updated_at.desc())
    ).all()

    counts: dict[str, int] = {o: 0 for o in VALID_OUTCOMES}
    gaps: list[dict[str, str]] = []
    covered_pairs: set[tuple[str, str]] = set()

    for e in entries:
        counts[e.outcome] = counts.get(e.outcome, 0) + 1
        covered_pairs.add((e.surface, e.risk_area.lower()))
        g = _entry_gap(e)
        if g:
            gaps.append(g)

    # Also detect completely untested in-scope endpoints against top Tier-1/2 vuln classes
    endpoints = session.exec(
        select(Endpoint, Asset)
        .join(Asset, Endpoint.asset_id == Asset.id)
        .where(Asset.project_id == project_id, Asset.scope_status != "out-of-scope")
    ).all()
    top_classes = [
        vc.name.lower()
        for vc in session.exec(select(VulnClass).where(VulnClass.tier <= 2)).all()
    ][:5]

    untested_surfaces = 0
    for ep, _asset in endpoints:
        surf_key = f"{ep.method} {ep.path_template}"
        has_any = any((surf_key, rc) in covered_pairs or (ep.path_template, rc) in covered_pairs for rc in top_classes)
        if not has_any and top_classes:
            untested_surfaces += 1
            gaps.append({
                "kind": "untested_surface",
                "surface": surf_key,
                "risk_area": top_classes[0],
                "detail": "in-scope endpoint has no coverage ledger entries yet",
            })

    total_surfaces = len(endpoints)
    tested_surfaces = max(0, total_surfaces - untested_surfaces)
    completeness_pct = round((tested_surfaces / total_surfaces) * 100.0, 1) if total_surfaces > 0 else (100.0 if entries else 0.0)

    return {
        "total_entries": len(entries),
        "counts": counts,
        "total_in_scope_endpoints": total_surfaces,
        "tested_endpoints": tested_surfaces,
        "completeness_pct": completeness_pct,
        "gap_count": len(gaps),
        "gaps": gaps[:50],
        "entries": [e.model_dump(mode="json") for e in entries],
    }
