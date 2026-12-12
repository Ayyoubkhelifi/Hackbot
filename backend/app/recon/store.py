"""Durable storage for recon runs (history + summaries survive restarts)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlmodel import Session, select

from backend.app.db.models import ReconRun


def _json_dump(value: Any) -> str:
    try:
        return json.dumps(value, default=str)
    except (TypeError, ValueError):
        return "{}"


def _json_load(raw: str, fallback: Any) -> Any:
    try:
        return json.loads(raw or "")
    except (TypeError, ValueError):
        return fallback


def create_run(
    s: Session,
    *,
    run_id: str,
    project_id: int,
    domain: str,
    stages: list[str],
    outdir: str = "",
) -> ReconRun:
    row = ReconRun(
        run_id=run_id,
        project_id=project_id,
        domain=domain,
        status="running",
        stages_json=_json_dump(stages),
        summary_json="{}",
        outdir=outdir,
        started_at=datetime.now(timezone.utc),
    )
    s.add(row)
    s.commit()
    s.refresh(row)
    return row


def update_run(
    s: Session,
    run_id: str,
    *,
    status: str | None = None,
    summary: dict[str, Any] | None = None,
    outdir: str | None = None,
    error: str | None = None,
    ended: bool = False,
) -> ReconRun | None:
    row = s.exec(select(ReconRun).where(ReconRun.run_id == run_id)).first()
    if not row:
        return None
    if status:
        row.status = status
    if summary is not None:
        row.summary_json = _json_dump(summary)
    if outdir is not None:
        row.outdir = outdir
    if error is not None:
        row.error = error[:1000]
    if ended:
        row.ended_at = datetime.now(timezone.utc)
    s.add(row)
    s.commit()
    s.refresh(row)
    return row


def get_run(s: Session, run_id: str) -> ReconRun | None:
    return s.exec(select(ReconRun).where(ReconRun.run_id == run_id)).first()


def mark_interrupted(s: Session) -> int:
    """Mark runs left `running` by a crash/restart as interrupted."""
    rows = s.exec(select(ReconRun).where(ReconRun.status == "running")).all()
    now = datetime.now(timezone.utc)
    for row in rows:
        row.status = "error"
        row.error = "interrupted: backend restarted before the run completed"
        row.ended_at = now
        s.add(row)
    if rows:
        s.commit()
    return len(rows)


def list_runs(s: Session, project_id: int, limit: int = 100) -> list[ReconRun]:
    return s.exec(
        select(ReconRun)
        .where(ReconRun.project_id == project_id)
        .order_by(ReconRun.id.desc())
        .limit(limit)
    ).all()


def to_dict(row: ReconRun) -> dict[str, Any]:
    summary = _json_load(row.summary_json, {})
    if not isinstance(summary, dict):
        summary = {}
    stages = _json_load(row.stages_json, [])
    if not isinstance(stages, list):
        stages = []
    out = {
        "run_id": row.run_id,
        "project_id": row.project_id,
        "domain": row.domain,
        "status": row.status,
        "stages": stages,
        "current_stage": summary.get("current_stage") or (stages[-1] if stages else ""),
        "started_at": row.started_at.isoformat() if row.started_at else "",
        "ended_at": row.ended_at.isoformat() if row.ended_at else None,
        "summary": summary,
        "log_tail": summary.get("log_tail", []) if isinstance(summary, dict) else [],
        "outdir": row.outdir,
        "error": row.error,
    }
    return out
