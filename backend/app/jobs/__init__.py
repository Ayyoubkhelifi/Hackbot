"""Persisted Jobs + replayable event timeline (HackBot layer 1/5).

Wraps the Job/JobEvent tables. All writes are synchronous (SQLite-safe) and
also best-effort publish to the SSE event bus so the live terminal updates.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlmodel import Session, select

from backend.app.db.models import Job, JobEvent


def create_job(s: Session, project_id: int, kind: str, ref: str,
               config: dict | None = None) -> Job:
    job = Job(project_id=project_id, kind=kind, ref=ref[:200],
              status="running", config_json=json.dumps(config or {})[:4000])
    s.add(job)
    s.commit()
    s.refresh(job)
    add_event(s, job, "started", {"kind": kind, "ref": job.ref})
    return job


def add_event(s: Session, job: Job, etype: str, payload: dict[str, Any]) -> JobEvent:
    ev = JobEvent(job_id=job.id, project_id=job.project_id, type=etype,
                  payload_json=json.dumps(payload)[:4000])
    s.add(ev)
    s.commit()
    s.refresh(ev)
    try:
        from backend.app.agent.telemetry import event_bus
        import asyncio
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is not None:
            loop.create_task(event_bus.publish(
                job.project_id, etype,
                {"job_id": job.id, "kind": job.kind, "ref": job.ref, **payload}))
    except Exception:
        pass
    return ev


def finish_job(s: Session, job: Job, status: str,
               payload: dict[str, Any] | None = None) -> Job:
    job.status = status
    job.finished_at = datetime.now(timezone.utc)
    s.add(job)
    s.commit()
    add_event(s, job, "done" if status == "completed" else "error",
              {"status": status, **(payload or {})})
    s.refresh(job)
    return job


def get_job_timeline(s: Session, job_id: int) -> list[dict]:
    evs = s.exec(select(JobEvent).where(JobEvent.job_id == job_id)
                 .order_by(JobEvent.id)).all()
    out = []
    for e in evs:
        try:
            payload = json.loads(e.payload_json or "{}")
        except Exception:
            payload = {}
        out.append({"id": e.id, "type": e.type, "payload": payload,
                    "created_at": e.created_at.isoformat()})
    return out
