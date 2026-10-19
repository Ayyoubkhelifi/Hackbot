"""Append-only audit log (no update/delete endpoints exposed)."""
from __future__ import annotations

from sqlmodel import Session

from backend.app.db.models import AuditEvent


def log(session: Session, *, project_id: int | None, actor: str, action: str,
        target: str = "", result: str = "", detail: str = "") -> AuditEvent:
    ev = AuditEvent(project_id=project_id, actor=actor, action=action,
                    target=target, result=result, detail=detail)
    session.add(ev)
    session.commit()
    session.refresh(ev)
    return ev
