"""Multi-Provider LLM Failover Pool, Worker Rotation & Call Record Accounting.

Matches & extends ARTEX's llmpool / llmpolicy / llmrec / sidequestion:
- Ordered profile failover chain with automatic skip on failure
- Round-robin worker rotation across healthy profiles
- Per-call LLMCallRecord persistence (provider, model, latency, tokens, cost, status)
- Non-blocking side_question helper
"""
from __future__ import annotations

from datetime import datetime, timezone
import time
from typing import Any, Callable

from sqlmodel import Session, select

from backend.app.db.models import LLMCallRecord


class LLMFailoverPool:
    """Manages ordered LLM profile failover and round-robin worker rotation."""

    def __init__(self) -> None:
        self._cursor = 0
        self._failed_profiles: set[str] = set()

    def reset_failures(self) -> None:
        self._failed_profiles.clear()

    def next_worker_profile(self, profiles: list[dict[str, Any]]) -> dict[str, Any] | None:
        """Select the next non-excluded profile in round-robin order."""
        healthy = [p for p in profiles if p.get("name", "") not in self._failed_profiles]
        pool = healthy or profiles
        if not pool:
            return None
        chosen = pool[self._cursor % len(pool)]
        self._cursor += 1
        return chosen

    def execute_with_failover(
        self,
        session: Session,
        project_id: int | None,
        profiles: list[dict[str, Any]],
        caller: Callable[[dict[str, Any]], dict[str, Any]],
        role: str = "orchestrator",
    ) -> dict[str, Any]:
        """Try profiles in order until one succeeds, recording every attempt in LLMCallRecord."""
        last_err = "no LLM profiles configured"
        for idx, prof in enumerate(profiles):
            pname = str(prof.get("name") or prof.get("provider") or f"profile-{idx}")
            if pname in self._failed_profiles and len(profiles) > 1:
                continue
            t0 = time.monotonic()
            try:
                res = caller(prof)
                latency_ms = int((time.monotonic() - t0) * 1000)
                rec = LLMCallRecord(
                    project_id=project_id,
                    provider=str(prof.get("provider", "")),
                    model=str(prof.get("model", "")),
                    role=role,
                    status="ok",
                    latency_ms=latency_ms,
                    input_tokens=int(res.get("input_tokens", 0)),
                    output_tokens=int(res.get("output_tokens", 0)),
                    cache_read_tokens=int(res.get("cache_read_tokens", 0)),
                    cost_usd=float(res.get("cost_usd", 0.0)),
                )
                session.add(rec)
                session.commit()
                self._failed_profiles.discard(pname)
                return {"ok": True, "profile": pname, "record_id": rec.id, **res}
            except Exception as ex:
                latency_ms = int((time.monotonic() - t0) * 1000)
                last_err = str(ex)
                self._failed_profiles.add(pname)
                rec = LLMCallRecord(
                    project_id=project_id,
                    provider=str(prof.get("provider", "")),
                    model=str(prof.get("model", "")),
                    role=role,
                    status="failover" if idx + 1 < len(profiles) else "error",
                    latency_ms=latency_ms,
                    error_detail=last_err[:500],
                )
                session.add(rec)
                session.commit()
        raise RuntimeError(f"All LLM profiles failed: {last_err}")


llm_pool = LLMFailoverPool()


def get_llm_records_summary(session: Session, project_id: int | None = None, limit: int = 100) -> dict[str, Any]:
    stmt = select(LLMCallRecord)
    if project_id is not None:
        stmt = stmt.where(LLMCallRecord.project_id == project_id)
    rows = session.exec(stmt.order_by(LLMCallRecord.id.desc())).all()
    total_in = sum(r.input_tokens for r in rows)
    total_out = sum(r.output_tokens for r in rows)
    total_cost = round(sum(r.cost_usd for r in rows), 6)
    return {
        "total_calls": len(rows),
        "total_input_tokens": total_in,
        "total_output_tokens": total_out,
        "total_cost_usd": total_cost,
        "items": [r.model_dump(mode="json") for r in rows[:limit]],
    }
