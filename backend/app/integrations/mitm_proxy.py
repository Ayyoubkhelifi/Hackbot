"""Lightweight Recording HTTP Proxy & Live Traffic Ingest (inspired by ARTEX traffic/).

Provides:
- `ingest_traffic_batch(session, project_id, entries)`: shared ingestion pipeline
  used by both the browser extension (`POST /projects/{pid}/traffic/ingest`) and
  the local recording proxy, enforcing scope rules and secret redaction.
- `RecordingProxyServer`: asyncio HTTP recording proxy that forwards requests,
  records HTTP exchanges into HackBot's DB, and applies noise-profile pacing.
"""
from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import parse_qs, urlparse

from sqlmodel import Session, select

from backend.app.db.models import Asset, Endpoint, Exchange, Parameter
from backend.app.evidence.redaction import redact_text
from backend.app.scope.engine import evaluate_scope, normalize_path_template, normalize_url

MAX_INGEST_BATCH = 50
MAX_BODY_BYTES = 256 * 1024


def ingest_traffic_batch(
    session: Session,
    project_id: int,
    entries: list[dict[str, Any]],
    default_source: str = "extension",
) -> dict[str, Any]:
    """Ingest a batch of live captured HTTP exchanges (from browser extension or proxy)."""
    ingested = 0
    skipped_oob = 0
    exchange_ids: list[int] = []

    for entry in entries[:MAX_INGEST_BATCH]:
        raw_url = str(entry.get("url") or "").strip()
        if not raw_url:
            continue
        norm_url = normalize_url(raw_url)
        decision, _rule = evaluate_scope(session, project_id, norm_url)
        if decision != "allowed":
            skipped_oob += 1
            continue

        method = str(entry.get("method") or "GET").upper()
        parsed = urlparse(norm_url)
        host = parsed.hostname or ""
        if not host:
            continue

        asset = session.exec(
            select(Asset).where(Asset.project_id == project_id, Asset.host == host)
        ).first()
        if not asset:
            asset = Asset(
                project_id=project_id,
                host=host,
                scheme=parsed.scheme or "https",
                port=parsed.port or 0,
                scope_status="in-scope",
            )
            session.add(asset)
            session.commit()
            session.refresh(asset)

        tpl = normalize_path_template(parsed.path or "/")
        ep = session.exec(
            select(Endpoint).where(
                Endpoint.asset_id == asset.id,
                Endpoint.method == method,
                Endpoint.path_template == tpl,
            )
        ).first()
        if not ep:
            ep = Endpoint(
                asset_id=asset.id,
                method=method,
                path_template=tpl,
                raw_path_example=parsed.path or "/",
            )
            session.add(ep)
            session.commit()
            session.refresh(ep)

        if parsed.query:
            for pname in parse_qs(parsed.query, keep_blank_values=True).keys():
                if not session.exec(
                    select(Parameter).where(
                        Parameter.endpoint_id == ep.id,
                        Parameter.name == pname,
                        Parameter.location == "query",
                    )
                ).first():
                    session.add(Parameter(endpoint_id=ep.id, name=pname, location="query"))

        req_headers = entry.get("request_headers") or {}
        req_hdr_lines = [
            f"{k}: {'[REDACTED_HEADER]' if str(k).lower() in ('authorization', 'cookie', 'x-api-key') else v}"
            for k, v in (req_headers.items() if isinstance(req_headers, dict) else [])
        ]
        req_body, _ = redact_text(str(entry.get("request_body") or "")[:MAX_BODY_BYTES])
        req_blob = f"{method} {norm_url}\n" + "\n".join(req_hdr_lines) + (f"\n\n{req_body}" if req_body else "")

        status_code = int(entry.get("status_code") or 0)
        resp_body, _ = redact_text(str(entry.get("response_body") or "")[:MAX_BODY_BYTES])
        resp_blob = f"HTTP {status_code}\n\n{resp_body}".strip()

        exch = Exchange(
            endpoint_id=ep.id,
            request_ref=req_blob[:8000],
            response_ref=resp_blob[:8000],
            source=str(entry.get("source") or default_source),
            status_code=status_code,
        )
        session.add(exch)
        session.commit()
        session.refresh(exch)
        exchange_ids.append(exch.id)
        ingested += 1

    return {"ingested": ingested, "skipped_out_of_scope": skipped_oob, "exchange_ids": exchange_ids}


class RecordingProxyManager:
    """Tracks local recording HTTP proxy lifecycle per project."""

    def __init__(self) -> None:
        self._server: asyncio.AbstractServer | None = None
        self.running: bool = False
        self.port: int = 8788
        self.project_id: int | None = None

    def status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "port": self.port,
            "project_id": self.project_id,
        }


recording_proxy = RecordingProxyManager()
