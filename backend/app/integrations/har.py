"""HAR 1.2 Import/Export & Traffic Store helpers (inspired by ARTEX traffic/har.go).

Supports:
- Importing HAR 1.2 logs into HackBot's Asset / Endpoint / Parameter / Exchange store
  with scope enforcement, secret redaction, and entry/size caps.
- Exporting captured project exchanges back to standard HAR 1.2 JSON.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from sqlmodel import Session, select

from backend.app.db.models import Asset, Endpoint, Exchange, Parameter
from backend.app.evidence.redaction import redact_text
from backend.app.scope.engine import evaluate_scope, normalize_path_template, normalize_url

MAX_HAR_IMPORT_ENTRIES = 2000
MAX_HAR_EXPORT_ENTRIES = 1000
MAX_BODY_CHARS = 8000


def _format_headers(headers: list[dict[str, Any]] | None) -> str:
    if not headers:
        return ""
    lines = []
    for h in headers:
        name = str(h.get("name", "")).strip()
        val = str(h.get("value", ""))
        if name:
            if name.lower() in ("authorization", "cookie", "set-cookie", "x-api-key"):
                val = "[REDACTED_HEADER]"
            lines.append(f"{name}: {val}")
    return "\n".join(lines)


def _extract_request_body(req: dict[str, Any]) -> str:
    post = req.get("postData") or {}
    if not isinstance(post, dict):
        return ""
    text = post.get("text")
    if isinstance(text, str) and text:
        return text
    params = post.get("params")
    if isinstance(params, list) and params:
        pairs = [(str(p.get("name", "")), str(p.get("value", ""))) for p in params if p.get("name")]
        return urlencode(pairs)
    return ""


def _extract_response_body(resp: dict[str, Any]) -> str:
    content = resp.get("content") or {}
    if not isinstance(content, dict):
        return ""
    text = content.get("text", "")
    if not isinstance(text, str):
        return ""
    if content.get("encoding") == "base64":
        try:
            raw = base64.b64decode(text)
            return raw.decode("utf-8", errors="replace")
        except Exception:
            return ""
    return text


def import_har(
    session: Session,
    project_id: int,
    har_doc: dict[str, Any],
    max_entries: int = MAX_HAR_IMPORT_ENTRIES,
) -> dict[str, Any]:
    """Import a HAR 1.2 JSON object into the project's traffic/surface store."""
    log = har_doc.get("log") if isinstance(har_doc, dict) else None
    if not isinstance(log, dict):
        raise ValueError("Invalid HAR document: missing 'log' object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR document: 'log.entries' must be a list")

    imported = 0
    skipped_oob = 0
    errors: list[str] = []
    exchange_ids: list[int] = []

    for idx, entry in enumerate(entries[:max_entries]):
        if not isinstance(entry, dict):
            errors.append(f"entry {idx}: not an object")
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        raw_url = str(req.get("url") or "").strip()
        if not raw_url:
            errors.append(f"entry {idx}: missing request.url")
            continue

        norm_url = normalize_url(raw_url)
        decision, _rule = evaluate_scope(session, project_id, norm_url)
        if decision != "allowed":
            skipped_oob += 1
            continue

        method = str(req.get("method") or "GET").upper()
        parsed = urlparse(norm_url)
        host = parsed.hostname or ""
        if not host:
            errors.append(f"entry {idx}: invalid URL host")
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
                existing_p = session.exec(
                    select(Parameter).where(
                        Parameter.endpoint_id == ep.id,
                        Parameter.name == pname,
                        Parameter.location == "query",
                    )
                ).first()
                if not existing_p:
                    session.add(Parameter(endpoint_id=ep.id, name=pname, location="query"))

        req_headers = _format_headers(req.get("headers"))
        req_body, _ = redact_text(_extract_request_body(req)[:MAX_BODY_CHARS])
        req_blob = f"{method} {norm_url}\n{req_headers}\n\n{req_body}".strip()[:MAX_BODY_CHARS]

        resp_headers = _format_headers(resp.get("headers"))
        resp_body, _ = redact_text(_extract_response_body(resp)[:MAX_BODY_CHARS])
        status_code = int(resp.get("status") or 0)
        resp_blob = f"HTTP {status_code}\n{resp_headers}\n\n{resp_body}".strip()[:MAX_BODY_CHARS]

        exch = Exchange(
            endpoint_id=ep.id,
            request_ref=req_blob,
            response_ref=resp_blob,
            source="har",
            status_code=status_code,
        )
        session.add(exch)
        session.commit()
        session.refresh(exch)
        exchange_ids.append(exch.id)
        imported += 1

    return {
        "imported": imported,
        "skipped_out_of_scope": skipped_oob,
        "truncated": len(entries) > max_entries,
        "errors": errors[:50],
        "exchange_ids": exchange_ids,
    }


def _parse_stored_request(request_ref: str, fallback_method: str, fallback_url: str) -> tuple[str, str, dict[str, str], str]:
    """Parse Exchange.request_ref into (method, url, headers, body)."""
    if not request_ref:
        return fallback_method, fallback_url, {}, ""
    head_part, _, body_part = request_ref.partition("\n\n")
    lines = head_part.splitlines()
    method = fallback_method
    url = fallback_url
    headers: dict[str, str] = {}
    if lines:
        first = lines[0].strip().split(" ", 2)
        if len(first) >= 2 and first[1].startswith(("http://", "https://", "/")):
            method = first[0].upper()
            if first[1].startswith(("http://", "https://")):
                url = first[1]
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                k, v = k.strip(), v.strip()
                if k and v != "[REDACTED_HEADER]":
                    headers[k] = v
    return method, url, headers, body_part


def export_har(
    session: Session,
    project_id: int,
    limit: int = MAX_HAR_EXPORT_ENTRIES,
    method: str = "",
    status_code: int = 0,
    q: str = "",
) -> dict[str, Any]:
    """Export project Exchanges as a standard HAR 1.2 JSON dictionary."""
    rows = session.exec(
        select(Exchange, Endpoint, Asset)
        .join(Endpoint, Exchange.endpoint_id == Endpoint.id)
        .join(Asset, Endpoint.asset_id == Asset.id)
        .where(Asset.project_id == project_id)
        .order_by(Exchange.id.desc())
    ).all()

    method_f = method.strip().upper()
    q_f = q.strip().lower()
    entries: list[dict[str, Any]] = []

    for exch, ep, asset in rows:
        if method_f and ep.method.upper() != method_f:
            continue
        if status_code and exch.status_code != status_code:
            continue
        fallback_url = f"{asset.scheme}://{asset.host}" + (f":{asset.port}" if asset.port else "") + (ep.raw_path_example or ep.path_template)
        if q_f:
            hay = f"{fallback_url} {exch.request_ref} {exch.response_ref}".lower()
            if q_f not in hay:
                continue

        req_method, req_url, req_headers, req_body = _parse_stored_request(
            exch.request_ref, ep.method, fallback_url
        )
        har_headers = [{"name": k, "value": v} for k, v in req_headers.items()]
        parsed = urlparse(req_url)
        qs_list = [
            {"name": k, "value": v}
            for k, vals in parse_qs(parsed.query, keep_blank_values=True).items()
            for v in vals
        ]

        entry: dict[str, Any] = {
            "startedDateTime": exch.created_at.astimezone(timezone.utc).isoformat() if exch.created_at else datetime.now(timezone.utc).isoformat(),
            "time": 0,
            "request": {
                "method": req_method,
                "url": req_url,
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": har_headers,
                "queryString": qs_list,
                "headersSize": -1,
                "bodySize": len(req_body.encode("utf-8")) if req_body else 0,
            },
            "response": {
                "status": exch.status_code,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": [],
                "content": {
                    "size": len((exch.response_ref or "").encode("utf-8")),
                    "mimeType": "text/plain",
                    "text": exch.response_ref or "",
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": len((exch.response_ref or "").encode("utf-8")),
            },
            "cache": {},
            "timings": {"send": -1, "wait": -1, "receive": -1},
            "_hackbotExchangeId": exch.id,
            "_source": exch.source,
        }
        if req_body:
            entry["request"]["postData"] = {"mimeType": "text/plain", "text": req_body}

        entries.append(entry)
        if len(entries) >= limit:
            break

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "HackBot", "version": "0.1.0"},
            "entries": entries,
        }
    }
