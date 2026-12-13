"""Out-of-band (OOB) interaction service for blind vulnerability classes.

Blind SSRF/XXE/RCE/SQLi are **not** evidence until a token issued here receives
a real callback. Tokens are durable (SQLite/Postgres) so a callback delivered
after a process restart still lands, and the public callback URL is exposed
through `HACKBOT_OOB_BASE` (e.g. ``https://oob.example.com`` or a collaborator
domain) with a localhost fallback for lab use.

Public surface:
    issue_token(project_id, hypothesis_id=0, ttl_s=3600, note="")
    register_callback(token, data)
    check(token)
    wait_for_callback(token, timeout_s)
    callback_url(token)
    callback_host(token)
"""
from __future__ import annotations

import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from sqlmodel import select

from backend.app.db.models import OOBToken
from backend.app.db.session import get_db_session

# In-process mirror keeps the API responsive when a caller already holds the
# token and avoids a DB round-trip for every poll in a tight probe loop.
_CACHE: dict[str, dict[str, Any]] = {}

DEFAULT_TTL_S = 3600


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _base() -> str:
    return (os.environ.get("HACKBOT_OOB_BASE") or "").strip().rstrip("/")


def callback_url(token: str) -> str:
    base = _base()
    if base:
        if "://" not in base:
            base = f"https://{base}"
        return f"{base}/oob/callback/{token}"
    return f"http://127.0.0.1:8000/oob/callback/{token}"


def callback_host(token: str) -> str:
    """A DNS-shaped callback host when a public base domain is configured."""
    base = _base()
    if not base:
        return ""
    host = urlparse(base if "://" in base else f"https://{base}").hostname or ""
    return f"{token}.{host}" if host else ""


def issue_token(
    project_id: int,
    hypothesis_id: int = 0,
    ttl_s: int = DEFAULT_TTL_S,
    note: str = "",
) -> dict[str, Any]:
    token = f"hb-{uuid.uuid4().hex[:16]}"
    expires = _now() + timedelta(seconds=max(60, int(ttl_s)))
    rec = {
        "token": token,
        "project_id": project_id,
        "hypothesis_id": hypothesis_id or None,
        "note": note,
        "expires_at": expires,
        "confirmed": False,
        "callbacks": [],
    }
    _CACHE[token] = rec
    try:
        with get_db_session() as s:
            row = OOBToken(
                token=token,
                project_id=project_id,
                hypothesis_id=hypothesis_id or None,
                note=note,
                expires_at=expires,
            )
            s.add(row)
            s.commit()
    except Exception:
        # The cache still supports in-process lab use; a DB failure must not
        # turn a blind-class test into a hard error.
        pass
    return {
        "token": token,
        "ttl_s": max(60, int(ttl_s)),
        "url": callback_url(token),
        "host": callback_host(token),
        "expires_at": expires.isoformat(),
    }


def register_callback(token: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    data = data or {}
    clean = {str(k)[:80]: str(v)[:500] for k, v in data.items()}
    clean["received_at"] = _now().isoformat()
    cached = _CACHE.get(token)
    if cached is not None:
        cached.setdefault("callbacks", []).append(clean)
        cached["confirmed"] = True
    try:
        with get_db_session() as s:
            row = s.exec(select(OOBToken).where(OOBToken.token == token)).first()
            if not row:
                return {"ok": False, "error": "unknown-token"} if cached is None else {
                    "ok": True, "callbacks": len(cached.get("callbacks", [])), "cached": True,
                }
            if row.expires_at and row.expires_at.replace(tzinfo=timezone.utc) < _now():
                return {"ok": False, "error": "token-expired"}
            import json

            try:
                existing = json.loads(row.callbacks_json or "[]")
                if not isinstance(existing, list):
                    existing = []
            except Exception:
                existing = []
            existing.append(clean)
            row.callbacks_json = json.dumps(existing[-50:])
            row.confirmed = True
            s.add(row)
            s.commit()
            return {"ok": True, "callbacks": len(existing), "confirmed": True}
    except Exception as ex:
        if cached is not None:
            return {"ok": True, "callbacks": len(cached.get("callbacks", [])), "cached": True}
        return {"ok": False, "error": f"oob-store-error:{type(ex).__name__}"}


def _load(token: str) -> dict[str, Any]:
    cached = _CACHE.get(token)
    callbacks: list[dict[str, Any]] = list(cached.get("callbacks", [])) if cached else []
    confirmed = bool(cached and cached.get("confirmed"))
    expires = cached.get("expires_at") if cached else None
    try:
        with get_db_session() as s:
            row = s.exec(select(OOBToken).where(OOBToken.token == token)).first()
            if row:
                import json

                try:
                    stored = json.loads(row.callbacks_json or "[]")
                    if isinstance(stored, list):
                        # Prefer the durable list; merge any cache-only callbacks.
                        seen = {str(c.get("received_at")) for c in stored if isinstance(c, dict)}
                        callbacks = stored + [c for c in callbacks if str(c.get("received_at")) not in seen]
                except Exception:
                    pass
                confirmed = confirmed or bool(row.confirmed)
                expires = expires or row.expires_at
    except Exception:
        pass
    return {"token": token, "callbacks": callbacks, "confirmed": confirmed, "expires_at": expires}


def check(token: str) -> dict[str, Any]:
    rec = _load(token)
    n = len(rec["callbacks"])
    expired = False
    exp = rec.get("expires_at")
    if isinstance(exp, datetime):
        expired = exp.replace(tzinfo=timezone.utc) < _now()
    return {
        "token": token,
        "confirmed": bool(n > 0 and not expired),
        "callbacks": n,
        "records": rec["callbacks"][-10:],
        "reason": "callback-observed" if n else "no-callback-yet",
        "expired": expired,
    }


def wait_for_callback(token: str, timeout_s: float = 5.0, interval_s: float = 0.5) -> dict[str, Any]:
    """Block (async callers should wrap in a thread) until a callback or timeout."""
    deadline = time.time() + max(0.0, float(timeout_s))
    while True:
        res = check(token)
        if res["confirmed"] or time.time() >= deadline:
            return res
        time.sleep(max(0.1, float(interval_s)))
