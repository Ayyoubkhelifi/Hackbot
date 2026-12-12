"""Proof-of-Exploit (POE) Verbatim Quote Verification & Retest helpers.

Inspired by ARTEX's evidence verification:
- Verifies that verbatim quotes claimed for a finding actually appear in the
  bound HTTP exchange (after decoding gzip/deflate/base64 payloads if needed).
- Computes a structured `poe_level`: none | weak | strong | verified.
- Provides response comparison for automated finding retesting.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import zlib
from typing import Any


def decode_body_for_quote_check(raw: str) -> str:
    """Best-effort decode of compressed/base64 HTTP body text for quote matching."""
    if not raw:
        return ""
    text = raw
    # If base64-encoded gzip/zlib was stored, try decoding safely
    stripped = raw.strip()
    if len(stripped) >= 16 and len(stripped) % 4 == 0 and all(c.isalnum() or c in "+/=\r\n" for c in stripped[:64]):
        try:
            decoded_bytes = base64.b64decode(stripped, validate=True)
            if decoded_bytes[:2] == b"\x1f\x8b":
                return gzip.decompress(decoded_bytes).decode("utf-8", errors="replace")
            try:
                return zlib.decompress(decoded_bytes).decode("utf-8", errors="replace")
            except Exception:
                pass
            decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
            if decoded_str and sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded_str) / max(len(decoded_str), 1) > 0.85:
                text = text + "\n" + decoded_str
        except Exception:
            pass
    return text


def verify_verbatim_quotes(
    quotes: list[str],
    exchange_request: str = "",
    exchange_response: str = "",
) -> dict[str, Any]:
    """Verify each non-empty quote appears verbatim in the bound exchange."""
    cleaned = [q for q in (quotes or []) if isinstance(q, str) and q.strip()]
    if not cleaned:
        return {
            "all_matched": False,
            "matched": [],
            "missing": [],
            "poe_level": "weak" if (exchange_request or exchange_response) else "none",
        }

    haystack = "\n".join([
        decode_body_for_quote_check(exchange_request),
        decode_body_for_quote_check(exchange_response),
    ])
    matched: list[str] = []
    missing: list[str] = []
    for q in cleaned:
        if q in haystack:
            matched.append(q)
        else:
            missing.append(q)

    has_exchange = bool(exchange_request or exchange_response)
    if has_exchange and not missing and matched:
        poe_level = "verified"
    elif has_exchange and matched:
        poe_level = "strong"
    elif has_exchange:
        poe_level = "weak"
    else:
        poe_level = "none"

    return {
        "all_matched": bool(matched and not missing),
        "matched": matched,
        "missing": missing,
        "poe_level": poe_level,
    }


def evaluate_retest_outcome(
    original_status: int,
    original_body: str,
    retest_status: int,
    retest_body: str,
    quotes: list[str] | None = None,
) -> dict[str, Any]:
    """Compare original finding exchange with a fresh retest response."""
    if retest_status <= 0:
        return {
            "retest_status": "cannot_confirm",
            "reason": "retest request did not produce a valid HTTP response",
        }

    quote_list = [q for q in (quotes or []) if q and q.strip()]
    if quote_list:
        qres = verify_verbatim_quotes(quote_list, exchange_response=retest_body)
        if qres["all_matched"]:
            return {
                "retest_status": "still_reproducible",
                "reason": f"all {len(quote_list)} verbatim evidence quote(s) still present (HTTP {retest_status})",
                "matched_quotes": qres["matched"],
            }
        if retest_status in (401, 403, 404, 410) and original_status != retest_status:
            return {
                "retest_status": "fixed",
                "reason": f"status changed from {original_status} to {retest_status} and evidence quotes no longer match",
                "missing_quotes": qres["missing"],
            }
        return {
            "retest_status": "fixed" if not qres["matched"] else "cannot_confirm",
            "reason": "evidence quotes missing in retest response" if not qres["matched"] else "partial quote match",
            "matched_quotes": qres["matched"],
            "missing_quotes": qres["missing"],
        }

    if original_status == retest_status:
        # Compare normalized body overlap
        orig_set = set((original_body or "").split())
        new_set = set((retest_body or "").split())
        if not orig_set and not new_set:
            return {"retest_status": "still_reproducible", "reason": f"identical HTTP {retest_status} empty response"}
        overlap = len(orig_set & new_set) / max(len(orig_set | new_set), 1)
        if overlap >= 0.7:
            return {"retest_status": "still_reproducible", "reason": f"HTTP {retest_status} with {overlap:.0%} body similarity"}
        return {"retest_status": "cannot_confirm", "reason": f"same HTTP {retest_status} but body similarity dropped to {overlap:.0%}"}

    if retest_status in (401, 403, 404, 410) and 200 <= original_status < 400:
        return {"retest_status": "fixed", "reason": f"access/resource now returns HTTP {retest_status} (was {original_status})"}

    return {"retest_status": "cannot_confirm", "reason": f"status changed {original_status} -> {retest_status}"}


def create_traffic_snapshot(
    session: Any,
    project_id: int,
    exchange: Any,
    url: str,
    method: str,
) -> Any:
    """Create an immutable SHA-256-hashed TrafficSnapshot from an Exchange."""
    from backend.app.db.models import TrafficSnapshot

    req_text = getattr(exchange, "request_ref", "") or ""
    resp_text = getattr(exchange, "response_ref", "") or ""
    req_bytes = req_text.encode("utf-8")
    resp_bytes = resp_text.encode("utf-8")
    snap = TrafficSnapshot(
        project_id=project_id,
        source_exchange_id=getattr(exchange, "id", None),
        url=url,
        method=(method or "GET").upper(),
        status_code=int(getattr(exchange, "status_code", 0) or 0),
        req_head=req_text[:2000],
        resp_head=resp_text[:2000],
        req_hash=hashlib.sha256(req_bytes).hexdigest(),
        resp_hash=hashlib.sha256(resp_bytes).hexdigest(),
        req_len=len(req_bytes),
        resp_len=len(resp_bytes),
    )
    session.add(snap)
    session.commit()
    session.refresh(snap)
    return snap


def bind_snapshot_to_hypothesis(
    session: Any,
    hypothesis_id: int,
    snapshot_id: int,
    role: str = "supporting",
    note: str = "",
) -> Any:
    """Bind an immutable TrafficSnapshot to a Hypothesis/Finding."""
    from backend.app.db.models import FindingTrafficBinding

    binding = FindingTrafficBinding(
        hypothesis_id=hypothesis_id,
        snapshot_id=snapshot_id,
        role=role,
        note=note,
    )
    session.add(binding)
    session.commit()
    session.refresh(binding)
    return binding


def verify_snapshot_integrity(snapshot: Any, exchange: Any) -> bool:
    """Verify an Exchange still matches its immutable TrafficSnapshot SHA-256 hashes."""
    req_hash = hashlib.sha256((getattr(exchange, "request_ref", "") or "").encode("utf-8")).hexdigest()
    resp_hash = hashlib.sha256((getattr(exchange, "response_ref", "") or "").encode("utf-8")).hexdigest()
    return req_hash == snapshot.req_hash and resp_hash == snapshot.resp_hash
