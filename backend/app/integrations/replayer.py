"""Safe Rate-Limited HTTP Replayer for AegisAI.
Enforces backend scope checks, hop-by-hop redirect verification, credential redaction,
and audit logging before sending probes to the wire.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
from sqlmodel import Session, select

from backend.app.audit.service import log as audit_log
from backend.app.db.models import Asset, Endpoint, Exchange, ScopeRule
from backend.app.db.session import get_db_session
from backend.app.evidence.redaction import redact_text
from backend.app.scope.engine import evaluate_scope, normalize_path_template, normalize_url, validate_redirect_chain


async def safe_replay_request(
    project_id: int,
    url: str,
    method: str = "GET",
    headers: Optional[dict[str, str]] = None,
    body: str = "",
    timeout: float = 5.0,
    role: str = ""
) -> dict[str, Any]:
    """Execute a single HTTP request with strict scope checks, rate limiting, and audit logging."""
    from backend.app.integrations.rate_limiter import rate_limiter

    from backend.app.db.models import ProjectSettings, TrafficRewriteRule
    from backend.app.integrations.rewrite import apply_rewrite_rules

    norm_url = normalize_url(url)
    target_host = urlparse(norm_url).hostname or ""

    noise_profile = "balanced"
    rewrite_rules = []
    with get_db_session() as s:
        ps = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == project_id)).first()
        if ps and getattr(ps, "noise_profile", ""):
            noise_profile = ps.noise_profile
        rewrite_rules = s.exec(
            select(TrafficRewriteRule).where(
                TrafficRewriteRule.project_id == project_id,
                TrafficRewriteRule.enabled == True,  # noqa: E712
            )
        ).all()

    if rewrite_rules:
        norm_url, headers, body, _applied_rw = apply_rewrite_rules(
            rewrite_rules, norm_url, method, headers=headers, body=body
        )
        target_host = urlparse(norm_url).hostname or target_host

    # 0. Rate limit — wait for available slot under noise profile
    wait_time = await rate_limiter.acquire(project_id, host=target_host, profile_name=noise_profile)
    method_upper = method.upper()

    # 1. Authoritative Backend Scope Choke Point
    with get_db_session() as s:
        decision, rule = evaluate_scope(s, project_id, norm_url)
        if decision != "allowed":
            audit_log(s, project_id=project_id, actor="replayer", action="replay.blocked",
                      target=norm_url, result="blocked", detail=rule)
            return {
                "allowed": False,
                "decision": decision,
                "rule": rule,
                "error": f"Target URL {norm_url} is out-of-scope (blocked by rule: {rule})",
            }

    # 1b. DNS + egress gate: resolve now, re-resolve right before send (TOCTOU),
    # and refuse metadata/link-local exfiltration targets even if scope-matched.
    from backend.app.safety import egress as EG
    from backend.app.scope import dns as DNS

    host = urlparse(norm_url).hostname or ""
    try:
        dns_before = DNS.resolve_host(host) if host else []
        dns_err = ""
    except ValueError as ex:
        dns_before, dns_err = [], str(ex)
    if dns_err and host not in ("localhost", "127.0.0.1", "::1"):
        with get_db_session() as s:
            audit_log(s, project_id=project_id, actor="replayer", action="replay.blocked",
                      target=norm_url, result="blocked", detail=dns_err)
        return {"allowed": False, "decision": "blocked", "rule": dns_err,
                "error": f"DNS gate: {dns_err}"}
    with get_db_session() as s:
        lab_rules = [r.pattern for r in s.exec(
            select(ScopeRule).where(ScopeRule.project_id == project_id,
                                    ScopeRule.rule_type == "allow")).all()]
    allow_loopback = any("localhost" in p or "127.0.0.1" in p for p in lab_rules)
    eg_ok, eg_reason = EG.check_egress(norm_url, allow_loopback=allow_loopback)
    if not eg_ok:
        with get_db_session() as s:
            audit_log(s, project_id=project_id, actor="replayer", action="replay.blocked",
                      target=norm_url, result="blocked", detail=eg_reason)
        return {"allowed": False, "decision": "blocked", "rule": eg_reason,
                "error": f"Egress gate: {eg_reason}"}

    # 2. Redact sensitive headers
    clean_headers = dict(headers or {})
    for h in list(clean_headers.keys()):
        if h.lower() in ("authorization", "cookie", "x-api-key"):
            clean_headers[h] = "[REDACTED_HEADER]"

    clean_body, _ = redact_text(body)

    # 3. Send HTTP request
    t0 = datetime.now(timezone.utc)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            # TOCTOU recheck: DNS immediately before send; a flip aborts the shot.
            try:
                dns_after = DNS.resolve_host(host) if host else []
                if host not in ("localhost", "127.0.0.1", "::1") and DNS.dns_flipped(dns_before, dns_after):
                    with get_db_session() as s:
                        audit_log(s, project_id=project_id, actor="replayer",
                                  action="replay.blocked", target=norm_url,
                                  result="blocked", detail="dns-flip-between-check-and-send")
                    return {"allowed": False, "decision": "blocked",
                            "rule": "dns-flip-between-check-and-send",
                            "error": "DNS answer changed between scope check and send — aborted"}
            except ValueError as ex:
                if host not in ("localhost", "127.0.0.1", "::1"):
                    return {"allowed": False, "decision": "blocked",
                            "rule": f"dns-resend-failure:{ex}",
                            "error": f"DNS recheck failed: {ex}"}
            resp = await client.request(
                method=method_upper,
                url=norm_url,
                headers=headers,  # Send actual headers to target
                content=body if body else None,
            )
            latency_ms = int((datetime.now(timezone.utc) - t0).total_seconds() * 1000)
            rate_limiter.record_status(target_host, resp.status_code, profile_name=noise_profile)

            # Check redirect destination if 3xx
            if resp.is_redirect and "location" in resp.headers:
                loc = resp.headers["location"]
                with get_db_session() as s:
                    redir_ok, redir_rule = validate_redirect_chain(s, project_id, [norm_url, loc])
                    if not redir_ok:
                        audit_log(s, project_id=project_id, actor="replayer", action="redirect.blocked",
                                  target=loc, result="blocked", detail=redir_rule)

            resp_text = resp.text
            clean_resp_text, _ = redact_text(resp_text)
            # Untrusted-data tagging: responses come from hostile servers.
            from backend.app.safety import untrusted as UNT
            injection_flags = UNT.scan_for_instructions(clean_resp_text[:6000])

            # 4. Save observation & endpoint to DB
            with get_db_session() as s:
                u_parsed = urlparse(norm_url)
                host = u_parsed.hostname or "localhost"
                asset = s.exec(select(Asset).where(Asset.project_id == project_id, Asset.host == host)).first()
                if not asset:
                    asset = Asset(project_id=project_id, host=host, scheme=u_parsed.scheme or "http", scope_status="in-scope")
                    s.add(asset)
                    s.commit()
                    s.refresh(asset)

                tpl = normalize_path_template(u_parsed.path or "/")
                ep = s.exec(select(Endpoint).where(
                    Endpoint.asset_id == asset.id,
                    Endpoint.method == method_upper,
                    Endpoint.path_template == tpl
                )).first()
                if not ep:
                    ep = Endpoint(asset_id=asset.id, method=method_upper, path_template=tpl, raw_path_example=u_parsed.path)
                    s.add(ep)
                    s.commit()
                    s.refresh(ep)

                exch = Exchange(
                    endpoint_id=ep.id,
                    request_ref=f"{method_upper} {norm_url}\n{clean_body}"[:2000],
                    response_ref=clean_resp_text[:2000],
                    source="replayer",
                    status_code=resp.status_code,
                )
                s.add(exch)
                s.commit()
                s.refresh(exch)

                audit_log(s, project_id=project_id, actor="replayer", action="replay.execute",
                          target=f"{method_upper} {norm_url} -> {resp.status_code}", result="allowed")

            return {
                "allowed": True,
                "exchange_id": exch.id,
                "status_code": resp.status_code,
                "latency_ms": latency_ms,
                "rate_limited_ms": int(wait_time * 1000),
                "headers": dict(resp.headers),
                "response_body": clean_resp_text[:4000],
                "endpoint_id": ep.id,
                "untrusted": True,
                "injection_flags": injection_flags,
            }

    except Exception as ex:
        latency_ms = int((datetime.now(timezone.utc) - t0).total_seconds() * 1000)
        with get_db_session() as s:
            audit_log(s, project_id=project_id, actor="replayer", action="replay.error",
                      target=norm_url, result="error", detail=str(ex))
        return {
            "allowed": True,
            "status_code": 0,
            "latency_ms": latency_ms,
            "error": str(ex),
            "response_body": "",
        }
