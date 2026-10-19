"""Asset intelligence: priority suggestion, param extraction, attention engine.

Priority answers "what must we not ignore": auth/session flows and admin or
state-changing object endpoints rank critical/high; static assets rank low.
Operators can override per endpoint (stored); empty priority means "auto".

The attention list is the anti-forget mechanism: deterministic, ranked,
capped — uncovered critical endpoints first, then untested params,
interesting ports, then stalled hypotheses. Served to the dashboard AND to
the LLM through get_project_context (no new MCP tool needed).
"""
from __future__ import annotations

from urllib.parse import parse_qsl, urlparse

PRIORITIES = ("critical", "high", "normal", "low")

_STATIC_EXTS = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                ".woff", ".woff2", ".ttf", ".map", ".txt")


def suggest_priority(method: str, path: str, params: list[str] | None = None) -> str:
    """Deterministic priority for an endpoint (auto default at ingest)."""
    pl = (path or "").lower()
    m = (method or "").upper()
    prm = [p.lower() for p in (params or [])]

    if pl.endswith(_STATIC_EXTS):
        return "low"
    # auth / session / identity flows — compromise = account takeover
    if any(k in pl for k in ("login", "signin", "auth", "session", "token",
                             "password", "reset", "register", "oauth", "whoami")):
        return "critical"
    if any(k in prm for k in ("password", "token", "session", "otp")):
        return "critical"
    # admin surfaces and state-changing object access
    if any(k in pl for k in ("admin", "console", "debug", "manage")):
        return "high"
    if m in ("PUT", "DELETE", "PATCH"):
        return "high"
    if m == "POST" and any(k in pl for k in ("transfer", "order", "basket", "payment",
                                             "user", "account", "profile", "email")):
        return "high"
    # id-bearing or parameterized API reads
    if "{" in pl or any(k in pl for k in ("api", "rest", "order", "basket", "user", "item")):
        return "high" if prm else "normal"
    if prm or "?" in (path or ""):
        return "high" if any(k in pl for k in ("search", "query", "filter", "sort", "q")) else "normal"
    return "normal"


def effective_priority(stored: str, method: str, path: str, params: list[str] | None = None) -> str:
    """Operator override wins; empty stored means auto-suggest."""
    if stored in PRIORITIES:
        return stored
    return suggest_priority(method, path, params)


def extract_query_params(url: str) -> list[tuple[str, str]]:
    """[(name, location)] for a URL's query string. Location is always query."""
    try:
        qs = urlparse(url).query
    except Exception:
        return []
    names: list[tuple[str, str]] = []
    seen: set[str] = set()
    for k, _ in parse_qsl(qs, keep_blank_values=True):
        if k and k not in seen:
            seen.add(k)
            names.append((k[:120], "query"))
    return names


def default_port(scheme: str) -> int:
    return 443 if (scheme or "").lower() == "https" else 80


def display_host(host: str, port: int, scheme: str) -> str:
    """host:port unless the port is the scheme default."""
    if not port or port == default_port(scheme):
        return host
    return f"{host}:{port}"


INTERESTING_PORTS = {21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 5900,
                     6379, 8080, 8443, 8888, 9200, 27017}


def attention_list(s, project_id: int, limit: int = 15) -> list[dict]:
    """Ranked anti-forget list. Deterministic; highest risk-gap first."""
    from sqlmodel import select

    from backend.app.db.models import Asset, Endpoint, Evidence, Hypothesis, Parameter, Test

    assets = s.exec(select(Asset).where(Asset.project_id == project_id)).all()
    aids = [a.id for a in assets]
    amap = {a.id: a for a in assets}
    eps: list = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
    hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == project_id)).all()
    hyp_eps = {h.endpoint_id for h in hyps if h.endpoint_id}
    tests = s.exec(select(Test).where(Test.project_id == project_id)).all() if aids else []
    tested_eps = {t.endpoint_id for t in tests if t.endpoint_id}

    items: list[dict] = []
    for ep in eps:
        params = [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == ep.id)).all()]
        pri = effective_priority(ep.priority or "", ep.method, ep.path_template, params)
        asset = amap.get(ep.asset_id)
        where = f"{display_host(asset.host, asset.port or 0, asset.scheme)} {ep.method} {ep.path_template}" if asset else f"{ep.method} {ep.path_template}"
        if ep.id not in hyp_eps and pri in ("critical", "high"):
            items.append({"kind": "uncovered_endpoint", "priority": pri,
                          "title": f"Untested {pri} endpoint: {ep.method} {ep.path_template}",
                          "detail": f"{where} has no hypothesis yet. Suggest a playbook via test-plan.",
                          "endpoint_id": ep.id, "rank": 0 if pri == "critical" else 1})
        elif ep.id not in tested_eps and params and pri in ("critical", "high"):
            items.append({"kind": "untested_params", "priority": pri,
                          "title": f"Untested params on {ep.method} {ep.path_template}: {', '.join(params[:4])}",
                          "detail": f"{where} carries parameters with no recorded tests.",
                          "endpoint_id": ep.id, "rank": 2})
    for a in assets:
        port = a.port or 0
        if port and port not in (80, 443) and port in INTERESTING_PORTS:
            items.append({"kind": "interesting_port", "priority": "high",
                          "title": f"Interesting port open: {display_host(a.host, port, a.scheme)}",
                          "detail": f"Port {port} on {a.host} is uncommon for web — verify what serves it.",
                          "asset_id": a.id, "rank": 1})
    for h in hyps:
        if h.status in ("testing", "needs-evidence"):
            evs = s.exec(select(Evidence).where(Evidence.hypothesis_id == h.id)).all()
            if not [e for e in evs if e.supports]:
                items.append({"kind": "stalled_hypothesis", "priority": "normal",
                              "title": f"Hypothesis #{h.id} '{h.title[:60]}' has no supporting evidence",
                              "detail": "In progress but nothing attached — attach evidence or mark inconclusive.",
                              "hypothesis_id": h.id, "rank": 3})
    rank_order = {"critical": 0, "high": 1, "normal": 2, "low": 3}
    items.sort(key=lambda i: (i["rank"], rank_order.get(i["priority"], 9), i["title"]))
    return items[:limit]


def coverage(s, project_id: int) -> dict:
    """Inventory rollup for context payloads and UI badges."""
    from sqlmodel import select

    from backend.app.db.models import Asset, Endpoint, Hypothesis, Parameter

    assets = s.exec(select(Asset).where(Asset.project_id == project_id)).all()
    aids = [a.id for a in assets]
    eps: list = s.exec(select(Endpoint).where(Endpoint.asset_id.in_(aids))).all() if aids else []
    hyps = s.exec(select(Hypothesis).where(Hypothesis.project_id == project_id)).all()
    hyp_eps = {h.endpoint_id for h in hyps if h.endpoint_id}
    by_pri: dict[str, int] = {p: 0 for p in PRIORITIES}
    uncovered_critical = 0
    param_count = 0
    for ep in eps:
        params = [p.name for p in s.exec(select(Parameter).where(Parameter.endpoint_id == ep.id)).all()]
        param_count += len(params)
        pri = effective_priority(ep.priority or "", ep.method, ep.path_template, params)
        by_pri[pri] = by_pri.get(pri, 0) + 1
        if ep.id not in hyp_eps and pri == "critical":
            uncovered_critical += 1
    ports = sorted({(a.port or default_port(a.scheme)) for a in assets})
    return {"assets": len(assets), "endpoints": len(eps), "params": param_count,
            "with_hypothesis": len(hyp_eps), "by_priority": by_pri,
            "uncovered_critical": uncovered_critical, "ports": ports}
