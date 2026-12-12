"""Relationship-aware recon findings for the Surface UI.

A completed recon run already leaves durable artifacts on disk and imports
hosts/endpoints into the attack-surface tables.  This module stitches those
two sources together so the dashboard can answer the questions an operator
actually asks:

    which subdomains were found?
    which of them are live?
    what URLs / endpoints / files belong to each subdomain?
    which findings came from ffuf or nuclei?

The API shape is intentionally flat + explicitly linked by ``host`` so the
frontend can render a map, a rail, or a table from the same payload.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sqlmodel import Session, select

from backend.app.db.models import Asset, Endpoint, Parameter, Project
from backend.app.recon import store as recon_store

# Files that usually deserve a closer look during recon.
SENSITIVE_EXTS = {
    "json", "xml", "env", "bak", "backup", "zip", "tar", "gz", "tgz", "log",
    "sql", "db", "sqlite", "conf", "config", "ini", "yml", "yaml", "toml",
    "pem", "key", "crt", "cer", "p12", "pfx", "htpasswd", "git", "svn",
    "swp", "old", "orig", "save", "dump", "csv", "xls", "xlsx", "pdf", "doc",
    "docx", "ppt", "pptx", "txt", "map",
}
# Assets that are almost always page plumbing, not interesting files.
STATIC_EXTS = {
    "js", "mjs", "css", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico",
    "woff", "woff2", "ttf", "eot", "otf", "mp4", "webm", "mp3", "wav",
}
PAGE_EXTS = {"html", "htm", "php", "asp", "aspx", "jsp", "jspx", "do", "action"}
MAX_FILE_LINES = 50_000
MAX_LIST = 50_000


def _read_lines(path: Path | None, cap: int = MAX_FILE_LINES) -> list[str]:
    if path is None or not path.is_file():
        return []
    out: list[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= cap:
                    break
                line = line.strip()
                if line:
                    out.append(line)
    except OSError:
        return []
    return out


def _run_dir(outdir: str) -> Path | None:
    if not outdir:
        return None
    p = Path(outdir)
    if not p.is_absolute():
        p = Path.cwd() / p
    try:
        return p.resolve()
    except OSError:
        return None


def _run_dict(s: Session, pid: int, run_id: str) -> dict[str, Any] | None:
    row = recon_store.get_run(s, run_id)
    if row and row.project_id == pid:
        return recon_store.to_dict(row)
    # A run that is still executing only lives in the in-process RUNS map for
    # its early moments; the DB row is created immediately, but this keeps the
    # snapshot useful even if that write is briefly behind.
    try:
        from backend.app.recon.pipeline import RUNS

        live = RUNS.get(run_id)
        if live and live.get("project_id") == pid:
            return live
    except Exception:
        pass
    return None


def latest_run(s: Session, pid: int) -> dict[str, Any] | None:
    rows = recon_store.list_runs(s, pid, limit=1)
    if not rows:
        return None
    return recon_store.to_dict(rows[0])


def _parse_jsonl(lines: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in lines:
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _normalize_host(value: str) -> str:
    """Reduce ``host[:port]`` / wildcard / URL values to a hostname key."""
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    parsed = raw if "://" in raw else f"//{raw}"
    try:
        host = urlparse(parsed).hostname
    except ValueError:
        host = ""
    if host:
        return host
    return re.sub(r":\d+$", "", raw)


def _classify(url: str) -> tuple[str, str]:
    """Return (kind, extension) for a URL."""
    try:
        p = urlparse(url)
    except ValueError:
        return "other", ""
    path = (p.path or "/").lower()
    filename = path.rsplit("/", 1)[-1]
    ext = Path(filename).suffix.lower().lstrip(".")
    if not ext and filename.startswith(".") and len(filename) > 1:
        ext = filename[1:]
    if filename.startswith(".env"):
        ext = "env"
    low = path.rstrip("/")
    if ext in SENSITIVE_EXTS:
        return "file", ext
    if "admin" in low or "dashboard" in low or "manage" in low:
        return "admin", ext
    if (
        re.search(r"(^|/)(api|graphql|rest|swagger|openapi)(/|$)", low)
        or (p.hostname or "").startswith("api.")
    ):
        return "api", ext
    if ext in STATIC_EXTS:
        return "asset", ext
    if ext in PAGE_EXTS:
        return "page", ext
    if p.query:
        return "param", ext
    return "page", ext


def _endpoint_url(asset: Asset, path: str) -> str:
    host = asset.host
    port = asset.port or 0
    scheme = asset.scheme or "http"
    default = (scheme == "https" and port in (0, 443)) or (scheme == "http" and port in (0, 80))
    authority = host if default or not port else f"{host}:{port}"
    if not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{authority}{path}"


def _priority_rank(values: list[str]) -> str:
    order = {"critical": 0, "high": 1, "normal": 2, "low": 3}
    ranked = [v for v in values if v in order]
    return min(ranked, key=lambda v: order[v]) if ranked else "normal"


def _load_run_artifacts(run: dict[str, Any]) -> dict[str, Any]:
    outdir = _run_dir(str(run.get("outdir") or ""))
    summary = run.get("summary") or {}
    art: dict[str, Any] = {
        "outdir": str(outdir) if outdir else "",
        "subdomains": [],
        "live_records": [],
        "urls": [],
        "interesting": [],
        "api_urls": [],
        "admin_urls": [],
        "param_urls": [],
        "ffuf": [],
        "nuclei": [],
        "log": [],
    }
    if outdir is None:
        return art

    art["subdomains"] = _read_lines(outdir / "subdomains" / "all_subs.txt")
    art["live_records"] = _parse_jsonl(_read_lines(outdir / "subdomains" / "live.txt"))
    art["urls"] = _read_lines(outdir / "urls" / "all_urls.txt")
    art["interesting"] = _read_lines(outdir / "urls" / "interesting_extensions.txt")
    art["api_urls"] = _read_lines(outdir / "urls" / "api_endpoints.txt")
    art["admin_urls"] = _read_lines(outdir / "urls" / "admin_panels.txt")
    art["param_urls"] = _read_lines(outdir / "urls" / "params.txt")
    art["nuclei"] = _parse_jsonl(_read_lines(outdir / "scans" / "nuclei_results.jsonl", 20_000))
    art["log"] = _read_lines(outdir / "logs" / "recon.log", 5_000)

    ffuf_dir = outdir / "ffuf"
    if ffuf_dir.is_dir():
        for f in sorted(ffuf_dir.glob("*.json"))[:50]:
            try:
                data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            for r in data.get("results", []) if isinstance(data, dict) else []:
                if isinstance(r, dict):
                    art["ffuf"].append(r)

    # Fall back to summary previews when artifacts are missing (e.g. a run was
    # deleted from disk but its DB summary survived).
    if not art["subdomains"]:
        art["subdomains"] = list(summary.get("subdomains_preview") or [])
    if not art["urls"]:
        art["urls"] = list(summary.get("urls_preview") or [])
    if not art["live_records"]:
        for r in summary.get("live_preview") or []:
            if isinstance(r, dict):
                art["live_records"].append(
                    {"url": r.get("url", ""), "status_code": r.get("status"), "title": r.get("title", ""),
                     "tech": r.get("tech") or []}
                )
    if not art["ffuf"]:
        ff = summary.get("ffuf")
        if isinstance(ff, dict):
            art["ffuf"] = list(ff.get("items") or [])
    if not art["nuclei"]:
        nc = summary.get("nuclei")
        if isinstance(nc, dict):
            art["nuclei"] = list(nc.get("items") or [])
    return art


def build_surface(s: Session, pid: int, run_id: str = "") -> dict[str, Any] | None:
    from backend.app.assets.intel import display_host, effective_priority

    if not s.get(Project, pid):
        return None
    run = _run_dict(s, pid, run_id) if run_id else latest_run(s, pid)
    if not run:
        return None

    art = _load_run_artifacts(run)
    summary = run.get("summary") or {}
    domain = str(run.get("domain") or summary.get("domain") or "")

    assets = s.exec(select(Asset).where(Asset.project_id == pid)).all()
    asset_by_host: dict[str, list[Asset]] = defaultdict(list)
    asset_by_id: dict[int, Asset] = {}
    for a in assets:
        asset_by_host[(a.host or "").lower()].append(a)
        if a.id is not None:
            asset_by_id[a.id] = a

    eps_by_asset: dict[int, list[Endpoint]] = defaultdict(list)
    if asset_by_id:
        for e in s.exec(select(Endpoint).where(Endpoint.asset_id.in_(list(asset_by_id)))).all():
            eps_by_asset[e.asset_id].append(e)

    params_by_endpoint: dict[int, list[Parameter]] = defaultdict(list)
    if asset_by_id:
        eps_ids = [e.id for eps in eps_by_asset.values() for e in eps if e.id is not None]
        if eps_ids:
            for p in s.exec(select(Parameter).where(Parameter.endpoint_id.in_(eps_ids))).all():
                if p.endpoint_id is not None:
                    params_by_endpoint[p.endpoint_id].append(p)

    live_map: dict[str, dict[str, Any]] = {}
    for r in art["live_records"]:
        url = str(r.get("url") or "")
        host = _host_of(url)
        if not host:
            continue
        live_map[host] = {
            "url": url,
            "status": int(r.get("status_code", r.get("status", 0)) or 0),
            "title": str(r.get("title") or ""),
            "tech": [str(t) for t in (r.get("tech") or r.get("technologies") or [])][:10],
        }

    urls_seen: set[str] = set()
    urls: list[dict[str, Any]] = []
    for raw in list(art["urls"]) + [str(r.get("url") or "") for r in art["live_records"]]:
        url = raw.strip()
        if not url or url in urls_seen:
            continue
        urls_seen.add(url)
        host = _host_of(url)
        if not host:
            continue
        kind, ext = _classify(url)
        urls.append({"url": url, "host": host, "path": urlparse(url).path or "/", "kind": kind, "ext": ext})
    urls = urls[:MAX_LIST]

    files = [
        {**u, "sensitive": u["ext"] in SENSITIVE_EXTS or u["kind"] == "file"}
        for u in urls
        if u["ext"] in SENSITIVE_EXTS or u["kind"] == "asset"
    ][:MAX_LIST]
    others = [u for u in urls if u["kind"] in ("api", "admin", "other")]

    ffuf: list[dict[str, Any]] = []
    for r in art["ffuf"]:
        url = str(r.get("url") or "")
        if not url:
            continue
        ffuf.append({"url": url, "host": _host_of(url), "status": int(r.get("status", 0) or 0),
                     "length": r.get("length", 0), "source": "ffuf"})
    nuclei: list[dict[str, Any]] = []
    for r in art["nuclei"]:
        url = str(r.get("matched-at") or r.get("host") or "")
        info = r.get("info") or {}
        nuclei.append({
            "template": str(r.get("template-id") or r.get("templateID") or "?"),
            "severity": str((info or {}).get("severity") or "info"),
            "name": str((info or {}).get("name") or ""),
            "url": url,
            "host": _host_of(url),
            "source": "nuclei",
        })

    endpoints: list[dict[str, Any]] = []
    endpoints_by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in (ep for eps in eps_by_asset.values() for ep in eps):
        a = asset_by_id.get(e.asset_id)
        if not a:
            continue
        params = sorted({p.name for p in params_by_endpoint.get(e.id or -1, [])})
        pri = effective_priority(e.priority or "", e.method, e.path_template, params)
        row = {
            "id": e.id,
            "asset_id": e.asset_id,
            "host": (a.host or "").lower(),
            "asset": display_host(a.host, a.port or 0, a.scheme),
            "method": e.method or "GET",
            "path": e.path_template,
            "url": _endpoint_url(a, e.path_template),
            "params": params,
            "priority": pri,
            "priority_override": bool(e.priority),
        }
        endpoints.append(row)
        endpoints_by_host[row["host"]].append(row)
    endpoints.sort(key=lambda d: ({"critical": 0, "high": 1, "normal": 2, "low": 3}.get(d["priority"], 9),
                                  d["host"], d["path"]))

    params: list[dict[str, Any]] = []
    for ep in endpoints:
        for name in ep["params"]:
            params.append({"host": ep["host"], "endpoint": f"{ep['method']} {ep['path']}",
                           "endpoint_id": ep["id"], "name": name, "url": ep["url"]})

    # Union of subdomains, live hosts and DB assets gives a stable host list
    # even when a run only enumerated (or only imported) part of the surface.
    host_names: set[str] = set()
    host_names.update(h.lower().strip() for h in art["subdomains"] if h.strip())
    host_names.update(live_map)
    host_names.update(asset_by_host)
    host_names.discard("")
    if domain and domain.lower() not in host_names and "." not in domain:
        host_names.add(domain.lower())

    urls_by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for u in urls:
        urls_by_host[u["host"]].append(u)
    files_by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in files:
        files_by_host[f["host"]].append(f)
    ffuf_by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in ffuf:
        ffuf_by_host[f["host"]].append(f)
    nuclei_by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for n in nuclei:
        nuclei_by_host[n["host"]].append(n)
    params_by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in params:
        params_by_host[p["host"]].append(p)

    subdomains: list[dict[str, Any]] = []
    for host in sorted(host_names):
        live = live_map.get(host)
        host_assets = asset_by_host.get(host, [])
        host_eps = endpoints_by_host.get(host, [])
        host_urls = urls_by_host.get(host, [])
        host_files = files_by_host.get(host, [])
        urls_in_scope = summary.get("crawl_imported") is not None
        found_by_run = bool(host_assets or host_urls or live)
        display = host
        scheme = "https" if live and str(live.get("url", "")).startswith("https") else (
            host_assets[0].scheme if host_assets else "https")
        if host_assets:
            display = display_host(host_assets[0].host, host_assets[0].port or 0, host_assets[0].scheme)
        subdomains.append({
            "host": host,
            "display": display,
            "root": host == domain.lower(),
            "wildcard": host.startswith("*"),
            "live": bool(live),
            "status": (live or {}).get("status", 0),
            "title": (live or {}).get("title", ""),
            "tech": (live or {}).get("tech", []),
            "scheme": scheme,
            "asset_ids": [a.id for a in host_assets if a.id is not None],
            "endpoints": len(host_eps),
            "urls": len(host_urls),
            "files": len(host_files),
            "params": len(params_by_host.get(host, [])),
            "ffuf_hits": len(ffuf_by_host.get(host, [])),
            "nuclei_findings": len(nuclei_by_host.get(host, [])),
            "priority": _priority_rank([e["priority"] for e in host_eps]),
            "found_by_run": found_by_run,
            "urls_in_scope": urls_in_scope,
        })

    # Live hosts first, then hosts with the richest surface; the root domain
    # stays visible even when it has no live record.
    subdomains.sort(key=lambda h: (not h["live"], not h["root"], h["host"]))

    counts = {
        "subdomains": len(subdomains),
        "live_hosts": sum(1 for h in subdomains if h["live"]),
        "urls": len(urls),
        "endpoints": len(endpoints),
        "files": len(files),
        "params": len(params),
        "ffuf_hits": len(ffuf),
        "nuclei_findings": len(nuclei),
    }
    return {
        "project_id": pid,
        "run_id": run.get("run_id", ""),
        "domain": domain,
        "status": run.get("status", ""),
        "started_at": run.get("started_at", ""),
        "ended_at": run.get("ended_at"),
        "outdir": art["outdir"] or run.get("outdir", ""),
        "summary": summary,
        "counts": counts,
        "subdomains": subdomains,
        "urls": urls,
        "endpoints": endpoints,
        "files": files,
        "params": params,
        "others": {
            "api": [u for u in others if u["kind"] == "api"][:5_000],
            "admin": [u for u in others if u["kind"] == "admin"][:5_000],
            "assets": [u for u in urls if u["kind"] == "asset"][:5_000],
            "ffuf": ffuf[:5_000],
            "nuclei": nuclei[:5_000],
        },
        "hosts_with_surface": [h["host"] for h in subdomains if h["endpoints"] or h["urls"]],
    }


def run_snapshot(s: Session, pid: int, run_id: str, log_limit: int = 400) -> dict[str, Any] | None:
    run = _run_dict(s, pid, run_id)
    if not run:
        return None
    try:
        from backend.app.recon.pipeline import RUNS

        live = RUNS.get(run_id)
    except Exception:
        live = None
    logs: list[str] = []
    if live and isinstance(live.get("log_tail"), list):
        # RUNS only retains the tail between stage checkpoints; the pipeline
        # object keeps the complete list on ``log_lines`` via the same entry.
        logs = list(live.get("log_lines") or live.get("log_tail") or [])
    if not logs:
        outdir = _run_dir(str(run.get("outdir") or ""))
        if outdir:
            logs = _read_lines(outdir / "logs" / "recon.log", 5_000)
    if not logs:
        logs = list((run.get("summary") or {}).get("log_tail") or [])
    total = len(logs)
    return {"run": run, "logs": logs[-log_limit:], "log_total": total}
