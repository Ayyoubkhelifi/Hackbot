"""Pure-Python recon fallbacks — zero binaries required (any OS).

Covers the passive/subdomain + live + crawl stages with the same output
shapes as the Go binaries so the pipeline stays uniform:
- subdomains via crt.sh (certificate transparency, passive)
- live probing via the httpx library (status/title/tech hints)
- shallow crawling via the httpx library (same-origin, depth-capped)

ffuf/nuclei have no safe generic fallback and are skipped with a note,
exactly like recon.sh does when a binary is missing.
"""
from __future__ import annotations

import asyncio
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

_HREF = re.compile(r'href=["\']([^"\']+)', re.IGNORECASE)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


async def crtsh_subdomains(domain: str, timeout: float = 20.0) -> list[str]:
    """Passive subdomain enumeration via crt.sh (no API key, any OS)."""
    domain = domain.strip().lower().lstrip("*.")
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as c:
            r = await c.get(url, headers={"User-Agent": "AegisAI-recon"})
            if r.status_code != 200:
                return []
            names: set[str] = set()
            for row in r.json():
                for raw in str(row.get("name_value", "")).splitlines():
                    n = raw.strip().lower().lstrip("*.")
                    if n and (n == domain or n.endswith("." + domain)):
                        names.add(n)
            return sorted(names)
    except Exception:
        return []


def _tech_hints(headers: dict, body: str) -> list[str]:
    hints = []
    srv = headers.get("server", "")
    if srv:
        hints.append(f"server:{srv[:60]}")
    powered = headers.get("x-powered-by", "")
    if powered:
        hints.append(f"powered-by:{powered[:60]}")
    for marker, name in (("wp-content", "wordpress"), ("_next/static", "next.js"),
                         ("__nuxt", "nuxt"), ("django", "django"), ("rails", "rails"),
                         ("juice-shop", "juice-shop"), ("angular", "angular"), ("react", "react")):
        if marker in body[:20000].lower():
            hints.append(name)
    return hints


async def probe_url(client: httpx.AsyncClient, url: str, timeout: float = 8.0) -> dict | None:
    """Single GET probe returning httpx-binary-like record (or None on failure)."""
    try:
        r = await client.get(url, timeout=timeout, follow_redirects=True)
        title = ""
        m = _TITLE.search(r.text[:20000] if isinstance(r.text, str) else "")
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        return {
            "url": str(r.url),
            "status": r.status_code,
            "title": title,
            "tech": _tech_hints(dict(r.headers), r.text if isinstance(r.text, str) else ""),
            "length": len(r.content or b""),
        }
    except Exception:
        return None


async def live_probe(hosts: list[str], max_concurrency: int = 20) -> list[dict]:
    """Probe http/https variants of bare hosts. Returns live records only."""
    sem = asyncio.Semaphore(max(1, min(max_concurrency, 50)))
    out: list[dict] = []

    async def _one(client: httpx.AsyncClient, url: str) -> None:
        async with sem:
            rec = await probe_url(client, url)
        if rec and rec["status"] < 500:
            out.append(rec)

    try:
        async with httpx.AsyncClient(follow_redirects=True,
                                     headers={"User-Agent": "AegisAI-recon"}) as client:
            jobs = []
            for h in hosts:
                h = h.strip()
                if not h or "://" in h:
                    cand = [h] if h else []
                else:
                    cand = [f"https://{h}", f"http://{h}"]
                for u in cand:
                    jobs.append(_one(client, u))
            await asyncio.gather(*jobs)
    except Exception:
        pass
    # prefer https record per host when both answer
    best: dict[str, dict] = {}
    for rec in out:
        host = urlparse(rec["url"]).hostname or rec["url"]
        prev = best.get(host)
        if prev is None or (rec["url"].startswith("https") and not prev["url"].startswith("https")):
            best[host] = rec
    return sorted(best.values(), key=lambda r: r["url"])


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = dict(attrs)
        if tag == "a" and d.get("href"):
            self.links.append(d["href"] or "")
        if tag == "script" and d.get("src"):
            self.scripts.append(d["src"] or "")
        if tag == "form":
            self.forms.append(d.get("action") or "")


async def shallow_crawl(seeds: list[str], max_pages: int = 60, max_depth: int = 2) -> list[str]:
    """Same-origin BFS crawl (katana fallback). Returns unique in-scope URLs."""
    seen: set[str] = set()
    allowed_hosts = {urlparse(s).hostname for s in seeds if urlparse(s).hostname}
    queue: list[tuple[str, int]] = [(s, 0) for s in seeds]
    found: set[str] = set(seeds)
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10,
                                     headers={"User-Agent": "AegisAI-recon"}) as client:
            while queue and len(seen) < max_pages:
                url, depth = queue.pop(0)
                if url in seen or depth > max_depth:
                    continue
                seen.add(url)
                try:
                    r = await client.get(url)
                except Exception:
                    continue
                ctype = r.headers.get("content-type", "")
                if "html" not in ctype:
                    continue
                try:
                    text = r.text
                except Exception:
                    continue
                p = _LinkParser()
                try:
                    p.feed(text[:200000])
                except Exception:
                    continue
                for raw in p.links + p.scripts:
                    absu = urljoin(url, raw.strip())
                    u = urlparse(absu)
                    if u.hostname in allowed_hosts and u.scheme in ("http", "https"):
                        clean = absu.split("#")[0]
                        if clean not in found:
                            found.add(clean)
                            queue.append((clean, depth + 1))
    except Exception:
        pass
    return sorted(found)
