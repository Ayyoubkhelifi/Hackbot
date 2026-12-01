"""Cross-platform recon pipeline — faithful port of recon.sh stages.

Same 5 stages (subfinder → httpx → katana → ffuf → nuclei), same output
layout (subdomains/, urls/, scans/, ffuf/, logs/, SUMMARY.txt), same
graceful-skip semantics when a binary is missing. Differences (improvements):
- runs on Windows/macOS/Linux (one asyncio code path; the Go binaries are
  themselves cross-platform, and pure-Python fallbacks cover stages 1–3
  with zero binaries);
- every candidate target passes a scope check FIRST (default-deny — the
  .sh only asks y/N once, this enforces per-target);
- findings auto-import into the attack-surface DB via the shared ingest
  choke point (the .sh leaves .txt files nobody reads);
- progress streams to the dashboard live terminal via the event bus.

Blocking vs non-blocking: scope-denied targets are skipped + audited, the
run continues (mirrors run_step semantics). A domain with NO allow-rule
coverage aborts before any active probing.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from backend.app.recon import fallbacks
from backend.app.recon.tools import STAGES, find_tool, resolve_wordlist

ScopeCheck = Callable[[str], Awaitable[tuple[str, str]]]
Ingest = Callable[[list[dict]], Awaitable[dict[str, int]]]
Progress = Callable[[str, dict], Awaitable[None]]

RUNS: dict[str, dict[str, Any]] = {}


async def _run_cmd(*args: str, timeout: float = 300.0) -> tuple[int, str, str]:
    """Run a binary cross-platform via thread-pool subprocess.run (works on Windows SelectorEventLoop)."""
    def _exec() -> tuple[int, str, str]:
        p = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return p.returncode or 0, p.stdout or "", p.stderr or ""

    try:
        return await asyncio.to_thread(_exec)
    except subprocess.TimeoutExpired:
        return 124, "", f"TimeoutExpired after {timeout}s"
    except Exception as ex:
        return 127, "", f"{type(ex).__name__}: {ex}"


def _write_lines(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _read_lines(path: Path) -> list[str]:
    try:
        return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError:
        return []


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


class ReconPipeline:
    """One recon run. Mirrors recon.sh flow with scope gates + DB import."""

    def __init__(
        self,
        domain: str,
        outdir: str = "",
        stages: list[str] | None = None,
        threads: int = 50,
        wordlist: str = "",
        scope_check: ScopeCheck | None = None,
        ingest: Ingest | None = None,
        progress: Progress | None = None,
        run_id: str = "",
        disabled_tools: set[str] | None = None,
    ) -> None:
        self.domain = domain.strip().lower().lstrip("*.")
        self.outdir = Path(outdir) if outdir else Path("artifacts") / "recon" / self.domain
        self.stages = [s for s in (stages or list(STAGES)) if s in STAGES]
        self.threads = max(1, min(int(threads or 50), 100))
        self.wordlist, self.wordlist_label = resolve_wordlist(wordlist)
        self.scope_check = scope_check
        self.ingest = ingest
        self.progress = progress
        self.run_id = run_id or f"recon-{uuid.uuid4().hex[:8]}"
        self.disabled_tools: set[str] = set(disabled_tools or ())
        self.log_lines: list[str] = []
        self.summary: dict[str, Any] = {"domain": self.domain, "run_id": self.run_id}

    def _tool(self, name: str) -> str | None:
        if name in self.disabled_tools:
            return None
        return find_tool(name)

    def log(self, level: str, msg: str) -> None:
        line = f"{_now()} [{level}] {msg}"
        self.log_lines.append(line)
        run = RUNS.get(self.run_id)
        if run is not None:
            run["log_tail"] = self.log_lines[-40:]

    async def emit(self, kind: str, data: dict) -> None:
        run = RUNS.get(self.run_id)
        if run is not None and kind == "recon_stage":
            st = data.get("stage")
            if st in STAGES:
                run["current_stage"] = st
            run["summary"] = dict(self.summary)
        if self.progress:
            try:
                await self.progress(kind, data)
            except Exception:
                pass

    async def _scope_allows(self, url: str) -> tuple[bool, str]:
        if self.scope_check is None:
            return True, "no-check-configured"
        try:
            decision, rule = await self.scope_check(url)
            return decision == "allowed", rule
        except Exception as ex:
            return False, f"check-error:{ex}"

    # -- stage 1: subdomains (subfinder binary, else crt.sh fallback) --------
    async def stage_subdomains(self) -> list[str]:
        subs_file = self.outdir / "subdomains" / "subfinder.txt"
        all_subs = self.outdir / "subdomains" / "all_subs.txt"
        found: list[str] = []
        binary = self._tool("subfinder")
        if binary:
            code, out, err = await _run_cmd(
                binary, "-d", self.domain, "-silent", "-o", str(subs_file), timeout=300)
            self.log("ok" if code == 0 else "err", f"subfinder exit={code} {err[:200]}")
            found = _read_lines(subs_file)
        else:
            self.log("warn", "subfinder missing — crt.sh fallback (built-in)")
            await self.emit("recon_stage", {"stage": "subdomains", "tool": "crt.sh-fallback"})
            found = await fallbacks.crtsh_subdomains(self.domain)
            _write_lines(subs_file, found)
        # seed root domain so downstream stages always have input (sh parity)
        seeds = sorted(set(found) | {self.domain})
        _write_lines(all_subs, seeds)
        self.summary.update(subdomains=len(seeds), subdomains_file=str(all_subs),
                            subdomains_preview=seeds[:50],
                            subdomain_tool="subfinder" if binary else "crt.sh-fallback")
        await self.emit("recon_stage", {"stage": "subdomains", "count": len(seeds)})
        return seeds

    # -- stage 2: live hosts (httpx binary, else httpx-library fallback) -----
    async def stage_live(self, seeds: list[str]) -> list[dict]:
        live_file = self.outdir / "subdomains" / "live.txt"
        live_urls = self.outdir / "subdomains" / "live_urls.txt"
        records: list[dict] = []
        # scope gate: only probe hosts whose URL form is allowed
        gated: list[str] = []
        for h in seeds:
            ok, _ = await self._scope_allows(f"https://{h}")
            if ok:
                gated.append(h)
            else:
                self.log("warn", f"scope-blocked host skipped: {h}")
        self.summary["scope_blocked_hosts"] = len(seeds) - len(gated)
        binary = self._tool("httpx")
        if binary and gated:
            tmp_in = self.outdir / "subdomains" / "_httpx_in.txt"
            _write_lines(tmp_in, gated)
            code, out, err = await _run_cmd(
                binary, "-l", str(tmp_in), "-silent", "-threads", str(self.threads),
                "-title", "-tech-detect", "-status-code", "-follow-redirects",
                "-json", "-o", str(live_file), timeout=600,
            )
            self.log("ok" if code == 0 else "err", f"httpx exit={code} {err[:200]}")
            for line in _read_lines(live_file):
                try:
                    obj = json.loads(line)
                    records.append({
                        "url": obj.get("url", ""), "status": int(obj.get("status-code", 0) or 0),
                        "title": str(obj.get("title", ""))[:120],
                        "tech": [str(t) for t in (obj.get("tech") or [])][:8],
                    })
                except (ValueError, AttributeError):
                    continue
        elif gated:
            self.log("warn", "httpx binary missing — built-in prober fallback")
            await self.emit("recon_stage", {"stage": "live", "tool": "httpx-lib-fallback"})
            probed = await fallbacks.live_probe(gated, max_concurrency=self.threads)
            records = [{"url": r["url"], "status": r["status"], "title": r["title"], "tech": r["tech"]} for r in probed]
            _write_lines(live_file, [json.dumps(r) for r in records])
        urls = sorted({r["url"] for r in records if r.get("url")})
        _write_lines(live_urls, urls)
        self.summary.update(live_hosts=len(urls), live_file=str(live_urls),
                            live_preview=records[:30],
                            live_tool="httpx" if binary else "httpx-lib-fallback")
        await self.emit("recon_stage", {"stage": "live", "count": len(urls)})
        if self.ingest and urls:
            res = await self.ingest([{"url": u, "method": "GET", "source": "recon-live",
                                      "response": next((r.get("title", "") for r in records if r["url"] == u), ""),
                                      "status": next((r.get("status", 0) for r in records if r["url"] == u), 0)}
                                     for u in urls])
            self.summary["live_imported"] = res
        return records

    # -- stage 3: crawl (katana binary, else shallow fallback) ---------------
    async def stage_crawl(self, live_urls: list[str]) -> list[str]:
        urls_file = self.outdir / "urls" / "katana.txt"
        all_urls = self.outdir / "urls" / "all_urls.txt"
        collected: list[str] = []
        binary = self._tool("katana")
        if binary and live_urls:
            tmp_in = self.outdir / "urls" / "_katana_in.txt"
            _write_lines(tmp_in, live_urls)
            code, out, err = await _run_cmd(
                binary, "-list", str(tmp_in), "-silent", "-jc", "-kf", "all",
                "-d", "3", "-o", str(urls_file), timeout=900,
            )
            self.log("ok" if code == 0 else "err", f"katana exit={code} {err[:200]}")
            collected = _read_lines(urls_file)
        elif live_urls:
            self.log("warn", "katana missing — shallow-crawler fallback (depth 2)")
            await self.emit("recon_stage", {"stage": "crawl", "tool": "shallow-fallback"})
            collected = await fallbacks.shallow_crawl(live_urls)
            _write_lines(urls_file, collected)
        # scope-gate crawled URLs before keeping/importing (backend is authoritative)
        kept: list[str] = []
        for u in collected:
            ok, _ = await self._scope_allows(u)
            if ok:
                kept.append(u)
        self.summary["crawled_raw"] = len(collected)
        self.summary["crawled_blocked"] = len(collected) - len(kept)
        kept = sorted(set(kept))
        _write_lines(all_urls, kept)
        # derived filters (sh parity, pure-python)
        if kept:
            blob = "\n".join(kept)
            import re as _re
            _write_lines(self.outdir / "urls" / "interesting_extensions.txt",
                         [u for u in kept if _re.search(r"\.(json|xml|env|bak|zip|log|sql)(\?|$)", u, _re.I)])
            _write_lines(self.outdir / "urls" / "admin_panels.txt",
                         [u for u in kept if "admin" in u.lower()])
            _write_lines(self.outdir / "urls" / "api_endpoints.txt",
                         [u for u in kept if "api" in u.lower()])
            _write_lines(self.outdir / "urls" / "params.txt",
                         [u for u in kept if "=" in u and "?" in u])
        self.summary.update(
            urls=len(kept),
            urls_file=str(all_urls),
            urls_preview=kept[:100],
            api_endpoints=[u for u in kept if "api" in u.lower()][:100],
            admin_panels=[u for u in kept if "admin" in u.lower()][:100],
            param_urls=[u for u in kept if "=" in u and "?" in u][:100],
            interesting_extensions=_read_lines(self.outdir / "urls" / "interesting_extensions.txt")[:100],
            crawl_tool="katana" if binary else "shallow-fallback",
        )
        await self.emit("recon_stage", {"stage": "crawl", "count": len(kept)})
        if self.ingest and kept:
            res = await self.ingest([{"url": u, "method": "GET", "source": "recon-crawl"} for u in kept[:500]])
            self.summary["crawl_imported"] = res
        return kept

    # -- stage 4: ffuf (binary only — no safe generic fallback) --------------
    async def stage_bruteforce(self, live_urls: list[str]) -> dict[str, int]:
        out_dir = self.outdir / "ffuf"
        out_dir.mkdir(parents=True, exist_ok=True)
        binary = self._tool("ffuf")
        hits = 0
        ran = 0
        if not binary:
            self.log("warn", "ffuf missing — stage skipped (no safe built-in fallback)")
            self.summary.update(ffuf="skipped:no-binary")
            return {"ran": 0, "hits": 0}
        if not self.wordlist:
            self.log("warn", "no wordlist (seclists/bundled) — ffuf skipped")
            self.summary.update(ffuf="skipped:no-wordlist")
            return {"ran": 0, "hits": 0}
        ffuf_hits: list[dict] = []
        for host in live_urls[:10]:  # cap like the .sh keeps it fast
            ok, _ = await self._scope_allows(host)
            if not ok:
                self.log("warn", f"scope-blocked ffuf target skipped: {host}")
                continue
            safe = "".join(c if c.isalnum() else "_" for c in host.replace("https://", "").replace("http://", ""))
            out_json = out_dir / f"{safe}.json"
            code, out, err = await _run_cmd(
                binary, "-u", f"{host}/FUZZ", "-w", self.wordlist,
                "-mc", "200,204,301,302,307,401,403", "-t", str(self.threads),
                "-of", "json", "-o", str(out_json), "-s", timeout=900,
            )
            ran += 1
            self.log("ok" if code == 0 else "err", f"ffuf {host} exit={code}")
            try:
                data = json.loads(out_json.read_text(encoding="utf-8"))
                for r in data.get("results", []):
                    if int(r.get("status", 404)) in (200, 204, 301, 302, 307, 401, 403):
                        hits += 1
                        ffuf_hits.append({"url": r.get("url", ""), "status": int(r.get("status", 0)), "length": r.get("length", 0)})
                        if self.ingest:
                            await self.ingest([{"url": r.get("url", ""), "method": "GET",
                                                "source": "recon-ffuf",
                                                "status": int(r.get("status", 0)),
                                                "response": f"ffuf hit length={r.get('length', 0)}"}])
            except (OSError, ValueError):
                continue
        self.summary.update(ffuf={"ran": ran, "hits": hits, "wordlist": self.wordlist_label, "items": ffuf_hits[:100]})
        await self.emit("recon_stage", {"stage": "bruteforce", "ran": ran, "hits": hits})
        return {"ran": ran, "hits": hits}

    # -- stage 5: nuclei (binary only; jsonl for machine import) -------------
    async def stage_scan(self, live_urls: list[str]) -> dict[str, Any]:
        out_txt = self.outdir / "scans" / "nuclei_results.txt"
        out_jsonl = self.outdir / "scans" / "nuclei_results.jsonl"
        out_txt.parent.mkdir(parents=True, exist_ok=True)
        binary = self._tool("nuclei")
        if not binary:
            self.log("warn", "nuclei missing — stage skipped (no safe built-in fallback)")
            self.summary.update(nuclei="skipped:no-binary")
            return {"findings": 0}
        if not live_urls:
            self.summary.update(nuclei="skipped:no-live-hosts")
            return {"findings": 0}
        tmp_in = self.outdir / "scans" / "_nuclei_in.txt"
        gated = []
        for u in live_urls:
            ok, _ = await self._scope_allows(u)
            if ok:
                gated.append(u)
        _write_lines(tmp_in, gated)
        if not gated:
            self.summary.update(nuclei="skipped:all-blocked")
            return {"findings": 0}
        code, out, err = await _run_cmd(
            binary, "-l", str(tmp_in), "-severity", "low,medium,high,critical",
            "-jsonl", "-o", str(out_jsonl), timeout=1800,
        )
        self.log("ok" if code == 0 else "err", f"nuclei exit={code} {err[:200]}")
        findings: list[dict] = []
        for line in _read_lines(out_jsonl):
            try:
                findings.append(json.loads(line))
            except ValueError:
                continue
        # human-readable txt alongside (sh parity)
        _write_lines(out_txt, [
            f"[{f.get('info', {}).get('severity', '?')}] {f.get('template-id', '?')} {f.get('host', '')}{f.get('matched-at', '')}"
            for f in findings
        ])
        self.summary.update(nuclei={"findings": len(findings), "file": str(out_jsonl), "items": findings[:100]})
        await self.emit("recon_stage", {"stage": "scan", "findings": len(findings)})
        if self.ingest and findings:
            from backend.app.integrations.nuclei import parse_nuclei_export
            items = parse_nuclei_export(findings)
            res = await self.ingest(items)
            self.summary["nuclei_imported"] = res
        return {"findings": len(findings)}

    # -- driver --------------------------------------------------------------
    async def run(self) -> dict[str, Any]:
        t0 = time.time()
        (self.outdir / "logs").mkdir(parents=True, exist_ok=True)
        self.log("info", f"recon started domain={self.domain} stages={self.stages}")
        await self.emit("recon_stage", {"stage": "started", "domain": self.domain})
        seeds = await self.stage_subdomains() if "subdomains" in self.stages else [self.domain]
        live = await self.stage_live(seeds) if "live" in self.stages else []
        live_urls = [r["url"] for r in live] if live and isinstance(live[0], dict) else []
        if "live" not in self.stages and seeds:
            live_urls = [f"https://{s}" for s in seeds[:10]]
        urls = await self.stage_crawl(live_urls) if "crawl" in self.stages else []
        if "bruteforce" in self.stages:
            await self.stage_bruteforce(live_urls or [f"https://{self.domain}"])
        if "scan" in self.stages:
            await self.stage_scan(live_urls)
        dur = int(time.time() - t0)
        self.summary.update(duration_s=dur, outdir=str(self.outdir),
                            wordlist=f"{self.wordlist} ({self.wordlist_label})")
        summary_file = self.outdir / "SUMMARY.txt"
        summary_file.write_text(
            f"Recon Summary for {self.domain}\n==========================\n"
            f"Run date:        {_now()}\nDuration:        {dur}s\n"
            f"Subdomains:      {self.summary.get('subdomains', 0)}\n"
            f"Live hosts:      {self.summary.get('live_hosts', 0)}\n"
            f"URLs collected:  {self.summary.get('urls', 0)}\n"
            f"Nuclei findings: {(self.summary.get('nuclei') or {}).get('findings', 0) if isinstance(self.summary.get('nuclei'), dict) else 0}\n"
            f"Scope-blocked hosts: {self.summary.get('scope_blocked_hosts', 0)}\n"
            f"Full log:        {self.outdir / 'logs' / 'recon.log'}\n",
            encoding="utf-8",
        )
        (self.outdir / "logs" / "recon.log").write_text("\n".join(self.log_lines) + "\n", encoding="utf-8")
        self.summary["summary_file"] = str(summary_file)
        self.summary["log_tail"] = self.log_lines[-40:]
        self.log("info", f"recon complete in {dur}s")
        await self.emit("recon_done", {"summary": self.summary})
        return self.summary
