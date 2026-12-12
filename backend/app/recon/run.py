"""Terminal recon CLI — cross-platform parity with recon.sh.

Usage:
    python -m backend.app.recon.run -d target.com [--project 1] [--base URL]
        [--stages subdomains,live,crawl] [--threads 50] [-y]

Without --project, results stay in artifacts/recon/<domain>/ (like the .sh).
With --project + a running backend, findings import via REST (/import) after
scope checks — same choke point as the dashboard path.
"""
from __future__ import annotations

import argparse
import asyncio
import sys

import httpx

from backend.app.recon.pipeline import STAGES, ReconPipeline
from backend.app.recon.tools import normalize_domain, resolve_wordlist, valid_domain


def _confirm(domain: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    print(f"This performs active scanning against: {domain}")
    try:
        ans = input("Confirm you are authorized to test this target [y/N]: ").strip().lower()
    except EOFError:
        ans = "n"
    return ans in ("y", "yes")


def _rest_wiring(base: str, project_id: int):
    async def scope_check(url: str) -> tuple[str, str]:
        async with httpx.AsyncClient(base_url=base.rstrip("/"), timeout=30) as c:
            r = await c.get(f"/projects/{project_id}/scope-check", params={"url": url})
            r.raise_for_status()
            d = r.json()
            return d.get("decision", "blocked"), d.get("rule", "")

    async def ingest(items: list[dict]) -> dict[str, int]:
        async with httpx.AsyncClient(base_url=base.rstrip("/"), timeout=60) as c:
            r = await c.post(f"/projects/{project_id}/import", json=[
                {"url": it.get("url", ""), "method": it.get("method", "GET"),
                 "request": it.get("request", ""), "response": it.get("response", ""),
                 "status": int(it.get("status") or 0), "source": it.get("source", "recon"),
                 "role": it.get("role", "")} for it in items
            ])
            r.raise_for_status()
            return r.json()

    async def progress(kind: str, data: dict) -> None:
        print(f"[{kind}] {data}")

    return scope_check, ingest, progress


async def _amain(argv: list[str] | None) -> int:
    ap = argparse.ArgumentParser(prog="recon", description="AegisAI cross-platform recon (recon.sh parity)")
    ap.add_argument("-d", "--domain", required=True)
    ap.add_argument("--project", type=int, default=0, help="project id for scope-gated DB import (0 = files only)")
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--stages", default=",".join(STAGES))
    ap.add_argument("--threads", type=int, default=50)
    ap.add_argument("--wordlist", default="")
    ap.add_argument("--outdir", default="")
    ap.add_argument("--max-urls", type=int, default=5000, help="cap on crawled URLs kept per run")
    ap.add_argument("-y", "--yes", action="store_true", help="authorization confirmed (non-interactive)")
    args = ap.parse_args(argv)

    args.domain = normalize_domain(args.domain)
    if not args.domain or not valid_domain(args.domain):
        print("A valid domain/host is required (e.g. target.com or localhost:3000).", file=sys.stderr)
        return 1
    if not _confirm(args.domain, args.yes):
        print("Authorization not confirmed. Aborting.", file=sys.stderr)
        return 1
    stages = [s.strip() for s in args.stages.split(",") if s.strip() in STAGES] or list(STAGES)
    wl, label = resolve_wordlist(args.wordlist)
    print(f"[*] wordlist: {wl or 'none'} ({label})")

    wiring: dict = {}
    if args.project:
        sc, ing, prog = _rest_wiring(args.base, args.project)
        # preflight: domain must have allow-rule coverage before any probing
        for scheme in ("https", "http"):
            try:
                decision, rule = await sc(f"{scheme}://{args.domain}/")
            except Exception as ex:
                print(f"[x] backend unreachable at {args.base}: {ex}", file=sys.stderr)
                return 1
            if decision == "allowed":
                break
        else:
            print(f"[x] target blocked by scope engine ({rule}). Aborting.", file=sys.stderr)
            return 1
        wiring = {"scope_check": sc, "ingest": ing, "progress": prog}

    pipe = ReconPipeline(domain=args.domain, outdir=args.outdir, stages=stages,
                         threads=args.threads, wordlist=args.wordlist,
                         max_urls=args.max_urls, **wiring)
    summary = await pipe.run()
    print(f"[+] done in {summary.get('duration_s')}s -> {summary.get('summary_file')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(_amain(argv))


if __name__ == "__main__":
    raise SystemExit(main())
