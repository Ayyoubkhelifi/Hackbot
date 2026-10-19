"""Validate every open-source reference URL (dev-time link checker).

Run:  python -m backend.app.playbooks.check_references
Exit 0 when all links answer 200 (after redirects), else 1 with failures.
Not part of pytest — network-dependent by design.
"""
from __future__ import annotations

import httpx

from backend.app.playbooks.references import all_reference_urls


def main() -> int:
    urls = all_reference_urls()
    print(f"checking {len(urls)} reference links ...")
    failures: list[str] = []
    with httpx.Client(timeout=20, follow_redirects=True,
                      headers={"User-Agent": "AegisAI-link-checker"}) as c:
        for name, label, url in urls:
            try:
                r = c.get(url)
                ok = r.status_code == 200
                print(f"[{'OK' if ok else r.status_code}] {name} :: {label}")
                if not ok:
                    failures.append(f"{r.status_code} {url}")
            except Exception as ex:
                print(f"[ERR] {name} :: {label} ({ex})")
                failures.append(f"ERR {url} ({ex})")
    if failures:
        print(f"\n{len(failures)} broken links:")
        for f in failures:
            print(" -", f)
        return 1
    print("\nall reference links alive.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
