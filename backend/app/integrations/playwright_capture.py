"""Controlled browser evidence capture (Tier B/C, lab-only, approval-gated).

The caller (dashboard/CLI/MCP test-plan flow) MUST scope-check the URL through
the backend and record Tier B/C approval + audit BEFORE calling capture().
This module never decides authorization itself — it only observes.

Requires: pip install playwright && playwright install chromium
Without it, capture() raises a RuntimeError with the install hint so the
failure is explicit, never silent.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path

INSTALL_HINT = "playwright not installed — run: pip install playwright && playwright install chromium"


def safe_artifact_name(url: str) -> str:
    digest = hashlib.sha256(url.encode()).hexdigest()[:12]
    return f"shot-{digest}-{int(time.time())}.png"


def capture(url: str, *, out_dir: str | Path = "artifacts", timeout_ms: int = 15000) -> dict:
    """Open url headless, save screenshot, return redacted DOM excerpt + metadata."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        raise RuntimeError(INSTALL_HINT) from e

    from backend.app.evidence.redaction import redact_text

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    shot = out / safe_artifact_name(url)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            status: int | None = None
            try:
                resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                status = resp.status if resp else None
            except Exception as e:
                return {"url": url, "error": f"navigation failed: {e.__class__.__name__}",
                        "screenshot": "", "title": "", "dom_excerpt": "", "status_code": 0}
            page.wait_for_timeout(500)
            page.screenshot(path=str(shot), full_page=False)
            title = page.title()
            try:
                dom = page.content()
            except Exception:
                dom = ""
            redacted, ops = redact_text(dom[:8000])
            return {"url": url, "screenshot": str(shot), "title": title,
                    "dom_excerpt": redacted[:4000], "redaction_ops": ops,
                    "status_code": status or 0, "error": ""}
        finally:
            browser.close()
