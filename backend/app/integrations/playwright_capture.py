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


class BrowserTakeoverManager:
    """Manages operator Take-over / Hand-back locks for shared browser sessions.

    When an operator takes over (e.g. to solve 2FA, OTP, or CAPTCHA), automated
    browser actions are refused until hand-back or lock expiry (default 15m).
    """

    def __init__(self, lock_timeout_s: int = 900) -> None:
        self.lock_timeout_s = lock_timeout_s
        self._locks: dict[int, dict] = {}

    def profile_dir(self, project_id: int) -> Path:
        p = Path("artifacts") / "browser_profiles" / f"project_{project_id}"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def take_over(self, project_id: int, operator: str = "operator", reason: str = "manual_auth") -> dict:
        now = time.time()
        entry = {
            "project_id": project_id,
            "held_by_operator": True,
            "operator": operator,
            "reason": reason,
            "acquired_at": now,
            "expires_at": now + self.lock_timeout_s,
        }
        self._locks[project_id] = entry
        return dict(entry)

    def hand_back(self, project_id: int) -> dict:
        self._locks.pop(project_id, None)
        return {"project_id": project_id, "held_by_operator": False}

    def status(self, project_id: int) -> dict:
        entry = self._locks.get(project_id)
        if not entry:
            return {"project_id": project_id, "held_by_operator": False}
        if time.time() >= entry["expires_at"]:
            self._locks.pop(project_id, None)
            return {"project_id": project_id, "held_by_operator": False, "expired": True}
        return dict(entry)


browser_takeover = BrowserTakeoverManager()
