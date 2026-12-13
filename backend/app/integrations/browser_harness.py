"""Interactive headless-browser harness for real exploitation proof.

The original `playwright_capture.capture()` could only navigate and screenshot.
This module drives the browser: fill/click/evaluate/wait, capture console,
page errors, dialogs and network calls, and run two purpose-built probes:

* ``probe_xss`` — navigate to a payload URL and prove the payload *executed* by
  reading a JS marker / dialog, not merely that a string was reflected.
* ``probe_postmessage`` — deliver cross-origin-looking ``postMessage`` payloads
  from a sandboxed iframe and observe DOM-XSS / navigation / storage side effects.

Every function is synchronous; async callers run it with ``asyncio.to_thread``.
Playwright is optional: when it is missing the module raises ``BrowserUnavailable``
so verification reports ``blocked`` instead of silently claiming success.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

INSTALL_HINT = "playwright not installed — run: pip install playwright && playwright install chromium"

_XSS_MARKER_JS = "window.__hackbot_xss_probe || ''"
_WINDOW_PROBE_JS = "window.__hackbot_probe || ''"


class BrowserUnavailable(RuntimeError):
    """Raised when Playwright/Chromium is not installed or launch fails."""


def available() -> bool:
    try:
        import playwright.sync_api  # noqa: F401
    except Exception:
        return False
    return True


def _artifact_dir() -> Path:
    out = Path("artifacts") / "browser"
    out.mkdir(parents=True, exist_ok=True)
    return out


def _shot_name(url: str, tag: str) -> Path:
    digest = hashlib.sha256(f"{url}|{tag}|{time.time()}".encode()).hexdigest()[:12]
    return _artifact_dir() / f"shot-{tag}-{digest}.png"


def _launch(pw):
    try:
        return pw.chromium.launch(headless=True)
    except Exception as ex:  # pragma: no cover - depends on host install
        raise BrowserUnavailable(f"chromium launch failed: {type(ex).__name__}: {ex}") from ex


def run_actions(
    url: str,
    actions: list[dict[str, Any]] | None = None,
    *,
    headers: dict[str, str] | None = None,
    cookies: list[dict[str, Any]] | None = None,
    timeout_ms: int = 15000,
    collect_network: bool = True,
    screenshot: bool = True,
    marker_js: str = _WINDOW_PROBE_JS,
) -> dict[str, Any]:
    """Open ``url``, execute a scripted action list, and return a proof bundle.

    Actions: ``{"type": "fill"|"click"|"press"|"evaluate"|"wait"|
    "wait_for_selector"|"navigate"|"post_message", ...}``.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as ex:
        raise BrowserUnavailable(INSTALL_HINT) from ex

    console: list[dict[str, Any]] = []
    page_errors: list[str] = []
    dialogs: list[dict[str, Any]] = []
    network: list[dict[str, Any]] = []
    evals: list[dict[str, Any]] = []
    shot_path = ""

    with sync_playwright() as pw:
        browser = _launch(pw)
        try:
            context = browser.new_context(
                ignore_https_errors=True,
                extra_http_headers=headers or {},
            )
            if cookies:
                try:
                    context.add_cookies(cookies)
                except Exception:
                    pass
            page = context.new_page()
            page.set_default_timeout(timeout_ms)
            page.on("console", lambda m: console.append({"type": m.type, "text": str(m.text)[:1000]}))
            page.on("pageerror", lambda e: page_errors.append(str(e)[:1000]))
            page.on("dialog", lambda d: (dialogs.append({"type": d.type, "message": str(d.message)[:1000]}), d.dismiss()))
            if collect_network:
                page.on("request", lambda r: network.append({
                    "method": r.method, "url": r.url[:2000], "resource_type": r.resource_type,
                }))
                page.on("response", lambda r: network.append({
                    "method": r.request.method, "url": r.url[:2000], "status": r.status,
                }))

            status = 0
            try:
                resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                status = resp.status if resp else 0
            except Exception as ex:
                return {
                    "url": url, "ok": False, "error": f"navigation failed: {type(ex).__name__}: {ex}",
                    "status_code": 0, "console": console, "page_errors": page_errors,
                    "dialogs": dialogs, "network": network, "evals": evals,
                }

            for act in actions or []:
                atype = str(act.get("type") or "").lower()
                try:
                    if atype == "fill":
                        page.fill(str(act["selector"]), str(act.get("value", "")))
                    elif atype == "click":
                        page.click(str(act["selector"]))
                    elif atype == "press":
                        page.press(str(act.get("selector") or "body"), str(act.get("key") or "Enter"))
                    elif atype == "wait":
                        page.wait_for_timeout(int(act.get("ms") or 500))
                    elif atype == "wait_for_selector":
                        page.wait_for_selector(str(act["selector"]), timeout=int(act.get("timeout_ms") or timeout_ms))
                    elif atype == "navigate":
                        page.goto(str(act["url"]), wait_until="domcontentloaded", timeout=timeout_ms)
                    elif atype == "evaluate":
                        val = page.evaluate(str(act.get("script") or "null"))
                        evals.append({"script": str(act.get("script"))[:400], "value": _jsonable(val)})
                    elif atype == "post_message":
                        script = (
                            "([data, target]) => { try { window.postMessage(data, target || '*'); return true; }"
                            " catch (e) { return String(e); } }"
                        )
                        val = page.evaluate(script, [act.get("data"), act.get("target_origin") or "*"])
                        evals.append({"action": "post_message", "value": _jsonable(val)})
                    elif atype == "iframe_post_messages":
                        _deliver_iframe_messages(page, act.get("messages") or [], wait_ms=int(act.get("wait_ms") or 1200))
                    else:
                        evals.append({"action": atype, "error": "unknown-action"})
                except Exception as ex:
                    evals.append({"action": atype, "error": f"{type(ex).__name__}: {ex}"[:500]})

            page.wait_for_timeout(300)
            try:
                marker_value = page.evaluate(str(marker_js or "''"))
            except Exception:
                marker_value = ""
            try:
                html = page.content()
            except Exception:
                html = ""
            try:
                title = page.title()
            except Exception:
                title = ""
            if screenshot:
                try:
                    shot = _shot_name(url, "harness")
                    page.screenshot(path=str(shot), full_page=False)
                    shot_path = str(shot)
                except Exception:
                    shot_path = ""
            try:
                captured_messages = page.evaluate("window.__hackbot_msgs || []")
            except Exception:
                captured_messages = []
            return {
                "url": url,
                "ok": True,
                "error": "",
                "status_code": status,
                "title": title[:300],
                "dom_excerpt": html[:6000],
                "screenshot": shot_path,
                "marker": _jsonable(marker_value),
                "console": console[-80:],
                "page_errors": page_errors[-20:],
                "dialogs": dialogs[-20:],
                "network": network[-120:],
                "messages": _jsonable(captured_messages)[-30:] if isinstance(captured_messages, list) else [],
                "evals": evals[-30:],
            }
        finally:
            browser.close()


def _deliver_iframe_messages(page, messages: list[Any], wait_ms: int = 1200) -> None:
    """Install a listener, then post messages from an opaque-origin iframe.

    ``sandbox="allow-scripts"`` (without allow-same-origin) makes the iframe a
    distinct origin, so a target that trusts messages based on origin/type is
    exercised realistically. The payload list is JSON-embedded, never executed.
    """
    page.evaluate(
        """
        () => {
          window.__hackbot_msgs = [];
          window.__hackbot_probe = window.__hackbot_probe || '';
          if (!window.__hackbot_msg_listener) {
            window.__hackbot_msg_listener = (e) => {
              try {
                window.__hackbot_msgs.push({
                  origin: e.origin,
                  data: typeof e.data === 'string' ? e.data.slice(0, 4000) : JSON.stringify(e.data).slice(0, 4000)
                });
              } catch (_) {}
            };
            window.addEventListener('message', window.__hackbot_msg_listener);
          }
        }
        """
    )
    payload = json.dumps(messages)
    srcdoc = (
        "<!doctype html><html><body><script>"
        f"const MSGS = {payload};"
        "function send(){ for (const m of MSGS) { try { parent.postMessage(m, '*'); } catch(e){} } }"
        "window.addEventListener('load', () => { send(); setTimeout(send, 250); });"
        "</script></body></html>"
    )
    page.evaluate(
        """
        (srcdoc) => {
          const f = document.createElement('iframe');
          f.setAttribute('sandbox', 'allow-scripts');
          f.setAttribute('style', 'width:1px;height:1px;opacity:0');
          f.srcdoc = srcdoc;
          document.documentElement.appendChild(f);
        }
        """,
        srcdoc,
    )
    page.wait_for_timeout(max(200, int(wait_ms)))


def probe_xss(url: str, marker: str, *, headers: dict[str, str] | None = None, timeout_ms: int = 12000) -> dict[str, Any]:
    """Navigate to ``url`` and prove script execution via marker/dialog."""
    res = run_actions(
        url,
        actions=[{"type": "wait", "ms": 900}],
        headers=headers,
        timeout_ms=timeout_ms,
        marker_js="window.__hackbot_xss_probe || window.__hackbot_probe || ''",
    )
    res["marker_expected"] = marker
    marker_seen = str(res.get("marker") or "")
    dialog_hit = any(marker in str(d.get("message") or "") for d in (res.get("dialogs") or []))
    executed = bool(marker and marker in marker_seen) or dialog_hit
    # A payload that writes a unique DOM node is also execution proof.
    if not executed and marker and marker in str(res.get("dom_excerpt") or ""):
        # Reflection alone is NOT execution; require the JS marker/dialog.
        res["reflected_only"] = True
    res["executed"] = executed
    return res


def probe_postmessage(
    url: str,
    messages: list[Any],
    *,
    headers: dict[str, str] | None = None,
    wait_ms: int = 1500,
    timeout_ms: int = 15000,
) -> dict[str, Any]:
    """Deliver cross-origin-looking postMessage payloads and observe side effects."""
    res = run_actions(
        url,
        actions=[{"type": "iframe_post_messages", "messages": messages, "wait_ms": wait_ms}],
        headers=headers,
        timeout_ms=timeout_ms,
        screenshot=True,
        marker_js="window.__hackbot_xss_probe || window.__hackbot_probe || ''",
    )
    delivered = res.get("messages") or []
    dom = str(res.get("dom_excerpt") or "")
    dialogs = res.get("dialogs") or []
    network = res.get("network") or []
    js_marker = str(res.get("marker") or "")

    # Side effects that make a postMessage handler a real bug.
    evil_nav = [n for n in network if any(t in str(n.get("url", "")) for t in ("evil", "javascript:"))]
    dialog_hit = bool(dialogs)
    dom_marker = any(m in dom for m in ("hackbot_pm", "__hackbot_xss_probe"))
    executed = bool(dialog_hit or js_marker or dom_marker or evil_nav)
    res.update({
        "delivered": delivered,
        "delivered_count": len(delivered),
        "executed": executed,
        "evil_navigation": evil_nav[:10],
        "signal": {
            "dialog": dialog_hit,
            "js_marker": bool(js_marker),
            "dom_marker": dom_marker,
            "evil_network": bool(evil_nav),
        },
    })
    return res


def _jsonable(value: Any) -> Any:
    try:
        json.dumps(value)
        return value
    except Exception:
        return str(value)[:2000]
