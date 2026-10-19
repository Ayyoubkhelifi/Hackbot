"""ZAP adapter + Playwright capture tests (no network, no browser required)."""
import pytest

from backend.app.integrations import zap


def test_zap_api_shape_parses():
    data = {"alerts": [
        {"url": "http://localhost:3000/search?q=x", "method": "GET",
         "alert": "XSS", "risk": "High", "confidence": "Medium",
         "request": "GET /search?q=x", "response": "<x> reflected",
         "evidence": "<x>"},
        {"alert": "no-url-alert", "risk": "Low"},
    ]}
    items = zap.parse_zap_export(data)
    assert len(items) == 1, "alerts without URL must be skipped, not crash"
    it = items[0]
    assert it["url"].startswith("http://localhost:3000")
    assert "High" in it["response"] or "high" in it["response"].lower()
    assert it["source"] == "zap"


def test_zap_bare_list_and_single():
    assert len(zap.parse_zap_export([{"url": "http://a/"}])) == 1
    assert len(zap.parse_zap_export({"url": "http://a/"})) == 1
    with pytest.raises(ValueError):
        zap.parse_zap_export("nonsense")


def test_zap_tool_severity_never_verified():
    items = zap.parse_zap_export([{"url": "http://a/", "risk": "High"}])
    assert "verified" not in items[0], "adapter must not invent verified severity"


def test_playwright_missing_or_browser_missing_is_explicit():
    from backend.app.integrations import playwright_capture as pc
    try:
        import playwright  # noqa: F401
    except ImportError:
        with pytest.raises(RuntimeError, match="playwright install"):
            pc.capture("http://localhost:3000/")
        return
    # Lib present but browsers may not be: either a clean dict or an explicit error.
    out = pc.capture("data:text/html,<title>t</title><p>hi</p>", out_dir="/tmp")
    assert out["url"].startswith("data:")
    assert "screenshot" in out and "dom_excerpt" in out


def test_safe_artifact_name_stable_prefix():
    from backend.app.integrations.playwright_capture import safe_artifact_name
    n1 = safe_artifact_name("http://a/")
    assert n1.startswith("shot-") and n1.endswith(".png")
