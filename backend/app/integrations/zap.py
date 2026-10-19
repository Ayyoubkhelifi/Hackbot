"""OWASP ZAP adapter: Automation Framework + API alert output -> import items.

ZAP risk/confidence are preserved as TOOL metadata only. They never become
verified severity — the evidence lifecycle decides that from proof.
Supports:
- ZAP API  /JSON/core/view/alerts  -> {"alerts": [...]}
- A bare JSON list of alert objects
- Single alert object
"""
from __future__ import annotations

from typing import Any

from backend.app.integrations.normalize import normalize_observation

_RISK = {"high": "high", "medium": "medium", "low": "low", "informational": "info", "info": "info"}


def zap_alert_to_import_item(alert: dict[str, Any], default_source: str = "zap") -> dict[str, Any]:
    url = str(alert.get("url") or alert.get("uri") or "")
    risk = _RISK.get(str(alert.get("risk", "")).lower(), "")
    confidence = str(alert.get("confidence", ""))
    name = str(alert.get("alert") or alert.get("name") or "zap-alert")
    obs = normalize_observation(
        source=default_source,
        target=url,
        operation=str(alert.get("method", "")),
        request_excerpt=str(alert.get("request", "")),
        response_excerpt=str(alert.get("response", "") or alert.get("evidence", "")),
        tool_severity=f"{risk}/{confidence}".strip("/"),
        error="" if url else f"skipped alert without url: {name}",
    )
    return {
        "url": url,
        "method": obs["operation"] or "GET",
        "request": obs["request_excerpt"],
        "response": f"[{name} risk={obs['tool_severity']}] {obs['response_excerpt']}"[:4000],
        "status": 0,
        "source": default_source,
        "role": "",
        "_skip": not url,
        "_skip_reason": obs["error"],
    }


def parse_zap_export(data: Any) -> list[dict[str, Any]]:
    """Return import-ready items, skipping (with reasons) alerts lacking a URL."""
    if isinstance(data, dict) and "alerts" in data:
        alerts = data["alerts"]
    elif isinstance(data, list):
        alerts = data
    elif isinstance(data, dict):
        alerts = [data]
    else:
        raise ValueError("ZAP export must be an object with 'alerts', a list, or one alert")
    items = [zap_alert_to_import_item(a) for a in alerts if isinstance(a, dict)]
    return [i for i in items if not i.pop("_skip", False)]
