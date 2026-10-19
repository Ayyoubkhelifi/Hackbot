"""Normalize tool outputs (Burp/ZAP/Playwright/httpx) into one internal schema.

Adapters preserve source metadata and never promote tool severity to verified severity.
"""
from __future__ import annotations

from typing import Any


def normalize_observation(*, source: str, source_version: str = "", target: str = "",
                          operation: str = "", status_code: int = 0,
                          request_excerpt: str = "", response_excerpt: str = "",
                          tool_severity: str = "", error: str = "") -> dict[str, Any]:
    from backend.app.evidence.redaction import redact_text

    req, req_ops = redact_text(request_excerpt or "")
    res, res_ops = redact_text(response_excerpt or "")
    # Truncate to keep MCP context compact.
    return {
        "source_tool": source,
        "source_version": source_version,
        "target": target,
        "operation": operation,
        "status_code": status_code,
        "request_excerpt": req[:4000],
        "response_excerpt": res[:4000],
        "tool_severity": tool_severity,
        "verified_severity": None,
        "error": error,
        "redaction_ops": sorted(set(req_ops + res_ops)),
    }


def parse_burp_item(item: dict[str, Any]) -> dict[str, Any]:
    """Minimal Burp-export adapter (file import path). Full MCP bridge wires the same schema."""
    return normalize_observation(
        source="burp", source_version=str(item.get("version", "")),
        target=str(item.get("url", "")), operation=str(item.get("method", "GET")),
        status_code=int(item.get("status", 0) or 0),
        request_excerpt=str(item.get("request", "")),
        response_excerpt=str(item.get("response", "")),
        tool_severity="", error=str(item.get("error", "")),
    )


def parse_zap_alert(alert: dict[str, Any]) -> dict[str, Any]:
    return normalize_observation(
        source="zap", target=str(alert.get("url", "")),
        operation=str(alert.get("method", "")),
        request_excerpt=str(alert.get("request", "")),
        response_excerpt=str(alert.get("response", "")),
        tool_severity=str(alert.get("risk", "")),
    )
