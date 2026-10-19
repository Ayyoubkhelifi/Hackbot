"""Nuclei vulnerability scanner adapter for AegisAI.
Parses Nuclei JSON and JSONL output streams into normalized import observations and findings.
"""
from __future__ import annotations

import json
from typing import Any

from backend.app.integrations.normalize import normalize_observation


def parse_nuclei_item(item: dict[str, Any]) -> dict[str, Any]:
    """Convert a single Nuclei JSON finding object into a normalized import item."""
    url = str(item.get("matched-at") or item.get("host") or item.get("url") or "")
    info = item.get("info") if isinstance(item.get("info"), dict) else {}
    template_id = str(item.get("template-id") or item.get("templateID") or "nuclei-finding")
    name = str(info.get("name") or template_id)
    severity = str(info.get("severity") or item.get("severity") or "info").lower()
    desc = str(info.get("description") or "")
    extracted = item.get("extracted-results") or []

    req = str(item.get("request") or item.get("curl-command") or "")
    res = str(item.get("response") or "")

    details_parts = [f"[{template_id} severity={severity}] {name}"]
    if desc:
        details_parts.append(f"Desc: {desc}")
    if extracted:
        details_parts.append(f"Extracted: {extracted}")
    if res:
        details_parts.append(f"Response: {res[:2000]}")

    obs = normalize_observation(
        source="nuclei",
        target=url,
        operation="GET",
        tool_severity=severity,
        request_excerpt=req,
        response_excerpt="\n".join(details_parts)[:4000],
    )

    return {
        "url": url,
        "method": "GET",
        "request": obs["request_excerpt"],
        "response": obs["response_excerpt"],
        "status": 0,
        "source": "nuclei",
        "role": "",
        "template_id": template_id,
        "severity": severity,
    }


def parse_nuclei_export(raw_text_or_data: Any) -> list[dict[str, Any]]:
    """Parse Nuclei output formatted as JSON array, single JSON object, or JSON-Lines text."""
    items: list[dict[str, Any]] = []

    if isinstance(raw_text_or_data, str):
        # Handle JSONL (one JSON object per line) or full JSON document
        cleaned = raw_text_or_data.strip()
        if cleaned.startswith("[") and cleaned.endswith("]"):
            try:
                parsed = json.loads(cleaned)
                return [parse_nuclei_item(x) for x in parsed if isinstance(x, dict)]
            except Exception:
                pass

        for line in cleaned.splitlines():
            line_str = line.strip()
            if not line_str:
                continue
            try:
                obj = json.loads(line_str)
                if isinstance(obj, dict):
                    items.append(parse_nuclei_item(obj))
            except Exception:
                continue
    elif isinstance(raw_text_or_data, list):
        items = [parse_nuclei_item(x) for x in raw_text_or_data if isinstance(x, dict)]
    elif isinstance(raw_text_or_data, dict):
        items = [parse_nuclei_item(raw_text_or_data)]

    return [i for i in items if i.get("url")]
