"""Burp Suite adapter: XML export and JSON proxy history parser for AegisAI.
Normalizes Burp observations, extracts in-scope endpoints, and redacts sensitive credentials.
"""
from __future__ import annotations

import base64
from typing import Any
import xml.etree.ElementTree as ET

from backend.app.integrations.normalize import normalize_observation


def parse_burp_xml(xml_content: str) -> list[dict[str, Any]]:
    """Parse Burp Suite XML export (<items><item>...) into normalized import items."""
    items: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_content)
    except Exception as e:
        raise ValueError(f"Invalid Burp XML: {e}")

    for item in root.findall(".//item"):
        url = (item.findtext("url") or "").strip()
        method = (item.findtext("method") or "GET").strip().upper()
        status_str = (item.findtext("status") or "0").strip()
        try:
            status_code = int(status_str)
        except ValueError:
            status_code = 0

        # Handle potential base64 encoded request/response
        req_elem = item.find("request")
        req_text = ""
        if req_elem is not None:
            raw_req = req_elem.text or ""
            if req_elem.get("base64") == "true":
                try:
                    req_text = base64.b64decode(raw_req).decode("utf-8", errors="replace")
                except Exception:
                    req_text = raw_req
            else:
                req_text = raw_req

        res_elem = item.find("response")
        res_text = ""
        if res_elem is not None:
            raw_res = res_elem.text or ""
            if res_elem.get("base64") == "true":
                try:
                    res_text = base64.b64decode(raw_res).decode("utf-8", errors="replace")
                except Exception:
                    res_text = raw_res
            else:
                res_text = raw_res

        if not url:
            host = item.findtext("host") or ""
            path = item.findtext("path") or ""
            port = item.findtext("port") or ""
            proto = item.findtext("protocol") or "http"
            if host:
                port_part = f":{port}" if port and port not in ("80", "443") else ""
                url = f"{proto}://{host}{port_part}{path}"

        if url:
            obs = normalize_observation(
                source="burp_xml",
                target=url,
                operation=method,
                status_code=status_code,
                request_excerpt=req_text,
                response_excerpt=res_text,
            )
            items.append({
                "url": url,
                "method": method,
                "request": obs["request_excerpt"],
                "response": obs["response_excerpt"],
                "status": status_code,
                "source": "burp_xml",
                "role": "",
            })

    return items


def parse_burp_json(data: Any) -> list[dict[str, Any]]:
    """Parse Burp JSON proxy export or repeater exchange list."""
    if isinstance(data, dict) and "exchanges" in data:
        raw_items = data["exchanges"]
    elif isinstance(data, list):
        raw_items = data
    elif isinstance(data, dict):
        raw_items = [data]
    else:
        raise ValueError("Burp JSON must be a list of items or an object with 'exchanges'")

    items: list[dict[str, Any]] = []
    for it in raw_items:
        if not isinstance(it, dict):
            continue
        url = str(it.get("url") or "")
        method = str(it.get("method") or "GET").upper()
        status = int(it.get("status") or 0)
        req = str(it.get("request") or "")
        res = str(it.get("response") or "")

        if url:
            obs = normalize_observation(
                source="burp_json",
                target=url,
                operation=method,
                status_code=status,
                request_excerpt=req,
                response_excerpt=res,
            )
            items.append({
                "url": url,
                "method": method,
                "request": obs["request_excerpt"],
                "response": obs["response_excerpt"],
                "status": status,
                "source": "burp_json",
                "role": str(it.get("role") or ""),
            })

    return items
