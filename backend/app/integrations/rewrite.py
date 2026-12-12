"""Traffic Tamper & Rewrite Rules Engine (inspired by ARTEX traffic/rewrite/).

Applies per-project TrafficRewriteRule entries to outgoing HTTP requests in the
safe replayer and recording proxy (headers, query parameters, and body).
"""
from __future__ import annotations

import fnmatch
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


def apply_rewrite_rules(
    rules: list[Any],
    url: str,
    method: str,
    headers: dict[str, str] | None = None,
    body: str = "",
) -> tuple[str, dict[str, str], str, list[str]]:
    """Apply matching enabled TrafficRewriteRule items.

    Returns (new_url, new_headers, new_body, applied_rule_names).
    """
    out_headers = dict(headers or {})
    out_body = body or ""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    meth = (method or "GET").upper()
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    applied: list[str] = []

    for r in rules:
        if not getattr(r, "enabled", True):
            continue
        r_method = (getattr(r, "method", "*") or "*").upper()
        if r_method != "*" and r_method != meth:
            continue
        h_pat = (getattr(r, "host_pattern", "*") or "*").lower()
        p_pat = getattr(r, "path_pattern", "*") or "*"
        if h_pat != "*" and not fnmatch.fnmatch(host, h_pat):
            continue
        if p_pat != "*" and not fnmatch.fnmatch(path, p_pat):
            continue

        target = (getattr(r, "target", "request_header") or "request_header").lower()
        key = getattr(r, "key", "") or ""
        val = getattr(r, "value", "") or ""
        if target == "request_header" and key:
            # Remove case-insensitive existing key before setting
            for existing_k in [k for k in out_headers if k.lower() == key.lower()]:
                del out_headers[existing_k]
            out_headers[key] = val
            applied.append(getattr(r, "name", "") or f"header:{key}")
        elif target == "query_param" and key:
            query_pairs = [(k, v) for k, v in query_pairs if k != key] + [(key, val)]
            applied.append(getattr(r, "name", "") or f"query:{key}")
        elif target == "request_body" and key:
            out_body = out_body.replace(key, val)
            applied.append(getattr(r, "name", "") or f"body:{key}")

    new_query = urlencode(query_pairs)
    new_url = urlunparse(parsed._replace(query=new_query))
    return new_url, out_headers, out_body, applied
