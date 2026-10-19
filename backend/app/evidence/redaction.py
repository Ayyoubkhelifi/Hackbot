"""Default secret/PII redaction. Records what was redacted, never logs originals."""
from __future__ import annotations

import re
from typing import Any

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("authorization_header", re.compile(r"(?im)^(authorization:\s*bearer\s+)([^\s]+)")),
    ("cookie_header", re.compile(r"(?im)^(cookie:\s*)(.+)")),
    ("set_cookie_header", re.compile(r"(?im)^(set-cookie:\s*)(.+)")),
    ("api_key_json", re.compile(r'(?i)("api[_-]?key"\s*:\s*")[^"]+(")')),
    ("password_json", re.compile(r'(?i)("password"\s*:\s*")[^"]+(")')),
    ("token_json", re.compile(r'(?i)("(?:access|refresh|session|auth)[_-]?token"\s*:\s*")[^"]+(")')),
    ("bearer_token", re.compile(r"(?i)\bearer\s+[A-Za-z0-9\-._~+/]+=*")),
    ("api_key_prefix", re.compile(r"\b((?:sk-ant|sk-proj|sk-|AIza|ghp_|gho_|xox[bap]-|AKIA)[A-Za-z0-9\-_]{8,})\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

_REDACTED = "[REDACTED]"


def redact_text(text: str) -> tuple[str, list[str]]:
    """Return (redacted_text, operations). Idempotent, safe on empty input."""
    if not text:
        return text, []
    ops: list[str] = []
    out = text
    for name, rx in _PATTERNS:
        if rx.search(out):
            ops.append(name)
            # Use a function replacement to avoid group-reference issues.
            out = rx.sub(lambda m, n=name: _replace(m, n), out)
    return out, ops


def _replace(m: re.Match, name: str) -> str:
    # Keep JSON key / header-name groups so structure stays readable, drop the secret.
    if name in ("authorization_header", "api_key_json", "password_json", "token_json"):
        return f"{m.group(1)}{_REDACTED}"
    if name in ("cookie_header", "set_cookie_header"):
        return f"{m.group(1)}{_REDACTED}"
    return _REDACTED


def redact_dict(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    ops: list[str] = []
    out: dict[str, Any] = {}
    sensitive_keys = {"authorization", "cookie", "set-cookie", "api_key", "apikey",
                      "password", "passwd", "secret", "token", "sessionid"}
    for k, v in data.items():
        if k.lower() in sensitive_keys:
            out[k] = _REDACTED
            ops.append(f"key:{k}")
        elif isinstance(v, str):
            r, o = redact_text(v)
            out[k] = r
            ops.extend(o)
        elif isinstance(v, dict):
            r, o = redact_dict(v)
            out[k] = r
            ops.extend(o)
        else:
            out[k] = v
    return out, sorted(set(ops))
