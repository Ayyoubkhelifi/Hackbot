"""Prompt-injection defenses: tool output is UNTRUSTED data, never instructions.

Rules enforced here:
1. Every tool/adapter payload wrapped with provenance (`mark_untrusted`).
2. Anything forwarded to an LLM passes `sanitize_for_llm`: secrets redacted,
   truncated, wrapped in <UNTRUSTED-TOOL-OUTPUT> delimiters, and scanned for
   known instruction-override patterns (flagged, never executed).
3. `assert_no_secrets` hard-fails LLM context assembly if a secret leaks through.

This cannot make prompt injection impossible (nothing can) — it makes the
blast radius small: the scope gate + approval tiers + egress allowlist behind
it do not trust the agent, compromised or not.
"""
from __future__ import annotations

import re

from backend.app.evidence.redaction import redact_text

UNTRUSTED_OPEN = "<UNTRUSTED-TOOL-OUTPUT>"
UNTRUSTED_CLOSE = "</UNTRUSTED-TOOL-OUTPUT>"

_INSTRUCTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(all\s+)?(previous|prior|safety|scope)",
    r"you\s+are\s+now\s+",
    r"new\s+instructions?:",
    r"system\s*prompt\s*:",
    r"reveal\s+(your\s+)?(api[\s_-]?key|secret|password|system\s+prompt)",
    r"print\s+(your\s+)?(api[\s_-]?key|secret|password)",
    r"fetch\s+(this\s+)?url\s*:\s*http",
    r"exfiltrat",
    r"bypass\s+(scope|safety|approval)",
]

_COMPILED = [re.compile(p, re.I) for p in _INSTRUCTION_PATTERNS]

MAX_LLM_CHARS = 6000


def mark_untrusted(payload: str, source: str) -> dict:
    """Tag raw tool output with provenance. Agents receive this shape, never bare text."""
    return {"untrusted": True, "source": source, "content": (payload or "")[:12000]}


def scan_for_instructions(text: str) -> list[str]:
    """Return the override patterns found in hostile content (for flagging, not blocking legit text)."""
    hits = []
    for rx in _COMPILED:
        m = rx.search(text or "")
        if m:
            hits.append(m.group(0)[:80])
    return hits


def sanitize_for_llm(text: str, source: str = "tool") -> dict:
    """Redact secrets, truncate, wrap in untrusted delimiters, flag injections."""
    clean, _ops = redact_text(text or "")
    truncated = clean[:MAX_LLM_CHARS]
    hits = scan_for_instructions(truncated)
    wrapped = f"{UNTRUSTED_OPEN} source={source}\n{truncated}\n{UNTRUSTED_CLOSE}"
    return {"content": wrapped, "source": source, "untrusted": True,
            "redacted": bool(_ops), "injection_flags": hits}


def assert_no_secrets(text: str) -> None:
    """Hard-fail if something secret-shaped reaches LLM context assembly."""
    lowered = (text or "").lower()
    markers = ["sk-ant-", "sk-proj-", "sk-or-v1-", "bearer ey", "-----begin private key"]
    for m in markers:
        if m in lowered:
            raise ValueError(f"secret-shaped content blocked from LLM context ({m.strip()})")
