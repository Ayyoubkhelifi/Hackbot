"""Agent Reliability Guards & Interception Rule Engine (inspired by ARTEX failloop.go & intercept/argv.go).

1. FailLoopDetector: detects when an agent calls the same tool with identical
   canonical input and gets the same deterministic error >= threshold times.
2. InterceptionRuleEngine: evaluates operator approval rules by `string`, `regex`,
   or fail-closed `argv_prefix` (rejecting pipes, subshells, redirections, and
   wrapper commands).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import shlex
from typing import Any

_WRAPPER_COMMANDS = frozenset({
    "command", "builtin", "env", "exec", "eval", "sudo", "sh", "bash", "zsh", "cmd", "powershell", "pwsh",
})
_COMPOUND_CHARS = ("|", "&", ";", ">", "<", "`", "$(", "${", "\n", "\r")


def canonical_tool_input(raw_input: Any) -> str:
    """Normalize tool input to a stable canonical string."""
    if isinstance(raw_input, str):
        try:
            parsed = json.loads(raw_input)
            return json.dumps(parsed, sort_keys=True, separators=(",", ":"))
        except Exception:
            return " ".join(raw_input.split())
    try:
        return json.dumps(raw_input, sort_keys=True, separators=(",", ":"))
    except Exception:
        return " ".join(str(raw_input).split())


@dataclass(frozen=True)
class FailLoopAlert:
    tool: str
    count: int
    message: str


class FailLoopDetector:
    """Watches for repeated identical deterministic tool failures."""

    def __init__(self, threshold: int = 3) -> None:
        self.threshold = max(1, threshold)
        self._fails: dict[str, int] = {}

    def record_result(self, tool_name: str, tool_input: Any, output: str, is_error: bool) -> FailLoopAlert | None:
        canon_in = canonical_tool_input(tool_input)
        prefix = f"{tool_name}\x00{canon_in}\x00"
        if not is_error:
            for k in [key for key in self._fails if key.startswith(prefix)]:
                del self._fails[k]
            return None

        err_hash = hashlib.sha256((output or "").strip().encode("utf-8")).hexdigest()[:16]
        key = prefix + err_hash
        self._fails[key] = self._fails.get(key, 0) + 1
        count = self._fails[key]
        if count >= self.threshold:
            return FailLoopAlert(
                tool=tool_name,
                count=count,
                message=(
                    f"Failure loop detected: {tool_name} returned the same error {count} times "
                    "for identical input; stop retrying and change approach or ask operator."
                ),
            )
        return None


class PollLoopDetector:
    """Watches for repeated identical status/read calls with unchanged output."""

    def __init__(self, threshold: int = 4) -> None:
        self.threshold = max(2, threshold)
        self._polls: dict[str, int] = {}

    def record_poll(self, tool_name: str, tool_input: Any, output: str) -> FailLoopAlert | None:
        canon_in = canonical_tool_input(tool_input)
        out_hash = hashlib.sha256((output or "").strip().encode("utf-8")).hexdigest()[:16]
        key = f"{tool_name}\x00{canon_in}\x00{out_hash}"
        self._polls[key] = self._polls.get(key, 0) + 1
        count = self._polls[key]
        if count >= self.threshold:
            return FailLoopAlert(
                tool=tool_name,
                count=count,
                message=(
                    f"Poll loop detected: {tool_name} returned identical output {count} times "
                    "for identical input; move to another target or ask operator."
                ),
            )
        return None


def parse_simple_command(command: str) -> list[str] | None:
    """Parse a shell command strictly as a single simple command.

    Returns argv tokens, or None if the command contains compound operators,
    redirections, substitutions, or wrapper programs.
    """
    cmd = (command or "").strip()
    if not cmd:
        return None
    for tok in _COMPOUND_CHARS:
        if tok in cmd:
            return None
    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError:
        return None
    if not tokens:
        return None
    prog = os.path.basename(tokens[0]).lower()
    if prog in _WRAPPER_COMMANDS:
        return None
    return tokens


def match_argv_prefix(pattern_json: str, command: str) -> bool:
    """Match an argv_prefix rule (JSON array of 1..8 tokens) against a simple command."""
    tokens = parse_simple_command(command)
    if not tokens:
        return False
    try:
        prefix = json.loads(pattern_json)
    except Exception:
        return False
    if not isinstance(prefix, list) or not (1 <= len(prefix) <= 8):
        return False
    if len(tokens) < len(prefix):
        return False
    # Compare program basename for token 0, exact match for subcommands
    prog_actual = os.path.basename(tokens[0]).lower()
    prog_rule = os.path.basename(str(prefix[0])).lower()
    if prog_actual != prog_rule:
        return False
    for i in range(1, len(prefix)):
        if tokens[i] != str(prefix[i]):
            return False
    return True


def evaluate_interception(rules: list[Any], command_or_text: str) -> dict[str, Any]:
    """Evaluate interception rules against a command/action string.

    Priority: deny > ask > allow > default.
    """
    text = command_or_text or ""
    matched: list[tuple[int, Any]] = []
    priority = {"deny": 3, "ask": 2, "allow": 1}

    for r in rules:
        if not getattr(r, "enabled", True):
            continue
        mtype = (getattr(r, "match_type", "") or "").lower()
        pat = getattr(r, "pattern", "") or ""
        action = (getattr(r, "action", "ask") or "ask").lower()
        if action not in priority:
            continue

        hit = False
        if mtype == "string":
            hit = bool(pat) and pat in text
        elif mtype == "regex":
            try:
                hit = bool(pat) and bool(re.search(pat, text))
            except re.error:
                hit = False
        elif mtype == "argv_prefix":
            hit = match_argv_prefix(pat, text)

        if hit:
            matched.append((priority[action], r))

    if not matched:
        return {"decision": "default", "decided_by": "system", "rule_id": None, "rule_name": ""}

    matched.sort(key=lambda item: item[0], reverse=True)
    winner = matched[0][1]
    return {
        "decision": winner.action.lower(),
        "decided_by": "rule",
        "rule_id": getattr(winner, "id", None),
        "rule_name": getattr(winner, "name", "") or winner.pattern,
    }
