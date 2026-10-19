"""Global kill switch: one flag halts every active run.

When engaged, recon launches, skill runs, agent launches, replays, and
differential replays refuse immediately. The flag is in-process + audited;
operators hit POST /admin/kill to engage and POST /admin/resume to clear.
"""
from __future__ import annotations

_STATE = {"killed": False, "reason": "", "by": ""}


def engage(reason: str = "", by: str = "operator") -> dict:
    _STATE.update(killed=True, reason=reason[:300], by=by[:80])
    return dict(_STATE)


def release() -> dict:
    _STATE.update(killed=False, reason="", by="")
    return dict(_STATE)


def status() -> dict:
    return dict(_STATE)


def check() -> tuple[bool, str]:
    """Return (allowed, reason) for any active operation."""
    if _STATE["killed"]:
        return False, f"kill-switch-engaged:{_STATE['reason'] or 'operator-halt'}"
    return True, "kill-switch-clear"
