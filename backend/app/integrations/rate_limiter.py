"""Async sliding-window & per-host noise governor rate limiter for the safe HTTP replayer.

Enforces per-project, global, and per-host request-per-second limits, jitter,
and automatic exponential backoff on 429/503 responses.
"""
from __future__ import annotations

import asyncio
from collections import defaultdict
import random
import time

from backend.app.integrations.noise_profile import get_noise_profile


class RateLimiter:
    """Sliding-window rate limiter with per-project, global, and per-host noise-profile pacing."""

    def __init__(self, per_project_rps: float = 5.0, global_rps: float = 20.0) -> None:
        self.per_project_rps = per_project_rps
        self.global_rps = global_rps
        self._project_timestamps: dict[int, list[float]] = defaultdict(list)
        self._host_timestamps: dict[str, list[float]] = defaultdict(list)
        self._host_backoff_until: dict[str, float] = {}
        self._host_backoff_strikes: dict[str, int] = defaultdict(int)
        self._global_timestamps: list[float] = []
        self._lock = asyncio.Lock()

    def _clean_window(self, timestamps: list[float], window: float = 1.0) -> list[float]:
        """Remove timestamps older than the sliding window."""
        cutoff = time.monotonic() - window
        return [t for t in timestamps if t > cutoff]

    def record_status(self, host: str, status_code: int, profile_name: str = "balanced") -> float:
        """Record an HTTP response status for a host; triggers backoff on 429/503."""
        key = (host or "").strip().lower()
        if not key:
            return 0.0
        profile = get_noise_profile(profile_name)
        if status_code in (429, 503) and profile.backoff_base_s > 0:
            strikes = self._host_backoff_strikes[key] + 1
            self._host_backoff_strikes[key] = strikes
            delay = min(profile.backoff_base_s * (2 ** (strikes - 1)), profile.max_backoff_s)
            self._host_backoff_until[key] = time.monotonic() + delay
            return delay
        if 200 <= status_code < 400:
            self._host_backoff_strikes.pop(key, None)
            self._host_backoff_until.pop(key, None)
        return 0.0

    def host_stats(self, host: str) -> dict[str, float | int]:
        """Return current backoff strikes and remaining backoff seconds for a host."""
        key = (host or "").strip().lower()
        now = time.monotonic()
        until = self._host_backoff_until.get(key, 0.0)
        return {
            "strikes": self._host_backoff_strikes.get(key, 0),
            "backoff_remaining_s": round(max(0.0, until - now), 3),
        }

    async def acquire(
        self,
        project_id: int,
        host: str = "",
        profile_name: str = "balanced",
    ) -> float:
        """Wait until a request slot is available. Returns wait time in seconds."""
        profile = get_noise_profile(profile_name)
        host_key = (host or "").strip().lower()
        wait_total = 0.0

        async with self._lock:
            now = time.monotonic()

            self._global_timestamps = self._clean_window(self._global_timestamps)
            self._project_timestamps[project_id] = self._clean_window(
                self._project_timestamps[project_id]
            )
            if host_key:
                self._host_timestamps[host_key] = self._clean_window(
                    self._host_timestamps[host_key]
                )

            if len(self._global_timestamps) >= self.global_rps:
                wait = 1.0 - (now - self._global_timestamps[0])
                if wait > 0:
                    wait_total = max(wait_total, wait)

            proj_ts = self._project_timestamps[project_id]
            if len(proj_ts) >= self.per_project_rps:
                wait = 1.0 - (now - proj_ts[0])
                if wait > 0:
                    wait_total = max(wait_total, wait)

            if host_key and profile.name != "off" and profile.rps > 0:
                host_ts = self._host_timestamps[host_key]
                if len(host_ts) >= profile.rps:
                    wait = 1.0 - (now - host_ts[0])
                    if wait > 0:
                        wait_total = max(wait_total, wait)
                backoff_until = self._host_backoff_until.get(host_key, 0.0)
                if backoff_until > now:
                    wait_total = max(wait_total, backoff_until - now)

        if profile.name != "off" and profile.jitter_ms > 0 and host_key:
            wait_total += random.uniform(0.0, profile.jitter_ms / 1000.0)

        if wait_total > 0:
            await asyncio.sleep(wait_total)

        async with self._lock:
            now = time.monotonic()
            self._global_timestamps.append(now)
            self._project_timestamps[project_id].append(now)
            if host_key:
                self._host_timestamps[host_key].append(now)

        return wait_total

    def reset(self, project_id: int | None = None) -> None:
        """Reset rate limiter state."""
        if project_id is not None:
            self._project_timestamps.pop(project_id, None)
        else:
            self._project_timestamps.clear()
            self._host_timestamps.clear()
            self._host_backoff_until.clear()
            self._host_backoff_strikes.clear()
            self._global_timestamps.clear()


# Global singleton rate limiter
rate_limiter = RateLimiter()
