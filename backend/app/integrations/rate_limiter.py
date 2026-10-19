"""Async sliding-window rate limiter for the safe HTTP replayer.

Enforces per-project and global request-per-second limits to prevent
overwhelming targets during authorized security testing.
"""
from __future__ import annotations

import asyncio
import time
from collections import defaultdict


class RateLimiter:
    """Sliding-window rate limiter with per-project and global limits."""

    def __init__(self, per_project_rps: float = 5.0, global_rps: float = 20.0) -> None:
        self.per_project_rps = per_project_rps
        self.global_rps = global_rps
        self._project_timestamps: dict[int, list[float]] = defaultdict(list)
        self._global_timestamps: list[float] = []
        self._lock = asyncio.Lock()

    def _clean_window(self, timestamps: list[float], window: float = 1.0) -> list[float]:
        """Remove timestamps older than the sliding window."""
        cutoff = time.monotonic() - window
        return [t for t in timestamps if t > cutoff]

    async def acquire(self, project_id: int) -> float:
        """Wait until a request slot is available. Returns wait time in seconds."""
        wait_total = 0.0
        async with self._lock:
            now = time.monotonic()

            # Clean old timestamps
            self._global_timestamps = self._clean_window(self._global_timestamps)
            self._project_timestamps[project_id] = self._clean_window(
                self._project_timestamps[project_id]
            )

            # Check global limit
            if len(self._global_timestamps) >= self.global_rps:
                oldest = self._global_timestamps[0]
                wait = 1.0 - (now - oldest)
                if wait > 0:
                    wait_total = max(wait_total, wait)

            # Check per-project limit
            proj_ts = self._project_timestamps[project_id]
            if len(proj_ts) >= self.per_project_rps:
                oldest = proj_ts[0]
                wait = 1.0 - (now - oldest)
                if wait > 0:
                    wait_total = max(wait_total, wait)

        if wait_total > 0:
            await asyncio.sleep(wait_total)

        # Record the timestamp after waiting
        async with self._lock:
            now = time.monotonic()
            self._global_timestamps.append(now)
            self._project_timestamps[project_id].append(now)

        return wait_total

    def reset(self, project_id: int | None = None) -> None:
        """Reset rate limiter state."""
        if project_id is not None:
            self._project_timestamps.pop(project_id, None)
        else:
            self._project_timestamps.clear()
            self._global_timestamps.clear()


# Global singleton rate limiter
rate_limiter = RateLimiter()
