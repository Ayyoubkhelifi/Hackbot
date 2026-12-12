"""Real-time telemetry event bus for AegisAI agent and MCP runs.
Streams thoughts, tool calls, HTTP exchanges, and finding state changes via SSE.
"""
from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from datetime import datetime, timezone
import json
from typing import Any, AsyncIterator
import uuid


class AsyncEventBus:
    """In-memory pub-sub event bus with replay history per project."""

    def __init__(self, max_history: int = 200) -> None:
        self.max_history = max_history
        self._history: dict[int, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=self.max_history))
        self._subscribers: dict[int, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def publish(self, project_id: int, event_type: str, data: Any) -> dict[str, Any]:
        """Broadcast an event to all active project subscribers and record to history."""
        payload = {
            "id": f"evt-{uuid.uuid4().hex[:8]}",
            "project_id": project_id,
            "type": event_type,
            "data": data,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        
        # Append to historical buffer
        self._history[project_id].append(payload)

        # Notify active subscriber queues
        queues = list(self._subscribers.get(project_id, set()))
        for q in queues:
            try:
                q.put_nowait(payload)
            except Exception:
                pass
        
        return payload

    async def subscribe(
        self,
        project_id: int,
        replay_history: bool = True,
        since_id: str = "",
    ) -> AsyncIterator[dict[str, Any]]:
        """Subscribe to live project telemetry, optionally replaying recent history or from since_id."""
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1000)

        # Register queue
        self._subscribers[project_id].add(q)

        try:
            # Replay recent history first (or only events after since_id)
            if replay_history and project_id in self._history:
                history_list = list(self._history[project_id])
                if since_id:
                    seen = False
                    for idx, item in enumerate(history_list):
                        if item.get("id") == since_id:
                            history_list = history_list[idx + 1 :]
                            seen = True
                            break
                    if not seen:
                        history_list = history_list[-20:]
                for past_event in history_list:
                    yield past_event

            # Yield new live events
            while True:
                event = await q.get()
                yield event
        finally:
            if project_id in self._subscribers and q in self._subscribers[project_id]:
                self._subscribers[project_id].remove(q)

    def get_history(self, project_id: int, limit: int = 100) -> list[dict[str, Any]]:
        """Retrieve recent events from the in-memory ring buffer."""
        items = list(self._history.get(project_id, []))
        return items[-limit:]

    def clear(self, project_id: int | None = None) -> None:
        """Clear historical buffers."""
        if project_id is not None:
            self._history.pop(project_id, None)
        else:
            self._history.clear()


# Global singleton event bus
event_bus = AsyncEventBus()
