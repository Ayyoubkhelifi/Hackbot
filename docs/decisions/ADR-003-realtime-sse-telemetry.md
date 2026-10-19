# ADR-003: Real-Time Telemetry via Server-Sent Events (SSE)

## Context
The user requested: *"see all ai progress, activity logs clearly and easily and live"*.
We evaluated WebSockets vs Server-Sent Events (SSE) for streaming the agent's live reasoning, tool executions, HTTP exchanges, and findings from the backend to the frontend terminal.

## Decision
We select **Server-Sent Events (SSE)** via `text/event-stream` on `GET /api/projects/{id}/agent/live-stream`:
1. Agent telemetry is primarily unidirectional (server → client).
2. SSE works natively over HTTP/1.1 and HTTP/2 without protocol upgrades, firewall friction, or custom proxy configuration.
3. Native browser `EventSource` handles automatic reconnects, backoff, and event type parsing effortlessly.
4. Client commands (pause, stop, human approval) are sent over standard idempotent REST POST calls (`POST /api/projects/{id}/agent/approve`).

## Consequences
- **Positive**: Simple implementation in FastAPI (`sse-starlette` or native streaming responses), native browser support, lower memory overhead, excellent proxy compatibility.
- **Negative**: Unidirectional stream only; interactive approvals require separate REST POST requests (which is desirable for RESTful idempotence and audit logging).
