# ADR-001: Modular Monolith Architecture vs. Microservices

## Context
AegisAI is an academic graduation project that combines REST APIs, background agent orchestration, MCP tool protocols, database persistence, and a React frontend. A microservices architecture (e.g. separating the agent runner, MCP server, scope engine, and database into distinct containers) would introduce significant deployment friction, network latency, distributed transaction complexity, and fragile inter-process communication.

## Decision
We adopt a **Modular Monolith** pattern built with FastAPI and SQLModel:
- All core domains (`scope`, `investigations`, `evidence`, `prioritization`, `reporting`, `audit`, `agent`, `mcp`) reside in a single Python package (`backend/app`).
- The database is managed via SQLite in local development and PostgreSQL in containerized environments.
- The MCP server runs either as an in-process tool dispatcher or via stdio subprocess calling the local backend REST endpoints.

## Consequences
- **Positive**: Extremely fast development iteration, shared in-memory event bus, zero distributed network failures, simplified local testing with `pytest`, trivial deployment.
- **Negative**: Long-running synchronous CPU-bound operations must use background tasks to avoid blocking the FastAPI event loop.
