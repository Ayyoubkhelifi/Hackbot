# ADR-002: Dual Agent Interface (Embedded In-App Orchestrator + External MCP Hub)

## Context
Security researchers utilize different tooling setups:
1. Some prefer a unified web GUI where they configure a target, click "Launch", and watch the agent operate live in a browser terminal.
2. Others prefer high-powered CLI agent environments like Claude Code, OpenCode, Codex, Cursor, or Windsurf.

Limiting AegisAI to only one modality either isolates the web dashboard from CLI tools or forces web users to leave the browser and manually orchestrate CLI prompts.

## Decision
We implement a **Dual Agent Architecture**:
1. **Embedded Agent Runner**: Built into FastAPI using an autonomous plan-and-act loop. Configured directly from the web UI and streamable via SSE.
2. **External MCP Server Bridge**: Exposes the exact same 13+ tools over Model Context Protocol (stdio & SSE) so that external clients (Claude Code, OpenCode, Codex) interact with the same workspace, database, and scope policy.
3. Both interfaces publish telemetry to the unified Async Event Bus, meaning external agent actions appear in real time on the web dashboard!

## Consequences
- **Positive**: Total user flexibility, universal tool support, no vendor lock-in, state synchronization between browser and external CLI agents.
- **Negative**: Requires maintaining both internal agent prompts and external MCP tool schemas in sync.
