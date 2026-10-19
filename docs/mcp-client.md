# MCP client setup (OpenCode / Claude Code / Codex)

1. Start the backend: `uvicorn backend.app.main:app --port 8000`
2. Register this command-based MCP server in your client config:

```json
{
  "mcpServers": {
    "aegisai": {
      "command": "python",
      "args": ["-m", "backend.app.mcp.server", "--base", "http://localhost:8000", "--client", "opencode"],
      "cwd": "C:\\Users\\Ayoub\\StudioProjects\\hackbot"
    }
  }
}
```

Use `--client <name>` (or `AEGISAI_CLIENT` env) so the human sees WHO acts
in the live dashboard (opencode, claude-code, codex, ...).

3. The client gets 14 tools (see `GET /mcp/tools` for the live list):
read/plan — `get_project_context`, `list_scope_rules`, `search_endpoints`,
`get_endpoint_details`, `get_test_history`, `request_test_plan`,
`evaluate_scope`, `draft_finding_report`;
write — `record_observation`, `create_hypothesis`, `attach_evidence`,
`update_hypothesis_status`, `start_hunt` (new projects only),
`report_thought` (narrate reasoning for the live dashboard).

To hunt with an agent, paste the `HUNT.md` playbook from the repo root into
its chat after filling in your authorized target.

## Live visibility (the human watches everything)

- Every MCP tool call streams to the dashboard Live Mission tab
  (🤖 client badge, tool + args + result + ms) via `POST /mcp/events` —
  the MCP server runs in its own process, so this HTTP bridge (not the
  in-memory bus) is what carries cross-process telemetry, plus an audit row.
- `report_thought` posts the agent's reasoning as `thought` events — agents
  must narrate as they work (enforced by `HUNT.md`, rule 3b).
- Direct-REST agents: send `X-AI-Client: <name>` and every write is tagged
  `ext:<name>` in audit + `external_api` in the live stream.
  `GET /mcp/activity?project_id=N` is the polling fallback for recent
  external activity.
- Payloads are size-capped (4KB) and secret-redacted (key prefixes, bearer
  tokens, PEM blocks) before they touch telemetry or audit.

Safety properties (asserted in `backend/tests/test_mcp.py`):
- No scope-mutation tool, no shell/filesystem tool.
- `openWorldHint=False` and `destructiveHint=False` on every tool — MCP never
  fetches URLs itself; only the backend performs policy-checked requests.
- `update_hypothesis_status` returns `{"blocked": true, ...}` instead of
  confirming when tier evidence or human review is missing.
