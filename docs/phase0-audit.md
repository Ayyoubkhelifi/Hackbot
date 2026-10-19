# Phase 0 — Audit: what to keep, what to rewrite

> Requested as roadmap phase 0: OpenCode audits the current app and decides
> what survives. Verdict below, with reasons. Canonical loop: `WORKFLOW.md`.

## Keep (proven, tested, load-bearing)

| Subsystem | Why it stays |
|---|---|
| `scope/engine.py` + redirect-chain validation | Authoritative default-deny gate; 100% of active paths route through it. Hardened in place (boundary-aware wildcards, DNS/egress in replayer) rather than rewritten. |
| Tier-gated hypothesis lifecycle + human-review gate | The thesis core (Facts ≠ Hypotheses ≠ Findings). `max_auto_status` + evidence checklist enforced in backend. |
| MCP 13-tool surface + telemetry bridge | External agents (OpenCode/Claude/Codex) already hunt through it; aliases added, contract frozen. |
| Attack-surface inventory (assets/endpoints/params) + ingest choke point | Single normalization path for Burp/ZAP/nuclei/openapi/graphql — the app-model layer builds on it. |
| Playbook registry + operator overrides | Planning content with revision tracking; skills execute, playbooks advise. No duplication. |
| Redaction + audit ledger + report generator | Extended (Intigriti template), not replaced. |
| Eval benchmark suite (10 tasks) | Becomes the regression harness with job replay added. |

## Rewritten / replaced

| Was | Now | Reason |
|---|---|---|
| In-memory `RUNS` dict + orchestrator-only state | Persisted `jobs` / `job_events` | Crash recovery, resume, replay, cross-restart timelines. |
| Python-dict-only "skills" (playbooks did everything) | Declarative `skills/*.yaml` + runner | Executable skills with preconditions, scope-checked steps, verification hooks; 12 skills named. |
| Single-shot recon runs | + `recon_profiles` + `watchers` | Saved profiles per project + scheduled diff alerts. |
| No auth, no sessions | `RoleCredential` vault (Fernet) + `LoginMacro` + role-differential | Real bugs need logged-in state; agents never see passwords. |
| Implicit trust of tool output | `safety/` (untrusted tags, sanitize, sandbox, egress) | Prompt-injection blast-radius reduction. |
| Naive hostname matching | Boundary-aware wildcards + DNS/CNAME/IP checks + program policy | CDN/shared-hosting/DNS-flip handling. |
| No budgets, no cost control | `ProjectBudget` + triage/reasoning routing + summary endpoints | 50k subdomains never meet the strong model unfiltered. |

## Explicitly NOT built (honest cuts)

- External disclosed-report search (HackerOne Hacktivity scraping) — manual step; local novelty check is deterministic.
- Automatic bounty submission — manual submission only, always.
- Public OOB collaborator infrastructure — token/listener interface is stable; public DNS capture is deployment work.
- Multi-user RBAC, Postgres migration, SQLCipher at-rest encryption — interfaces ready (`HACKBOT_VAULT_KEY`, audit ledger), deployments later.
- Docker as a dependency — CLI-probed, local hardened sandbox is the default.
