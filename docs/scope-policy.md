# Scope policy

## Rules
1. Every project needs explicit allow rules before any active work.
2. URL normalization first (lowercase scheme/host, drop default ports/fragments,
   collapse `//`, keep query). Unparseable URL = blocked.
3. Excludes evaluated before allows. Any exclude match = blocked.
4. No allow match = blocked (`default-deny:no-allow-rule`). Ambiguity = blocked.
5. Redirects/secondary fetches: each hop checked (`validate_redirect_chain`).
   One blocked hop blocks the chain.
6. Scope text records `source` (program page + date). Rule changes are audit-logged.
7. Lab and bounty work live in separate projects. Lab rules cover `localhost:*`
   only; lab evidence must never leak into bounty reports.

## Enforcement points (all backend, all tested)
- `POST /projects/{id}/import` — per-item check, blocked items counted + logged.
- `GET /projects/{id}/scope-check` — read-only decision + rule name.
- `record_observation` (MCP) and CLI `check`/`import` — same routes, same gates.
- Playwright capture runs only after a scope-check + Tier B/C approval.

## Approval tiers
- **A read-only:** search, context, diff of captured evidence — auto-allow if in-scope.
- **B low-risk state-changing:** second-account replay, lab XSS probe — one-click approval.
- **C high-risk:** SSRF/SSTI/time-based SQLi/scans/outbound callbacks — explicit
  params + human approval + rate limit + audit. Never via MCP unattended.
