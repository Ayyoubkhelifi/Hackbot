# Threat model (AegisAI itself)

Scope: the workspace application, not the lab targets. Lab targets have their
own authorization (local Juice Shop / crAPI, separate projects from bounty work).

## STRIDE
- **Spoofing:** single-researcher v1, no auth on API — must run on localhost or
  behind auth. Multi-user + API keys are explicit future work; audit records
  an `actor` string per action today.
- **Tampering:** audit table has no write routes; scope rules change only via
  explicit researcher action, never model input (no MCP scope-mutation tool —
  asserted in `test_mcp.py`). DB file permissions = OS-level control.
- **Repudiation:** every scope decision, import block, transition, and report
  writes an `audit_events` row with actor/action/target/result.
- **Information disclosure:** default redaction (auth headers, cookies,
  api_key/password/token JSON, bearer tokens, private keys, emails) applied to
  observations, evidence refs, logs (`RedactingFilter`), and reports. Originals
  never stored; excerpts truncated (4k request/response, 2k refs).
- **Denial of service:** artifact size cap (`MAX_ARTIFACT_BYTES`), excerpt
  truncation, rate-limit setting scaffold, global pause convention via project
  `status` (paused/archived stops active work).
- **Elevation:** Tier A/B/C approval model; Tier-C (SSRF/SSTI/time-SQLi/scan)
  requires explicit params + human approval + audit. MCP `destructiveHint=False`
  on all tools; no shell/filesystem tool exists.

## Untrusted inputs (all treated as data, never instructions)
HTTP responses, scanner JSON, browser DOM, imported files, AI-client arguments.
Controls: server-side arg validation, scope re-check per hop, redaction before
storage/prompt, tool schemas with min permissions, confirmation for state change.

## Residual risks (stated in thesis, not hidden)
URL canonicalization edge cases, single-user auth gap, SQLite file access =
DB access, model hallucination outside gates. Each has a test or a logged
limitation (see evaluation-plan.md).
