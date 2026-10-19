# HackBot Workflow — the canonical hunt loop

> This file is the single source of truth for how a hunt runs on this platform.
> It merges `HackBot — Professional Platform Spec & Workflow.md` (the product vision:
> HackBot as a persistent bug-bounty **operating system**) with the enforced
> AegisAI thesis guarantees (backend scope gate, three-tier validation, approval
> tiers). If another `.md` disagrees with this file, this file wins.

## 1. Mental model (read this first)

- **HackBot is the body, the AI is the brain.** HackBot owns state, tools, scope
  rules, evidence, and UI. The AI (dashboard chat, Claude Code / Codex / OpenCode
  over MCP, or a script over REST) only drives it. Delete the AI and the platform
  still has value: recon, scope, findings, and attack surface work by hand.
- **Deterministic core, probabilistic edge.** Scope enforcement, dedup,
  approvals, verification, and report formatting are plain code with tests. The
  LLM only does what needs reasoning: what to try next, interpreting ambiguity,
  drafting a write-up.
- **Verification before trust.** Nothing becomes a Finding until it passes the
  verification pipeline. The agent proposes; the pipeline disposes.
- **Facts ≠ Hypotheses ≠ Findings.**
  - *Fact* = stored observation (endpoint, exchange, asset).
  - *Lead* = a Hypothesis in `observed / hypothesis / needs-evidence / testing`
    (candidate that has not passed verification — visible, re-testable, never
    silently dropped or promoted).
  - *Finding* = a Hypothesis that passed verification **plus** human review,
    materialized as a `findings` row with severity, CWE, and an evidence chain.

## 2. The 9-step hunt loop

| # | Step | Who | Gate |
|---|------|-----|------|
| 1 | **Create project + parse scope** — name it, paste the program scope doc. HackBot parses it into `scope_rules` (allow/exclude) and flags ambiguity for human confirm. | human | No active work before ≥1 allow rule exists |
| 2 | **Pick a recon profile** — `fast` / `thorough` / custom (tool set + flags per phase), or let the agent propose one for human approval. | human / agent proposes | Scope gate pre-check, authorization confirm |
| 3 | **Run recon** — phased pipeline (subdomains → live hosts → crawl → params → fingerprint → nuclei → fuzz). Watch the live job board; pause / cancel / re-scope mid-run. | engine | Every target scope-checked; blocked = skipped + audited, run continues |
| 4 | **Review attack surface** — assets populate the map live (root → subdomains → hosts → endpoints → params, annotated with tech / discoverer / findings). Ask "what haven't I looked at yet". | human / agent | Read-only (Tier A), no approval needed |
| 5 | **Run skills** — trigger a declarative skill from UI / CLI / MCP against a target of interest. Skills used here: `subdomain-recon`, `idor-hunt`, `cors-check`, plus the 12 vuln playbooks via `request_test_plan`. | human / agent | Scope-checked; Tier B/C approvals enforced |
| 6 | **Verification pipeline (automatic)** — baseline capture → independent reproduction → class-specific sanity checks → OOB confirmation for blind classes. Pass → Lead strengthens toward Finding; fail → stays a Lead with a reason. | engine | Tier ceiling + human-review gate for `confirmed` |
| 7 | **Manual deep-dive via Burp** — hand a scoped Repeater session through the Burp adapter for the one-parameter poke automation misses. Proxy history / sitemap flows back into the same attack-surface model. | human / agent | Same scope gate; no Burp bypass |
| 8 | **Write-up + report** — agent drafts from the Finding's evidence chain; human edits and exports (HackerOne / Bugcrowd / Academic / Default). Missing data renders as `[MISSING: <field>]`, never invented. | agent drafts, human ships | Secrets redacted; manual submission only |
| 9 | **Re-run recon periodically** — diffing surfaces what's new since last time (new subdomain / endpoint / tech change). Effort goes to what's new. | engine | Same gates as step 3 |

## 3. Dual interface (same engine, two front doors)

- **Standalone / API-key mode.** Human or script talks to REST/SSE (`/projects`,
  `/projects/{id}/recon/run`, `/projects/{id}/skills/run`, `/hypotheses/...`).
  The Web UI is itself just a client of this API.
- **MCP mode.** Claude Code / Codex / OpenCode connect to the MCP server and get
  the same project state through tools. HackBot-concept names are first-class
  aliases and map 1:1 onto the enforced backend:
  - `list_projects` → `GET /projects`
  - `get_scope` → `list_scope_rules` / `GET /projects/{id}/scope-rules`
  - `start_recon` → `POST /projects/{id}/recon/run` (or a `full-recon` skill run)
  - `run_skill` → `POST /projects/{id}/skills/run`
  - `get_attack_surface` → `search_endpoints` / `GET /projects/{id}/endpoints`
  - `get_findings` → `GET /projects/{id}/hypotheses` + findings/report
  - `submit_finding_candidate` → `create_hypothesis` + `attach_evidence`
    (lands as a **Lead**, never auto-confirmed)
  - `get_live_status` → `GET /projects/{id}/agent/status` + job events +
    `GET /projects/{id}/agent/live-stream` (SSE)
  - `burp_*` → proxied Burp adapter calls (`burp-import`, proxy history, repeater
    hand-off) — scope-checked like everything else.

The agent never touches the DB directly. Swapping agents costs nothing because
state lives in HackBot, not in the chat transcript.

## 4. Skills (declarative, not hardcoded flows)

A skill is a YAML spec:

```yaml
name: idor-hunt
goal: Detect object-level authorization failures on id-bearing endpoints
preconditions: [endpoints-with-id-params, two-roles-configured]
steps:
  - adapter: httpx.replay
    args: {method: GET, url_template: "{{endpoint_url}}", role: A}
  - adapter: httpx.replay
    args: {method: GET, url_template: "{{endpoint_url}}", role: B}
verification: [baseline-diff, reproduction, idor-sanity-check]
risk_tier: B
```

- Skills chain tool **adapters** (subfinder, httpx, nuclei, ffuf, katana, bbot,
  Burp) through one normalized `run(target, config) -> results` interface.
- The UI lists "what can I run right now" by matching `preconditions` against
  available recon data. Adding a vuln class = adding a skill YAML + checklist,
  not touching core code.
- The 12 built-in vuln playbooks (`backend/app/playbooks/registry.py`,
  editable via `PUT /vuln-classes/{id}/playbook`) are the planning content that
  skills load through `request_test_plan`. `backend/app/skills/*.yaml` is the
  executable wrapper.

## 5. Scope gate (hard gate, not a prompt instruction)

1. Every project needs explicit allow rules before active work (default-deny).
2. Excludes beat allows. No allow match = blocked. Ambiguity = blocked.
3. Every outbound adapter call — AI or human — passes `evaluate_scope()` first.
4. Redirects / secondary fetches validated per-hop (`validate_redirect_chain`);
   one blocked hop halts the chain.
5. All decisions logged to the append-only audit ledger.
6. Prompts, tool output, and imported pages can never change scope (no
   model-writable scope mutation tool exists — asserted by tests).
7. **Hostname matching is boundary-aware**: `*.example.com` covers subdomains
   only — never the bare domain, never `evilexample.com` lookalikes.
8. **DNS layer**: hosts resolve at check time (CNAME chain recorded,
   shared/CDN IPs flagged for explicit vhost approval); the replayer resolves
   AGAIN immediately before send and aborts on a DNS flip (TOCTOU).
9. **Egress allowlist**: cloud-metadata/link-local targets are refused even if
   scope-matched; loopback only for lab projects with explicit localhost rules.
10. **Program policy** (`PUT /projects/{id}/policy`): banned test types,
    `no_automated_scanning`, protected paths (payments) needing explicit
    approval — checked before scope on every active op.
11. **Human confirm**: auto-parsed scope (`/projects/setup`, platform imports)
    starts UNCONFIRMED; `POST /projects/{id}/scope/confirm` unlocks active
    work. Manual `/projects` scope is researcher-attested at creation.

## 5b. Prompt-injection posture (untrusted by default)

- Every tool response is tagged `{untrusted: true, source}`; anything entering
  LLM context passes `sanitize_for_llm` (secret redaction, truncation,
  `<UNTRUSTED-TOOL-OUTPUT>` delimiters, override-pattern flags).
- `assert_no_secrets` hard-fails context assembly on secret-shaped content;
  the vault never returns raw credentials to agents (replay headers only).
- Tools run argv-only in a sandbox (no shell, scrubbed env, pinned cwd;
  Docker when the CLI is present, hardened-local otherwise).
- Residual risk is structural, not prompt-based: even a hijacked agent still
  faces the scope gate, approval tiers, program policy, egress allowlist, and
  kill switch — none of which accept model input.

## 5c. Authenticated testing (where real bugs live)

- Per-role credentials in a Fernet vault (`HACKBOT_VAULT_KEY`; dev-ephemeral
  key warns loudly). List/delete show masked labels only.
- Server-side login macros (steps with `{{username}}`/`{{password}}`
  placeholders, token extraction, 401 refresh) execute in the backend;
  `POST /projects/{id}/roles/differential` resolves two roles to replay
  headers — a missing role errors, never silently becomes the other.
- Business flows (`/flows`: checkout, transfer, invite) model multi-step
  logic; OpenAPI specs and GraphQL introspection import through the same
  scope-checked ingest; `/coverage` answers "what did I already test here";
  `/endpoints/summary` gives LLM-sized counts, never 50k-row dumps.

## 6. Approval tiers (human control)

- **Tier A — read-only, auto-allow if in-scope:** search, context, endpoint
  listing, offline diff of captured evidence.
- **Tier B — state-changing low-risk, one-click approval:** cross-role GET
  replay with lab accounts, isolated XSS marker probe, single in-scope replay
  under rate limits, macro login.
- **Tier C — high-risk, explicit params + approval + rate limit + audit:**
  SSRF / SSTI / time-based SQLi / command-injection probes / auth-lockout
  sensitive tests / high-volume scans / mass fuzz / any outbound callback or
  destructive side effect. Never executed via MCP unattended.
- **Global kill switch** (`POST /admin/kill`): halts recon, skills, agent,
  replay, and differential immediately; `POST /admin/resume` clears. Stopping
  is always allowed, even under kill.
- **Budgets** (`/budget`): token/cost limits refuse before the call, not after
  the bill; triage tasks route to the cheap model, reasoning to the strong one.

## 7. Verification pipeline (what "confirmed" costs)

1. **Baseline capture** — clean response/behavior before the payload request.
2. **Reproduction** — re-fire the suspect request fresh, outside the original
   run; must reproduce.
3. **Class-specific sanity checks** — e.g. CORS: is `ACAO` really reflecting the
   injected origin or hardcoded? IDOR: is the diff authorization-relevant, not a
   timestamp? XSS: did the payload actually execute (lab-browser proof), not
   just reflect?
4. **Out-of-band confirmation** for blind classes (blind SSRF/XXE/RCE) via the
   built-in OOB listener — "no visible response" is not evidence.
5. **Verdict:** pass + human review → Finding. Anything else → stays a Lead
   with `verification_log` explaining why. Tier 2/3 automation caps at `testing`
   / `hypothesis` (`max_auto_status`); only Tier 1 (IDOR, reflected/stored XSS,
   error-SQLi) can reach `confirmed`, and only with full evidence + human review.

## 8. Jobs, live progress, and chat

- Every run (recon phase, skill execution, agent session) is a **Job** with a
  structured event stream (SSE at `GET /projects/{id}/agent/live-stream`,
  persisted as `job_events` so timelines are replayable):
  `{job_id, phase, tool, status, target, started_at, progress_pct, latest_event}`.
- The UI renders a live run board (phase per job, req/s, hosts found, leads in
  real time, raw-log tail). The hunter can **pause / cancel / re-scope mid-run**.
  MCP agents get the same stream via `get_live_status` instead of
  fire-and-forget.
- **Chat pane** (per project, first-class): context always includes scope, recon
  summary, open leads/findings, and the live job board. Chat actions (run skill,
  start recon, submit candidate) appear as linked job cards. History persists
  per project (`chat_messages`) so an agent resuming days later has full
  "what was tried and why" context.

## 9. Data-model mapping (HackBot spec ↔ this repo)

| HackBot spec entity | This repo | Notes |
|---|---|---|
| Project | `projects` | unchanged |
| ScopeRule | `scope_rules` | unchanged; default-deny + redirect-chain enforced |
| ReconProfile | `recon_profiles` (NEW) | named tool-set + flags + phase order, per-project or global |
| Job | `jobs` (NEW, persisted) | was in-memory `RUNS` / orchestrator state; now durable with pause/cancel |
| Event | `job_events` (NEW, persisted) | was SSE-only; now replayable timeline |
| Asset | `assets` + `endpoints` + `parameters` | attack-surface inventory; graph + diff views read from these |
| Lead | `hypotheses` in pre-confirmed states | explicit status set; never silently promoted |
| Finding | `hypotheses(confirmed)` + `findings` | severity/CWE/write-up, reported/triaged/duplicate/paid |
| ChatMessage | `chat_messages` (NEW) | persisted per-project chat with linked job ids |

SQLite to start (single-hunter, local-first); repository interface keeps a
Postgres move from touching skills/adapters.

## 10. Definition of done for a hunt

- [ ] Project has explicit scope; out-of-scope probe is blocked + audited
  (including redirect-hop escapes).
- [ ] Recon ran from a profile; assets/endpoints visible in the surface map.
- [ ] At least one skill ran as a Job with a replayable event timeline.
- [ ] Every candidate has baseline + reproduction + class checks recorded;
  failures remain Leads with reasons.
- [ ] No `confirmed` without required evidence + human review (tier ceiling
  enforced in backend, not UI).
- [ ] Report exports from stored evidence only; missing fields tagged
  `[MISSING: …]`; secrets redacted.
- [ ] Full context (scope, surface, leads, jobs, chat) resumable without the
  original chat transcript, from dashboard, MCP, CLI, or REST alike.

## 11. Continuous + evaluative loops

- **Novelty first**: `POST /projects/{id}/novelty-check` compares a candidate
  against prior hypotheses + the known-issue registry (disclosed reports,
  program notes) — duplicates die before testing, not after submission.
- **Target selection**: `POST /targets/score` ranks programs from scope
  breadth, payout history, tech novelty, crowding, and your edge — transparent
  weights, tunable.
- **Monitoring**: `watchers` run scheduled recon + diff; new endpoints fire
  Telegram/Discord webhooks. Effort goes to what's new.
- **Regression**: `POST /projects/{id}/jobs/{jid}/replay` re-runs a skill job
  and diffs the outcome — the eval harness (`lab/eval` 10-task pack: Juice
  Shop; DVWA/PortSwigger labs supported via scope rules) tells you whether a
  change made the agent better or worse.
- **Self-security**: localhost bind by default, `X-API-Key` gate when
  `HACKBOT_API_KEY` is set, Fernet vault, append-only audit, no shell/MCP exec
  primitives. It stores unreported vulns — it is hardened like it.
- **Roadmap**: `docs/phase0-audit.md` (keep vs rewrite verdict),
  `docs/vertical-slice.md` (thin end-to-end proof first, then widen).
