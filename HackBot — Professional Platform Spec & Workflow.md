# HackBot — Professional Platform Spec & Workflow

Oct 13, 2026 · @ayoub

## Vision

HackBot is not an AI wrapper that anyone could build with a system prompt. It is a bug bounty **operating system**: a persistent, stateful platform that an AI agent plugs into as one of several ways to drive it. The AI (via API key, or via Claude Code / Codex / OpenCode over MCP) is the brain. HackBot is the body — it owns the state, the tools, the scope rules, the evidence, and the UI. Delete the AI entirely and HackBot still has value: a hunter can run recon, manage scope, track findings, and review attack surface by hand.

What makes it unique, not replicable with "just prompts":

- **Deterministic core, probabilistic edge.** Scope enforcement, deduplication, rate limiting, evidence capture and report formatting are plain code with tests — never left to an LLM's judgement. The LLM is only invoked for things that genuinely need reasoning: deciding what to try next, interpreting ambiguous output, writing up a finding.
- **Stateful project model.** Every target is a project with a database, not a chat transcript. Recon results, findings, scope, notes and run history persist and are queryable independently of any AI session.
- **Tool-agnostic brain, consistent body.** The same project, findings and recon data are usable whether the hunter drives HackBot from its own UI, from Claude Code, from Codex, from OpenCode, or straight through the API. Switching AI tools never means losing state.
- **Verification before trust.** Nothing becomes a "finding" until it passes a verification pipeline designed to kill false positives — baseline diffing, reproduction with fresh requests, out-of-band confirmation for blind classes. The agent proposes; the pipeline disposes.
- **Built for a real hunter's workflow**, not a demo: configurable per-target recon tool selection, live progress a human can watch and interrupt, an attack-surface map, a findings board, and a chat pane that always has full project context — all in one place instead of stitched from five terminal tabs.

## Core architecture

Five layers, each independently testable:

1. **Core Engine (the body)** — a long-running service (FastAPI/Node, your call) owning the database, job queue, file storage and all state. This is what makes HackBot persistent instead of a chat session.
2. **Tool Adapters** — a thin, uniform wrapper around every external tool (subfinder, httpx, nuclei, ffuf, katana, bbot, Burp, custom scripts). Each adapter normalizes input/output to a common schema so the engine never special-cases a tool.
3. **Skills Layer** — composable, declarative units (not hardcoded flows) that chain adapters and verification logic for a goal, e.g. "subdomain-recon", "idor-hunt", "cors-check". Skills are what the AI agent invokes; they're also what the hunter can run directly from the UI or a config file.
4. **Verification Pipeline** — every candidate finding passes through baseline capture, reproduction, and class-specific sanity checks before it's allowed to become a Finding record.
5. **Interfaces** — REST/WebSocket API, MCP server, CLI, and the Web UI. All four talk to the same Core Engine, so state is always shared.

&#91;embedded content: architecture · interfaces → engine → skills → adapters/verification → tools/findings\]

Every interface talks to the same Core Engine, so state never fragments by which tool the hunter is using.

## Dual interface: standalone vs AI-tool mode

HackBot runs as one service with two front doors to the same project state:

- **Standalone / API-key mode.** The hunter — or any script — talks to HackBot's own REST/WebSocket API with an API key. HackBot's own Web UI is itself just a client of this API. This is the mode for someone who wants HackBot without any AI tool at all, or who's driving it from a custom script or CI job.
- **MCP mode.** HackBot exposes an MCP server. Claude Code, Codex, OpenCode or any MCP-capable agent connects to it and gets a tool surface: `list_projects`, `start_recon`, `run_skill`, `get_findings`, `get_attack_surface`, `get_scope`, `submit_finding_candidate`, `get_live_status`, `burp_*` (proxied Burp MCP tools), etc. The agent never touches the database directly — it only calls tools, exactly like a human calling the REST API, so behavior stays identical across tools.

Because both doors hit the same Core Engine, a hunter can start a recon run from the Web UI, watch Claude Code pick it up over MCP and triage findings, then jump into the UI to review the attack-surface map — all on one project, no state lost in translation. This is the piece that makes "use it with Claude Code, Codex, or OpenCode" a real feature rather than a slogan: swapping agents costs nothing because the agent was never where the state lived.

## Burp Suite MCP integration

Treat Burp's MCP server as just another Tool Adapter, not a special case:

- A `burp` adapter wraps Burp's MCP tools (send to repeater, get proxy history, active-scan a target, get sitemap). HackBot's own skills can call it exactly like they call `nuclei` or `httpx`.
- Traffic Burp observes (proxy history, sitemap) is pulled into HackBot's attack-surface model, so endpoints discovered by manual browsing through Burp show up next to endpoints discovered by `katana`/`httpx` — one unified surface, not two silos.
- When the agent (via Claude Code/OpenCode) wants to manually probe something, it can ask HackBot to hand it a scoped Repeater session through Burp MCP, with the request pre-populated — useful for the "let me poke at this one parameter by hand" step that pure automation misses.
- Every Burp action is scope-checked the same way every other adapter call is (next section) — Burp MCP being powerful and interactive is exactly why it must not bypass the scope gate.

## Skills, scope enforcement and false-positive verification

**Skills** are declarative YAML/JSON specs, not hardcoded Python flows: `name`, `goal`, `preconditions` (what recon data it needs), `steps` (adapter calls with templated args), `verification` (which checks must pass). This is what lets a hunter — or the agent — add a new vuln-class skill without touching core code, and what lets the UI list "what can I run on this target right now" by matching preconditions against available recon data.

**Scope enforcement** is a hard gate, not a prompt instruction:

- Every project has a scope definition (in-scope domains/IPs/CIDRs, explicit exclusions, allowed testing hours, rate limits) parsed from the program's actual scope doc.
- Every outbound adapter call — AI-initiated or human-initiated — passes through a scope checker before it fires. Out-of-scope targets are rejected at the engine level; the AI cannot argue its way past this because it's not an LLM decision.
- All activity is logged against scope for audit — useful both for the hunter's own records and for proving compliance if a program ever asks.

**False-positive verification** runs before anything is allowed to become a Finding:

- **Baseline diffing** — capture a clean baseline response/behavior before the "vulnerable" request, and require the payload response to differ from baseline in the specific way the vuln class predicts (not just "looks different").
- **Independent reproduction** — re-fire the suspected-vulnerable request fresh, outside the original run, and require it to reproduce before marking anything confirmed.
- **Class-specific sanity checks** — e.g. CORS: is `Access-Control-Allow-Origin` actually reflecting the injected origin, or hardcoded (a real false-positive HackBot should catch, not just flag)? IDOR: does the response differ in an authorization-relevant way, not just a timestamp? XSS: did the payload actually execute (headless-browser confirmation), not just get reflected?
- **Out-of-band confirmation** for blind classes (blind SSRF, blind XXE, blind command injection) via a built-in OOB/collaborator-style listener, since "no visible response" is not evidence either way.
- A candidate that fails verification is kept as a **lead** (visible, re-testable, not lost) rather than silently dropped or silently promoted — the hunter always sees why something didn't make it to Finding status.

## Recon framework: tool registry and personalization

Build on the existing `recon.sh`/`install_recon_tools.sh` toolchain (bbot, subfinder, httpx, katana, nuclei, ffuf, ParamSpider, kxss) but formalize it:

- **Tool registry** — each tool is registered with its adapter, install check, default flags, and output schema. The registry is what populates the UI's "choose your recon tools" picker and what the agent queries to know what's available.
- **Recon profiles** — named, savable sets of tool choices + flags per phase (e.g. a "fast" profile: subfinder + httpx only; a "thorough" profile: bbot + subfinder + katana + nuclei + ffuf). A hunter picks a profile per project, or builds a custom one; the agent can also propose a profile and let the hunter approve it before a run starts.
- **Phased pipeline**, each phase's output feeding the next and all of it stored, not just streamed to a terminal: subdomain enumeration → live-host probing → crawling/endpoint discovery → parameter discovery → fingerprinting/tech-detection → template-based scanning (nuclei) → targeted fuzzing (ffuf). Any phase can be skipped, re-run, or swapped for a different tool via the profile.
- **Pluggable adapters** — adding a new recon tool is implementing one adapter interface (`run(target, config) -> normalized_results`), not touching the pipeline logic. This is what keeps the hunter able to bring in whatever tool they personally prefer without a rewrite.
- Carry over the environment lessons already learned on the Kali box (Python 3.12 for bbot, prebuilt nuclei binaries over `go install`, correct `-rf`/`-ef` logic) into the adapters' install/health-check step, so HackBot can self-diagnose a broken tool instead of failing silently mid-run.

## Live progress monitoring

Every run (recon phase, skill execution, agent-driven session) is a **Job** with a WebSocket channel streaming structured events — not log text to tail:

```
{job_id, phase, tool, status, target, started_at, progress_pct, latest_event}
```

- The Web UI subscribes to a project's job channels and renders a live run board: current phase per job, requests/sec, hosts discovered so far, findings/leads surfaced in real time, and a raw-log tail for anyone who wants it.
- **The hunter can intervene mid-run**: pause, cancel, or re-scope a job without killing the whole session — important when a recon run starts hammering something it shouldn't, or when a human spots the agent heading down an unproductive path.
- When the agent is driving via MCP, it gets the same event stream back as tool results (`get_live_status`), so it can react to what's happening (e.g. stop fuzzing a parameter once enough signal is in) instead of firing-and-forgetting.
- Every event is persisted, so a run's full timeline is replayable after the fact for the report or for debugging why a skill behaved unexpectedly.

## Findings management and attack-surface visualization

- **Findings board** — kanban-style (Lead → Verifying → Confirmed → Reported → Triaged by program), filterable by severity/CWE/host, each finding carrying its full evidence chain: request/response pairs, screenshots, the verification steps that passed, and a draft write-up the agent can generate and the hunter edits before submitting.
- **Attack-surface map** — a living graph of the target: root domain → subdomains → live hosts → endpoints → parameters, with each node annotated by what's known about it (tech stack, auth required, which tool discovered it, any findings attached). This is what answers "what haven't I looked at yet" at a glance instead of grepping through recon output files.
- **Diffing over time** — because recon results persist per project, re-running recon on a target shows what's new since last time (new subdomain, new endpoint, changed tech) — valuable for hunters who revisit the same program repeatedly, which is most of bug bounty.
- **Export** — findings board and attack-surface data export to Markdown/PDF report format and to common formats (JSON, CSV) for feeding into other tooling.

## Chat with the agent

A persistent chat pane, per project, that is a first-class part of the Web UI (not a bolted-on widget):

- The chat's context always includes the project's current scope, recon summary, open findings/leads and the live job board — the hunter never has to paste status into the chat for the agent to know where things stand, and the agent never has to be re-told scope.
- The agent in chat calls the exact same skills/tools exposed over MCP, so behavior is identical whether the hunter is chatting in HackBot's own UI or driving the same project from Claude Code. One brain, reachable from two doors.
- Chat messages that trigger actions (run a skill, start recon, submit a finding) show up as linked job cards inline, which the hunter can click into on the live monitoring board — chat and dashboard stay in sync rather than being separate mental models.
- Conversation history is stored per project so an agent resuming a target days later has full context of what was tried and why, not a blank session.

## Data model

Core entities, each a table, not a file-on-disk convention:

| Entity | Key fields |
| --- | --- |
| Project | name, program, scope definition, created\_at |
| ScopeRule | project\_id, pattern (domain/CIDR/path), type (include/exclude), rate\_limit |
| ReconProfile | project\_id or global, tools\[\], flags, phase\_order |
| Job | project\_id, skill\_or\_phase, status, started\_at, finished\_at, config |
| Event | job\_id, timestamp, type, payload (streamed to WebSocket, persisted) |
| Asset | project\_id, type (subdomain/host/endpoint/param), value, discovered\_by, first\_seen, tech\_fingerprint |
| Lead | project\_id, vuln\_class, asset\_id, evidence, verification\_status, verification\_log |
| Finding | project\_id, lead\_id, severity, CWE, write\_up, status (reported/triaged/duplicate/paid), evidence\[\] |
| ChatMessage | project\_id, role, content, linked\_job\_id, timestamp |

SQLite is enough to start (single-hunter, local-first, matches the existing Kali-box workflow); design the data layer behind a repository interface so moving to Postgres later (multi-user, remote deployment) doesn't touch the skills or adapters layer.

## End-to-end hunt workflow

1. **Create project** — name it, paste or link the program's scope policy; HackBot parses it into ScopeRules (flagging anything ambiguous for the hunter to confirm).
2. **Pick a recon profile** — fast/thorough/custom; or let the agent (in chat or via MCP) propose one, which the hunter approves before it runs.
3. **Run recon** — the phased pipeline executes; the hunter watches the live job board, or hands the project to Claude Code/OpenCode over MCP and watches the same board update as the agent works.
4. **Review attack surface** — assets populate the map in real time; the hunter (or agent) scans it for anything interesting — an odd subdomain, an exposed admin panel, an API with unusual parameters.
5. **Run skills against targets of interest** — either the hunter triggers a skill from the UI/CLI, or the agent proposes and runs one, scope-checked automatically.
6. **Verification pipeline runs automatically** on every candidate — baseline diff, reproduction, class-specific checks, OOB where relevant. Passing candidates become Leads; strong leads become Findings.
7. **Manual deep-dive via Burp** when something needs a human (or agent) hand on a single request — HackBot hands off a pre-scoped Repeater session through Burp MCP.
8. **Write-up and report** — the agent drafts the report from the Finding's evidence chain; the hunter edits and exports to the program's required format.
9. **Re-run recon periodically** on long-lived programs — diffing surfaces what changed since last time, so the hunter's effort goes to what's new, not re-discovering what's already mapped.

## Implementation roadmap

Sequence so each phase leaves a working, demoable system:

1. **Core Engine + data model** — stand up the service, SQLite schema, Project/Scope CRUD. Nothing else works without this existing first.
2. **Tool adapter interface + 2-3 real adapters** — formalize the adapter contract using the existing `recon.sh` toolchain as the reference implementation (start with subfinder, httpx, nuclei); migrate their logic out of the bash script into adapters.
3. **Scope gate** — every adapter call routed through it before anything else is built on top; this is the safety-critical piece and should land early, not bolted on later.
4. **Skills engine** — YAML skill spec + runner; port the recon pipeline itself into a "full-recon" skill to prove the format works end to end.
5. **Job/event system + WebSocket streaming** — needed before any UI can show live progress.
6. **Web UI v1** — project creation, recon profile picker, live job board, raw findings list. Minimum to be usable standalone.
7. **Verification pipeline** — baseline diffing + reproduction first (general-purpose), then class-specific checks for the vuln classes the hunter cares about most (start with CORS and IDOR, since recon work already exists there).
8. **MCP server** — expose the skill/job/finding tool surface; test by driving a full recon-to-finding cycle from OpenCode against a real authorized target.
9. **Burp MCP adapter** — proxy history ingestion first, Repeater hand-off second.
10. **Attack-surface graph view + findings board polish** — once there's enough real data flowing to make the visualizations meaningful to design against.
11. **Report export + diffing over time** — close the loop for repeat-program hunting.

For OpenCode specifically: treat each numbered phase above as a milestone/PR-sized unit of work, implement the scope gate and verification pipeline with real unit tests (these are the two pieces where a silent regression costs the hunter real findings or real policy violations), and keep the adapter interface stable from phase 2 onward so later phases never require touching already-working adapters.
