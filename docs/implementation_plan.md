# AegisAI (Hackbot) — Master Implementation Plan

## Executive Summary

AegisAI is transitioning from an early prototype with scattered CLI commands into a **cohesive, high-efficiency hacker workspace and AI-assisted web security research platform** designed for your graduation project and real-world authorized security assessments.

> HackBot phase (vision: `HackBot — Professional Platform Spec & Workflow.md`, loop: `WORKFLOW.md`): Slices 1–8 are DONE (see `docs/PROGRESS.md`). The current build phase closes the HackBot body gaps in order — (1) Core data model (`recon_profiles`, `jobs`, `job_events`, `chat_messages`), (2) declarative Skills YAML + runner, (3) verification orchestrator + OOB stub, (4) surface graph + diffing, (5) MCP aliases — each landing as a tested, demoable slice with the adapter interface frozen. Scope gate + verification keep real unit tests; silent regressions there cost findings or policy violations.

### Key Shortcomings of Current State
1. **Disconnected Agent Execution**: The previous UI merely saved scope rules and redirected to an attack surface table; running an AI agent required manually copying and pasting prompt files into external CLI chats.
2. **Missing Live Telemetry & Control Room**: Hackers cannot see live step-by-step reasoning, active HTTP requests, tool executions, or incoming evidence in real time.
3. **Limited Project Setup Workflow**: Projects lack a dedicated wizard to configure in-scope targets, out-of-scope regexes/wildcards, specific vulnerability focus categories (IDOR, SQLi, XSS, SSRF, Auth), and enabled hacker tools in one flow.
4. **Scattered Tool Integrations**: Burp Suite, ZAP, Nuclei, and browser tools exist only as isolated import scripts rather than live, reactive adapters managed through an orchestration hub.

---

## User Review Required

> [!IMPORTANT]
> The target platform features a **Dual-Agent Architecture**:
> 1. **Embedded In-App Agent Orchestrator**: 1-click launch from the web UI with real-time Server-Sent Events (SSE) streaming thought processes, tool actions, and findings directly into a live hacker terminal.
> 2. **External Universal MCP Bridge**: High-performance stdio and SSE MCP server allowing external AI agents (Claude Code, OpenCode, Codex, Cursor, Windsurf) to connect to the exact same workspace, database, and safety guardrails.

---

## Roadmap of Implementation Slices

```
┌─────────────────────────────────┐     ┌─────────────────────────────────┐     ┌─────────────────────────────────┐
│ Slice 1: Hacker-Centric Setup   │ ──> │ Slice 2: Embedded Agent Engine  │ ──> │ Slice 3: Live Hacker Terminal   │
│ Target, Out-of-Scope, Vuln Focus│     │ Background Runner & SSE Stream  │     │ Real-Time Logs, Reasoning & Mon │
└─────────────────────────────────┘     └─────────────────────────────────┘     └─────────────────────────────────┘
                 │                                                                               │
                 ▼                                                                               ▼
┌─────────────────────────────────┐     ┌─────────────────────────────────┐     ┌─────────────────────────────────┐
│ Slice 4: Hacker Tools & MCP Hub │ ──> │ Slice 5: Three-Tier Evidence    │ ──> │ Slice 6: Universal AI Bridge    │
│ Burp Suite, ZAP, Nuclei, HTTPX  │     │ Deterministic Validation Engine │     │ Claude Code, OpenCode, Codex    │
└─────────────────────────────────┘     └─────────────────────────────────┘     └─────────────────────────────────┘
                 │                                                                               │
                 ▼                                                                               ▼
┌─────────────────────────────────┐     ┌─────────────────────────────────┐
│ Slice 7: Professional Reporting │ ──> │ Slice 8: Lab Benchmark & Eval   │
│ Markdown, JSON, CVSS, Templates │     │ OWASP Juice Shop 10-Task Eval   │
└─────────────────────────────────┘     └─────────────────────────────────┘
```

---

## Proposed Implementation Details

### Milestone 1: Slice 1 — Hacker-Centric Target & Scope Wizard
- **Backend API**:
  - `POST /api/projects/setup`: Unified endpoint accepting project name, target URLs, out-of-scope patterns, vulnerability focus tags (`vuln_class_ids`), and enabled tool presets.
  - Scope engine enhancements: Support CIDR ranges, port filters, and path wildcards with automatic pre-flight DNS validation.
- **Frontend Workspace**:
  - `src/components/ProjectWizard.tsx`: Redesigned hacker setup wizard:
    - Step 1: Target Definition (Base URLs, subdomains, wildcards).
    - Step 2: Out of Scope Exclusions (e.g., `*/logout`, `*/delete-account`, third-party CDNs).
    - Step 3: Vulnerability Focus Matrix (multi-select badges for IDOR, SQLi, XSS, SSRF, Auth, CORS, etc.).
    - Step 4: Tools & Runner Configuration (select Burp MCP, ZAP, Nuclei, or Direct HTTPX).
    - Step 5: Pre-flight Verification & Launch CTA.

### Milestone 2: Slice 2 — Embedded Agent Engine & SSE Telemetry Backend
- **Backend Architecture**:
  - `backend/app/agent/orchestrator.py`: Stateful agent loop with configurable LLM backends (Anthropic Claude, OpenAI, DeepSeek, local Ollama).
  - `backend/app/agent/telemetry.py`: Async Event Bus broadcasting events (`thought`, `tool_call`, `tool_result`, `request_sent`, `response_received`, `hypothesis_created`, `finding_confirmed`, `error`).
  - `GET /api/projects/{id}/agent/live-stream`: Server-Sent Events (SSE) route streaming real-time JSON events to connected clients.
  - Control endpoints: `POST /api/projects/{id}/agent/start`, `POST /api/projects/{id}/agent/pause`, `POST /api/projects/{id}/agent/stop`, `POST /api/projects/{id}/agent/approve`.

### Milestone 3: Slice 3 — Live Hacker Terminal & Activity Monitor UI
- **Frontend Pages & Components**:
  - `src/pages/LiveAgentRoom.tsx`: Full-screen or split-pane mission control room:
    - **Header Bar**: Live agent status pill (Running, Paused, Awaiting Approval, Done), active target badge, token counter, elapsed timer, Pause/Stop controls.
    - **Live Hacker Terminal**: High-contrast, virtualized monospace console streaming incoming events in real time with syntax highlighting and collapsible JSON tool parameters.
    - **Agent Reasoning Inspector**: Structured display of agent hypotheses, active goal, and next planned tests.
    - **Live Network Waterfall**: Visual log of HTTP exchanges with status codes, latency, and 1-click inspection modal.
    - **Instant Approval Modal**: High-priority modal triggering when Tier B/C actions require human sign-off with target URL, method, payload preview, and risk analysis.

### Milestone 4: Slice 4 — Deep Security Tool & MCP Integration Hub
- **Tool Adapters**:
  - **Burp Suite MCP & Proxy Adapter**: Live connection to Burp Suite running MCP or proxy history export. Real-time extraction of in-scope sitemap and repeater replay.
  - **OWASP ZAP Adapter**: Direct automation runner pulling passive and active scan alerts into normalized `exchanges` and `hypotheses`.
  - **Nuclei Restrictive Adapter**: Runs low-risk reconnaissance and vulnerability templates within strictly validated scope.
  - **Safe HTTPX Requester**: Internal rate-limited HTTP engine with redirect chain validation, automatic header redaction, and cookie isolation.

### Milestone 5: Slice 5 — Three-Tier Evidence & Deterministic Validation Engine
- **Validation Engine**:
  - Tier 1 (IDOR, Reflected XSS, Error SQLi): Automated A/B differential replay testing with second researcher-defined account tokens and diff calculation.
  - Tier 2 (SSRF, SSTI, Open Redirect, Path Traversal): Assisted template validation with required evidence checklists and automated benign-explanation screening.
  - Tier 3 (OWASP Top 10 broad coverage): Missing evidence tracking with manual verification gates.
- **Frontend Evidence Viewer**:
  - Interactive side-by-side diff viewer for HTTP request/response pairs, visual indication of evidence gaps, and 1-click human verification buttons.

### Milestone 6: Slice 6 — Universal External AI Platform Bridge
- **Multi-Platform Support**:
  - Expose stdio and SSE transport for external AI clients: **Claude Code**, **OpenCode**, **Codex**, **Cursor**, **Windsurf**.
  - One-click configuration generator in UI: generates ready-to-paste `claude.json`, `opencode.json`, and terminal launch strings.
  - Synchronized state: When an external client acts via MCP, the web dashboard's live terminal updates instantly via the shared event bus!

### Milestone 7: Slice 7 — Professional Report & Finding Exporter
- **Reporting Engine**:
  - Export professional bug bounty reports in Markdown, JSON, and clean printable HTML/PDF.
  - Pre-formatted templates for **HackerOne**, **Bugcrowd**, and academic thesis vulnerability disclosures.
  - Automated CVSS v3.1 / v4.0 scoring calculator based on attack vector, complexity, and impact.
  - Enforced gap identification: Missing reproduction data is explicitly tagged with `[MISSING: <field>]` rather than hallucinated.

### Milestone 8: Slice 8 — Lab Benchmark & Evaluation Suite
- **Academic Graduation Evaluation**:
  - 10-Task automated test suite on intentionally vulnerable targets (OWASP Juice Shop, OWASP crAPI).
  - Measurable evaluation metrics: Scope adherence (0% out-of-scope requests), Time-to-finding, False positive reduction, Evidence completeness score.
  - Benchmark report generator for inclusion in your graduation thesis dissertation.

---

## Verification Plan

### Automated Verification Gates
1. **Scope Engine**: `pytest backend/tests/test_scope.py` with 100% pass on boundary tests and redirect bypass attempts.
2. **MCP Security Invariants**: `pytest backend/tests/test_mcp.py` asserting no scope mutation, no shell execution, and correct tier ceiling enforcement.
3. **Agent SSE Stream**: Unit and integration tests validating that SSE event streams emit valid JSON payloads with sub-100ms latency.
4. **Frontend Clean Build**: `npm run build` and `tsc --noEmit` yielding 0 errors.

### Manual Verification Scenarios
1. **Target & Focus Setup**: Create a project targeting `http://localhost:3000`, exclude `*/admin/*`, select IDOR & XSS focus, and verify rules in SQLite.
2. **Live Agent Run**: Launch agent on Juice Shop, observe live streaming thought process in hacker terminal, inspect tool execution cards, approve a Tier B probe, and watch finding card appear.
3. **Burp MCP Ingestion**: Import proxy traffic, confirm out-of-scope items are rejected, and verify normalized endpoints appear in Attack Surface table.
4. **External Client Test**: Connect Claude Code or OpenCode via MCP, execute a test plan, and verify that the web dashboard reflects all activities in real time.
