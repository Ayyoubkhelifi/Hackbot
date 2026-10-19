# AegisAI (Hackbot) — System Constraints & Quality Bars

> Phase 0 Constraint Specification — Constraint-Driven Development & Academic Rigor

This document defines the strict, measurable, non-negotiable architectural, security, and quality constraints for the AegisAI platform (the AI-Agnostic Bug Bounty & Web Security Research Assistant graduation project). All implementation slices, agent execution routines, tool integrations, and UI workflows must satisfy these thresholds. HackBot vision (`HackBot — Professional Platform Spec & Workflow.md`) and canonical loop (`WORKFLOW.md`) inherit every invariant here; new HackBot tables (`recon_profiles`, `jobs`, `job_events`, `chat_messages`) and the Skills YAML runner add no new network, shell, or scope-mutation primitives.

---

## 1. Safety, Authorization & Scope Invariants (Non-Negotiable)

Because AegisAI assists web security testing, safety controls are the primary functional invariant and must be enforced by the backend kernel, never delegated to frontend logic or LLM prompts.

| Vector | Constraint / Policy | Enforcement Mechanism | Verification Gate |
|--------|---------------------|-----------------------|-------------------|
| **Authoritative Scope Boundary** | 100% of network requests, imported proxy exchanges, and agent actions must be evaluated against backend `scope_rules`. Default is strictly **DENY**. | Backend `evaluate_scope()` kernel function | Automated test suite (`test_scope.py`), zero bypasses |
| **Prompt Immunity** | LLM instructions, prompt injections in web pages, scanner alerts, or agent self-prompts **CANNOT** alter, expand, or disable scope rules. | Scope engine has no model-writable mutation tools | Test suite assertion (`test_mcp.py` asserting no scope mutation tool) |
| **Redirect & Destination Chain** | HTTP redirects and secondary resource loads must be validated per-hop against scope rules. If hop \(N\) is out of scope, request is halted immediately. | `validate_redirect_chain()` in backend HTTP client / proxy layer | Multi-hop redirect tests in pytest |
| **Approval Gates (Human-in-the-Loop)** | Zero autonomous execution of Tier C actions (SSRF, SSTI, SQLi time probes, mass fuzzing, state mutations). Tier B actions require explicit confirmation. | Risk-tier classification engine & interactive approval modal | Test asserting automated agents cannot trigger Tier C without approval |
| **No Dangerous Primitives** | The platform and its MCP servers **NEVER** expose arbitrary shell execution (`exec`, `system`, `subprocess`) or unrestricted filesystem read/write. | MCP tool schema validation (`openWorldHint=False`, `destructiveHint=False`) | Static schema check & integration tests |
| **Immutable Audit Ledger** | Every scope decision, agent decision, tool execution, state change, and report generation must produce an append-only `audit_events` row. | Database schema with zero `UPDATE`/`DELETE` endpoints for audit | Pytest audit persistence suite |

---

## 2. Secrets & Sensitive Data Redaction

| Data Type | Redaction Rule | Default Action |
|-----------|----------------|----------------|
| **Authorization Tokens** | Bearer tokens, basic auth strings, JWTs | Redacted to `[REDACTED_BEARER]` before storage or LLM forwarding |
| **Session Cookies** | `PHPSESSID`, `JSESSIONID`, `connect.sid`, `token`, `session` | Values replaced with `[REDACTED_COOKIE]` |
| **API Keys & Credentials** | `api_key`, `secret`, `password`, `private_key` | Regex & JSON key masking to `[REDACTED_KEY]` |
| **Personal Identifiable Info** | User emails, phone numbers, payment details | Sanitized in request/response bodies |
| **Raw Artifact Cap** | Request/Response text buffers | Truncated at 4 KB for snippets, 2 KB for references |

---

## 3. Real-Time Telemetry & Agent Ergonomics

Target Persona: Security researchers and bug hunters needing instant, transparent visibility into agent reasoning, active tool runs, and findings.

| Metric | Target / Quality Bar | Measurement Method |
|--------|----------------------|--------------------|
| **Live Telemetry Latency** | `< 100ms` from agent thought/tool call to UI terminal display | Server-Sent Events (SSE) streaming benchmarks |
| **Terminal Rendering Performance** | `60 FPS` smooth scrolling with up to 10,000 log events without UI freeze | Virtualized log stream (`@tanstack/react-virtual` or custom windowing) |
| **Agent Reaction Time** | Sub-second state updates on human approval/rejection | WebSocket / SSE bidirectional dispatch |
| **Multi-Agent Bridge Latency** | `< 50ms` MCP tool execution roundtrip over local stdio / HTTP SSE | MCP stdio communication benchmark |
| **Initial Dashboard Bundle** | `< 250 kB` gzipped total JS bundle | Vite production build analyzer |

---

## 4. Evidence & Finding Quality Bars (Thesis Core)

AegisAI’s academic contribution is that **Facts ≠ Hypotheses ≠ Confirmed Findings**. An AI claim is worthless without reproducible proof.

| Level | Status | Allowed Transitions & Evidence Requirements |
|-------|--------|---------------------------------------------|
| **Tier 1 (Deterministic)** | IDOR, Reflected XSS, Error SQLi | Requires automated A/B replay, differential response comparison, and explicit human review before `Confirmed`. |
| **Tier 2 (Assisted)** | SSRF, SSTI, Open Redirect, Path Traversal, CSRF | Requires structured test-plan, request/response capture, and human verification. Automation ceiling is `testing`. |
| **Tier 3 (Checklist)** | Misconfigurations, Weak Auth, Business Logic | Tracked as `Observed` to `Hypothesis` with missing evidence checklist. Zero auto-confirmation. |
| **Report Integrity** | Report Generator | **NEVER** hallucinate reproduction steps or missing data. All missing elements rendered as explicit `[MISSING: <field>]`. |

---

## 5. UI/UX Quality & Design Gates (Anti-Slop Standard)

The user interface is a professional hacker workspace, not a consumer SaaS or generic dashboard.

| Gate | Requirement | Verification |
|------|-------------|--------------|
| **Cybersecurity Palette** | Restrained dark palette: Deep Slate (`#0b0f19`), Surface (`#111827`), Border (`#1f2937`), Accent Cyan/Teal (`#2dd4bf`), Warning Amber (`#f59e0b`), Critical Crimson (`#f43f5e`). Zero purple/indigo gradients. | Visual inspection & CSS token enforcement |
| **Typography & Density** | Monospace for all URLs, endpoints, headers, payloads, logs, and evidence (`Fira Code`, `JetBrains Mono`, or system mono). High information density with zero fluffy whitespace. | CSS inspection |
| **Live Control Room** | The user can see active agent status (Idle, Recon, Testing, Waiting Approval, Paused), live activity stream, and active tool status simultaneously. | Component tests & UI audits |
| **Accessibility (WCAG AA)** | Text contrast ratio `>= 4.5:1` across all dark surfaces. Keyboard operability (Esc to close modals, Cmd/Ctrl+Enter to approve, 1-6 for tab navigation). | `axe-core` automated verification |
| **Screen States** | Complete implementation of Loading, Empty, Error, Active, and Paused states for every page and card. | UI review & Playwright tests |

---

## 6. Code Quality & Testing Floors

| Layer | Quality Floor | Tools |
|-------|---------------|-------|
| **Backend Coverage** | `>= 85%` line coverage on `scope/`, `evidence/`, `prioritization/`, `mcp/` | `pytest --cov` |
| **Frontend TypeScript** | Strict mode enabled, zero `any` types in production components, 0 compiler errors | `tsc --noEmit` |
| **Frontend Linting** | 0 ESLint warnings or errors | `npm run lint` |
| **E2E Integration** | 100% automated pass of full 10-task OWASP Juice Shop lab benchmark | `python lab/eval/run_eval.py` |
| **API Contract Validation** | 100% of API endpoints and MCP tool inputs/outputs validated via Pydantic / Zod schemas | Pydantic runtime validation |
