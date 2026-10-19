# AegisAI (Hackbot) — Feature Inventory & Capabilities Catalog

> Master Feature Catalog — Hacker-Centric Web Security Platform
>
> HackBot alignment (vision: `HackBot — Professional Platform Spec & Workflow.md`, loop: `WORKFLOW.md`): F-23–F-30 close the remaining spec gaps — declarative skills, persisted jobs/events, recon profiles, chat memory, surface graph + diffing, OOB listener, MCP aliases.

---

## 1. Feature Matrix by Subsystem

| ID | Feature Name | Description | Status | Target Slice |
|----|--------------|-------------|--------|--------------|
| **F-01** | **Target & Scope Setup Wizard** | Interactive setup: Base URL, subdomains, explicit exclude regexes, and pre-flight DNS validation. | Core Built / UI Redesign | Slice 1 |
| **F-02** | **Vulnerability Focus Matrix** | Multi-select selector allowing hackers to target specific bug classes (IDOR, SQLi, XSS, SSRF, Auth, CORS, Logic Flaws). | Core Registry / UI Redesign | Slice 1 |
| **F-03** | **One-Click Agent Launcher** | Single-click execution triggering the autonomous agent loop with selected scope, tools, and focus. | New | Slice 2 |
| **F-04** | **Live Hacker Activity Terminal** | Real-time monospace terminal displaying agent logs, commands, and HTTP status codes via SSE. | New | Slice 3 |
| **F-05** | **Agent Thought & Plan Inspector** | Live collapsible sidebar showing the AI's step-by-step reasoning, active goals, and next tests. | New | Slice 3 |
| **F-06** | **Live Network Exchange Waterfall** | Visual inspectable waterfall of in-flight and completed HTTP requests with latency & status. | New | Slice 3 |
| **F-07** | **Interactive Human Approval Modal** | High-priority pop-up when Tier B/C actions require human approval with payload preview. | New UI / Core Engine | Slice 3 |
| **F-08** | **Burp Suite MCP & Proxy Adapter** | Real-time or batch import of Burp Suite sitemap, proxy history, and repeater exchanges. | File Parser Built / MCP Live | Slice 4 |
| **F-09** | **OWASP ZAP Adapter** | Ingest alerts and automation framework outputs from OWASP ZAP into normalized hypotheses. | Ingest Script Built / Live Hub | Slice 4 |
| **F-10** | **Nuclei Scanner Runner** | Restricted runner executing low-risk recon templates against in-scope endpoints. | New | Slice 4 |
| **F-11** | **Hardened HTTPX Replayer** | Safe internal HTTP replayer enforcing rate limits, redirect boundaries, and token redaction. | Engine Built | Slice 4 |
| **F-12** | **Three-Tier Validation Engine** | Enforces differential A/B proof for Tier 1, checklist for Tier 2, and gap tracking for Tier 3. | Engine Built | Slice 5 |
| **F-13** | **Interactive Evidence Diff Viewer** | Side-by-side visual comparison of HTTP requests and responses demonstrating access bypass. | New | Slice 5 |
| **F-14** | **Universal External AI Bridge** | Stdio and SSE MCP server connecting Claude Code, OpenCode, Codex, Cursor to the same state. | Stdio Built / SSE Bridge | Slice 6 |
| **F-15** | **Attack Surface Explorer** | Searchable table of discovered endpoints, methods, parameters, and test coverage indicators. | Built | Slice 1 |
| **F-16** | **Investigation Workspace Resume** | Session restore package providing compact context without loading entire chat transcripts. | Built | Slice 2 |
| **F-17** | **Professional Report Exporter** | Markdown, JSON, and clean HTML exporter with CVSS calculator and HackerOne templates. | Draft Service Built / UI Polish | Slice 7 |
| **F-18** | **Immutable Audit Ledger** | Append-only database recording every scope decision, tool execution, and finding state change. | Built | Core |
| **F-19** | **OWASP Juice Shop 10-Task Eval** | Automated benchmark validating agent performance, zero scope escape, and precision. | Evaluation Suite Built | Slice 8 |
| **F-20** | **UI AI Model & Key Configuration** | In-app dashboard configuration for Anthropic, OpenAI, and Gemini with live connection testing & masked persistence. | Built & Verified | Core Settings |
| **F-21** | **Live Operator Steering & Directives** | Real-time instruction input bar on the terminal allowing researcher to steer the agent without restart. | Built & Verified | Core Agent |
| **F-22** | **Hierarchical Bug Hunter UX** | Portal/Settings entry -> Priority-ordered Stepper Wizard -> 4-Tab Project Workspace with notification badges. | Built & Verified | App Shell |
| **F-23** | **Declarative Skills Engine (YAML)** | `backend/app/skills/*.yaml`: name/goal/preconditions/steps/verification/risk-tier + runner; `run_skill` / `POST /projects/{pid}/skills/run`. | Built (v1) | HackBot Skills |
| **F-24** | **Persisted Jobs + Event Timeline** | `jobs` / `job_events` tables; recon + skill + agent runs replayable; pause/cancel/re-scope mid-run. | Built (v1) | HackBot Jobs |
| **F-25** | **Recon Profiles** | Named tool-set + flags + phase order per project/global (`fast`, `thorough`, custom). | Built (v1) | HackBot Recon |
| **F-26** | **Project Chat Memory** | `chat_messages` per project with linked job ids; context package feeds agent + dashboard. | Built (v1) | HackBot Chat |
| **F-27** | **Attack-Surface Graph + Diffing** | Graph endpoint (root → subdomains → hosts → endpoints → params) + recon diff since last run. | Built (v1 API) | HackBot Surface |
| **F-28** | **OOB Listener (blind classes)** | Token issuance + callback capture for blind SSRF/XXE/RCE confirmation. | Built (v1 stub) | HackBot Verify |
| **F-29** | **Verification Orchestrator** | `verify_candidate()`: baseline → reproduce → class check → OOB → verdict (Lead stays Lead, Finding needs human review). | Built (v1) | HackBot Verify |
| **F-30** | **HackBot MCP Aliases** | `list_projects`, `start_recon`, `run_skill`, `get_findings`, `get_attack_surface`, `get_scope`, `submit_finding_candidate`, `get_live_status` over the same backend. | Built (v1) | HackBot MCP |
| **F-31** | **Untrusted-Data + Sandbox + Egress** | `safety/` package: LLM-context sanitize + injection flags, no-secret assert, argv-only sandbox (docker/local), metadata/link-local egress blocks, TOCTOU DNS recheck in replayer. | Built (v1) | Hardening |
| **F-32** | **DNS-Aware Scope + Program Policy + Confirm** | Boundary-aware wildcards, CNAME/shared-IP diagnostics, banned test types, no-auto-scan, protected paths, human scope-confirm gate on all active ops. | Built (v1) | Hardening |
| **F-33** | **Credential Vault + Login Macros + Differential** | Fernet vault, server-side login recipes, two-role header resolution; agents never see passwords. | Built (v1) | Hardening |
| **F-34** | **App-Model Layer** | Business flows, OpenAPI/GraphQL import via ingest, per-endpoint coverage, LLM-sized summaries. | Built (v1) | Hardening |
| **F-35** | **Budgets + Model Routing** | Token/cost limits with pre-call refuse, triage vs reasoning routing. | Built (v1) | Hardening |
| **F-36** | **Kill Switch + Approval Tiers API** | `ACTION_TIERS` classification, global halt/resume. | Built (v1) | Hardening |
| **F-37** | **Novelty + Known Issues + Target Scoring** | Local dedup, disclosed-issue registry, transparent program picker. | Built (v1) | Hardening |
| **F-38** | **Platform Scope Import + Intigriti Reports** | H1/Bugcrowd/Intigriti/generic parsers, apply-to-rules, Intigriti template with CVSS + impact. | Built (v1) | Hardening |
| **F-39** | **Watchers + Replay/Resume + API-Key Auth** | Scheduled diff alerts (webhook), skill-job replay diff, crash resume, X-API-Key gate, localhost bind. | Built (v1) | Hardening |

---


## 2. Core User Workflows & State Machines

### Workflow 1: The Hacker Mission Setup
1. **Target Input**: Hacker pastes target URL (e.g. `https://staging.target.com`).
2. **Exclusion Setup**: Hacker defines out-of-scope paths (e.g. `*/logout`, `*/delete`, `https://auth.thirdparty.com/*`).
3. **Focus Selection**: Hacker toggles bug classes: **IDOR**, **Broken Object Level Auth**, and **Reflected XSS**.
4. **Tool Selection**: Hacker enables **Burp Suite MCP** and **HTTPX Replayer**.
5. **Launch**: Click **Launch AI Agent** → switches to Live Mission Control Room.

### Workflow 2: Live Mission Control & Approval Loop
```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Reconnaissance : Launch Clicked
    Reconnaissance --> Analyzing : Endpoints Discovered
    Analyzing --> ProposingTest : Formulation of Hypothesis
    
    state ProposingTest {
        [*] --> CheckRiskTier
        CheckRiskTier --> TierA_AutoAllow : Read-Only
        CheckRiskTier --> TierB_Approval : State-Changing Low Risk
        CheckRiskTier --> TierC_StrictApproval : High Risk (SSRF/SQLi)
    }

    TierA_AutoAllow --> ExecutingTest
    TierB_Approval --> WaitingApproval : Prompt User in Live Terminal
    TierC_StrictApproval --> WaitingApproval : Prompt User with Payload
    
    WaitingApproval --> ExecutingTest : User Clicks Approve
    WaitingApproval --> AbortingTest : User Clicks Deny / Timeout
    
    ExecutingTest --> EvidenceCollection
    EvidenceCollection --> EvaluatingEvidence
    
    state EvaluatingEvidence {
        [*] --> CheckProof
        CheckProof --> Confirmed : Differential Proof + Human Review
        CheckProof --> NeedsMoreEvidence : Inconclusive
        CheckProof --> Rejected : Contradictory Proof
    }

    Confirmed --> ReportDrafting
    NeedsMoreEvidence --> Analyzing
    AbortingTest --> Analyzing
    ReportDrafting --> [*]
```

---

## 3. Vulnerability Coverage Registry (12 Core Classes)

The pluggable `vuln_classes` table provides expansive hackbot capabilities without writing bespoke exploit engines for each vulnerability type:

| ID | Vulnerability Class | OWASP Mapping | Tier | Risk Level | Evidence Requirement | Auto-Status Ceiling |
|----|---------------------|---------------|------|------------|----------------------|---------------------|
| 1 | **IDOR / BOLA** | A01:2021 | 1 | Medium | User A/B request replay, object ID swap, response diff | `testing` (Human gate for Confirmed) |
| 2 | **Reflected XSS** | A03:2021 | 1 | Medium | Injected token reflection in response body/DOM without encoding | `testing` (Human gate for Confirmed) |
| 3 | **Error-Based SQLi** | A03:2021 | 1 | High | SQL syntax error string in response vs baseline diff | `testing` (Human gate for Confirmed) |
| 4 | **SSRF** | A10:2021 | 2 | Critical | Internal loopback or metadata URL payload + interaction log | `testing` |
| 5 | **SSTI** | A03:2021 | 2 | High | Mathematical expression evaluation (e.g. `{{7*7}}=49`) | `testing` |
| 6 | **Open Redirect** | A01:2021 | 2 | Low | 30x Location header pointing to external destination | `testing` |
| 7 | **Path Traversal** | A01:2021 | 2 | High | Retrieval of known system file indicators (e.g. `root:x:0:0`) | `testing` |
| 8 | **Command Injection**| A03:2021 | 2 | Critical | Safe detection probe only; time delay or token echo | `testing` |
| 9 | **Weak Authentication**| A07:2021 | 2 | High | Session fixation or password policy bypass evidence | `testing` |
| 10 | **JWT Vulnerabilities**| A02:2021 | 2 | High | None-algorithm acceptance or weak key forge proof | `testing` |
| 11 | **CSRF** | A01:2021 | 2 | Medium | State mutation without token or SameSite protection | `testing` |
| 12 | **Security Misconfig** | A05:2021 | 3 | Low | Directory listing, debug headers, exposed stack traces | `hypothesis` |
