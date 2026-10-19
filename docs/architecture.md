# AegisAI (Hackbot) — System Architecture & Technical Design

> Master Architecture Document — Applied Cybersecurity Research & Hacker Platform
>
> HackBot mapping (product vision: `HackBot — Professional Platform Spec & Workflow.md`, canonical loop: `WORKFLOW.md`): the Core Kernel below IS the HackBot Core Engine (layer 1); Tool Adapters are layer 2; playbooks + `backend/app/skills/*.yaml` are the Skills Layer (layer 3); `evidence/` + OOB is the Verification Pipeline (layer 4); REST/SSE + MCP + CLI + dashboard are the Interfaces (layer 5). Dual interface (standalone REST, MCP) hits the same engine. New tables `recon_profiles`, `jobs`, `job_events`, `chat_messages` complete the HackBot data model (`Lead` = pre-confirmed `hypotheses`; `Finding` = confirmed + `findings` row).

---

## 1. High-Level Architecture Diagram

```mermaid
flowchart TD
    subgraph Clients ["Client & Agent Interface Layer"]
        DASHBOARD["Hacker Web Dashboard (React + TypeScript + Vite)"]
        TERMINAL["Live Activity Terminal & Reasoning Stream (SSE)"]
        EXT_AGENT["External AI Agents (OpenCode, Claude Code, Codex, Cursor)"]
        CLI["AegisAI CLI (Repeatable Automation)"]
    end

    subgraph Interface_Gateway ["Interface & Protocol Gateway"]
        REST_API["FastAPI REST Endpoints (/api/*)"]
        SSE_HUB["Server-Sent Events (SSE) Live Telemetry Stream"]
        MCP_SERVER["Universal Model Context Protocol (MCP) Server (Stdio & SSE)"]
    end

    subgraph Core_Kernel ["AegisAI Core Engine (FastAPI Modular Monolith)"]
        AGENT_ORCH["Embedded Agent Orchestrator (Autonomous Plan/Act Loop)"]
        SCOPE_ENGINE["Authoritative Scope & Policy Engine (Default-Deny)"]
        EVENT_BUS["Real-Time Async Event Bus & Telemetry Broadcast"]
        PRIORITIZER["Context-Aware Investigation Prioritizer"]
        VALIDATOR["Three-Tier Evidence & Deterministic Validator"]
        REDACTOR["Secret & PII Redaction Filter"]
        REPORT_GEN["Evidence-Driven Report Generator (CVSS / Markdown)"]
    end

    subgraph Tool_Adapters ["Security Tool & Protocol Adapters"]
        BURP_ADP["Burp Suite Adapter (MCP / Proxy History / Repeater)"]
        ZAP_ADP["OWASP ZAP Adapter (Automation Framework / Alerts)"]
        NUCLEI_ADP["Nuclei Scanner Adapter (Scope-Restricted Templates)"]
        HTTPX_CLIENT["Hardened HTTPX Requester (Redirect-Checked & Rate-Limited)"]
        PLAYWRIGHT_ADP["Playwright Lab Browser Adapter (Evidence Screenshots)"]
    end

    subgraph Storage ["Persistent Storage & Audit Ledger"]
        SQL_DB[("Relational Database (SQLite / PostgreSQL via SQLModel)")]
        ARTIFACTS["Encrypted Artifact & Evidence Store (Local Filesystem)"]
        AUDIT_LOG[("Append-Only Immutable Audit Log")]
    end

    subgraph Target ["Authorized Target Environment"]
        LAB_TARGET["Lab Target (OWASP Juice Shop / crAPI / Authorized Scope)"]
    end

    DASHBOARD <--> REST_API
    TERMINAL <--> SSE_HUB
    CLI <--> REST_API
    EXT_AGENT <--> MCP_SERVER

    REST_API --> AGENT_ORCH
    REST_API --> SCOPE_ENGINE
    MCP_SERVER --> SCOPE_ENGINE
    MCP_SERVER --> EVENT_BUS
    AGENT_ORCH --> EVENT_BUS
    EVENT_BUS --> SSE_HUB

    AGENT_ORCH --> PRIORITIZER
    AGENT_ORCH --> VALIDATOR
    AGENT_ORCH --> Tool_Adapters

    Tool_Adapters --> SCOPE_ENGINE
    SCOPE_ENGINE --> HTTPX_CLIENT
    HTTPX_CLIENT --> TARGET
    BURP_ADP --> TARGET
    NUCLEI_ADP --> TARGET

    Tool_Adapters --> REDACTOR
    REDACTOR --> VALIDATOR
    VALIDATOR --> SQL_DB
    VALIDATOR --> ARTIFACTS
    SCOPE_ENGINE --> AUDIT_LOG
    AGENT_ORCH --> AUDIT_LOG
    REPORT_GEN --> SQL_DB
    REPORT_GEN --> ARTIFACTS
```

---

## 2. Key Architectural Invariants

### 1. Dual Agent Modality
AegisAI is engineered to support two complementary agent usage patterns without data bifurcation:
1. **In-App Embedded Agent**: Launched directly from the web dashboard with target, out-of-scope rules, and vulnerability focus tags pre-configured. Runs an autonomous perception-planning-action loop within the backend and broadcasts every event via SSE to the Live Hacker Terminal.
2. **External Universal MCP Bridge**: An external agent running in the researcher’s CLI (Claude Code, OpenCode, Codex, Cursor) connects via the Model Context Protocol. It invokes the exact same tools (`get_project_context`, `search_endpoints`, `request_test_plan`, `attach_evidence`), enforces the exact same scope rules, and writes to the exact same database. Live telemetry from external agents is also broadcasted to the dashboard terminal!

### 2. Backend Kernel as the Single Source of Truth for Scope
- Frontend UI validation and LLM system prompts are considered advisory and non-binding.
- The backend `evaluate_scope()` function is the single authoritative choke point.
- Requests are matched against explicit pattern lists: `allow` and `exclude`.
- **Precedence Rule**: Exclude rules strictly supersede allow rules.
- **Default Policy**: Default-deny for any unmatched domain, IP, or port.
- **Redirect Chain Validation**: Every HTTP redirect is intercepted and inspected hop-by-hop before following.

### 3. Real-Time Telemetry Pipeline (Server-Sent Events)
To give hackers total visibility without polling:
1. The **Async Event Bus** receives structured events:
   - `agent.thought`: LLM's chain-of-thought and strategic reasoning.
   - `agent.plan`: Ranked test hypotheses for current cycle.
   - `tool.call`: Tool name, target endpoint, and sanitized parameters.
   - `tool.result`: Normalized tool output or error state.
   - `http.exchange`: HTTP request/response summary, status code, latency.
   - `hypothesis.update`: Changes in finding lifecycle state.
   - `approval.requested`: Tier B/C action waiting for user confirmation.
2. The SSE hub publishes events on `GET /api/projects/{id}/agent/live-stream`.
3. The React dashboard renders these events in the Live Activity Terminal with zero UI freeze.

---

## 3. Data Model & Entity Relationships

```mermaid
erDiagram
    PROJECT ||--o{ SCOPE_RULE : "defines"
    PROJECT ||--o{ ASSET : "contains"
    PROJECT ||--o{ ROLE : "configures"
    PROJECT ||--o{ HYPOTHESIS : "tracks"
    PROJECT ||--o{ AUDIT_EVENT : "logs"
    PROJECT ||--o{ AGENT_RUN : "executes"

    ASSET ||--o{ ENDPOINT : "exposes"
    ENDPOINT ||--o{ PARAMETER : "accepts"
    ENDPOINT ||--o{ EXCHANGE : "records"
    ENDPOINT ||--o{ TEST : "evaluates"

    VULN_CLASS ||--o{ HYPOTHESIS : "classifies"
    HYPOTHESIS ||--o{ EVIDENCE : "supported_by"
    HYPOTHESIS ||--o| FINDING : "graduates_to"
    HYPOTHESIS ||--o{ TEST : "verified_via"

    AGENT_RUN ||--o{ AGENT_EVENT : "streams"
```

### Table Definitions & Roles
- **`projects`**: High-level investigation workspace; holds status, target metadata, and active run IDs.
- **`scope_rules`**: Allow and exclude rules (glob patterns, regex, or CIDR) with creation provenance.
- **`assets` & `endpoints`**: Discovered attack surface inventory, normalized paths, methods, and parameters.
- **`vuln_classes`**: 12-class pluggable registry defining testing tier (1, 2, 3), risk level, and required evidence schema.
- **`hypotheses`**: Core investigation unit holding status (`observed`, `hypothesis`, `testing`, `confirmed`, `rejected`, `inconclusive`).
- **`evidence`**: Sanitized HTTP requests, responses, diffs, and screenshots supporting or refuting a hypothesis.
- **`audit_events`**: Immutable append-only log of every scope check, approval, tool execution, and finding change.

---

## 4. Multi-Tool Integration Architecture

```mermaid
flowchart LR
    subgraph Raw_Tools ["External Security Tools"]
        BURP["Burp Suite (Proxy / Repeater / Scanner)"]
        ZAP["OWASP ZAP (API / Spider / Active Scan)"]
        NUCLEI["Nuclei Engine"]
        RAW_HTTP["Raw HTTP Traffic (HAR / JSON)"]
    end

    subgraph Adapters ["AegisAI Normalization Adapters"]
        BURP_ADP["Burp Adapter (MCP / Parser)"]
        ZAP_ADP["ZAP Alert Normalizer"]
        NUC_ADP["Nuclei JSON Stream Parser"]
        HAR_ADP["HAR / Proxy Exchange Parser"]
    end

    subgraph Normalizer ["Normalized Schema Output"]
        NORM["Standardized Observation:
        - Source Tool & Version
        - Target Endpoint & Method
        - Sanitized Exchange Ref
        - Severity (Tool Metadata)
        - Raw Alert Reference"]
    end

    BURP --> BURP_ADP
    ZAP --> ZAP_ADP
    NUCLEI --> NUC_ADP
    RAW_HTTP --> HAR_ADP

    BURP_ADP --> NORM
    ZAP_ADP --> NORM
    NUC_ADP --> NORM
    HAR_ADP --> NORM

    NORM --> SCOPE_CHECK{"Backend Scope Check"}
    SCOPE_CHECK -- "In-Scope" --> ATTACK_SURFACE["Store in Attack Surface & Hypotheses"]
    SCOPE_CHECK -- "Out-of-Scope" --> DROP["Drop & Log to Audit"]
```

---

## 5. Security & Safety Boundaries

1. **Isolation of Lab Targets**: Lab targets (Juice Shop, crAPI) must be isolated on local Docker networks and never conflated with external targets.
2. **Untrusted Payload Isolation**: HTTP responses and tool outputs are treated strictly as untrusted data strings. They are never rendered as raw HTML in the dashboard and never executed as system commands.
3. **Model Decoupling**: Prompt injection payloads embedded in web response bodies cannot instruct AegisAI to perform out-of-scope testing or modify internal configuration because all tools require server-validated arguments and backend scope verification.

---

## 6. Bug Hunter User Experience (UX) Architecture

To eliminate visual clutter and align with the real-world mental model of an authorized penetration tester or bug bounty researcher, the frontend is structured into a two-level hierarchy:

```mermaid
flowchart TD
    ROOT[App Root] --> PORTAL[1. Projects Portal]
    ROOT --> WIZARD[2. Onboarding Stepper Wizard]
    ROOT --> SETTINGS[3. Global Settings & AI Keys]
    ROOT --> WORKSPACE[4. Active Project Workspace]

    subgraph Portal_View ["Entry View"]
        PORTAL -->|Click Project| WORKSPACE
        PORTAL -->|Click + New Project| WIZARD
        PORTAL -->|Click ⚙️ Settings| SETTINGS
    end

    subgraph Workspace_Tabs ["Active Project Workspace (4 Clean Tabs)"]
        WORKSPACE --> TAB1["💬 Live Mission & Steering"]
        WORKSPACE --> TAB2["🎯 Findings & Proof (Badged)"]
        WORKSPACE --> TAB3["🌐 Attack Surface & Tools"]
        WORKSPACE --> TAB4["⚙️ Scope & Reports"]
        
        TAB1 -->|Operator Directives| AGENT_ORCH["Backend Agent Loop"]
        TAB2 -->|A/B Differential Replay| VALIDATOR["Evidence Validator"]
        TAB3 -->|Proxy Ingestion & Safe Replay| SCOPE_CHECK["Authoritative Scope Guard"]
        TAB4 -->|CVSS & Markdown Export| REPORT_GEN["Bounty Report Engine"]
    end
```

### Guidelines for Future Updates:
1. **Never add flat tabs to the root layout**: New features must belong to either **Global Settings**, one of the **4 Workspace Tabs**, or a contextual modal.
2. **Preserve Operator Steering**: Any new autonomous capability added to the agent orchestrator must support live human directives via `/agent/instruct`.
3. **Evidence Before Confirmation**: Hypotheses must never transition to `confirmed` without deterministic A/B differential proof and human verification sign-off.

