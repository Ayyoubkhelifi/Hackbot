# AegisAI — AI-Agnostic Bug Bounty Research Assistant

> **Project type:** Graduation project / applied cybersecurity research  
> **Primary goal:** Help authorized security researchers conduct more organized, evidence-driven web application security testing by connecting existing tools and AI clients to a persistent investigation workspace.  
> **Core principle:** AegisAI assists security research; it does not replace the researcher, claim vulnerabilities without evidence, or operate outside explicitly authorized scope.

---

## 1. Executive summary

AegisAI is a modular, AI-agnostic platform for managing and assisting authorized web application security assessments and bug bounty investigations.

It connects practical security tools—starting with Burp Suite and optionally OWASP ZAP and other approved utilities—to AI clients such as OpenCode, Codex, or Claude Code through integration adapters, including MCP where supported. Rather than merely wrapping existing tools in an interface, AegisAI provides a shared investigation workspace that preserves context across sessions, maps the application's attack surface, prioritizes useful next tests, and tracks each vulnerability hypothesis through evidence collection and validation.

The central product idea is to improve the **quality, continuity, and verifiability** of AI-assisted security work. AI clients can already call tools and reason about requests, so AegisAI's value must come from its persistent structured memory, normalized evidence, transparent prioritization, and finding lifecycle—not simply from offering another chat interface.

AegisAI is designed for controlled, authorized testing. The user defines the target and permitted scope, configures test boundaries, reviews potentially disruptive actions, and approves any final report or external submission.

### One-sentence description

**AegisAI is an AI-agnostic security research workspace that remembers what has been tested, models the application's attack surface, prioritizes the next investigation, and turns hypotheses into evidence-backed findings.**

---

## 2. Problem statement

AI coding and agent clients can already use tools, follow security-testing instructions, and help interpret HTTP traffic. Security tools such as Burp Suite and OWASP ZAP already provide request inspection, replay, scanning, and automation capabilities.

However, a researcher working across several tools and multiple sessions can still encounter these problems:

1. **Lost investigation context:** The AI or researcher may forget which endpoints, parameters, roles, payloads, and hypotheses have already been explored.
2. **Repeated work:** Similar requests and tests may be repeated because previous attempts and their outcomes are not represented in a structured, searchable format.
3. **Fragmented evidence:** Requests, responses, screenshots, notes, tool outputs, and reproduction steps are scattered across different tools or files.
4. **Unverified AI claims:** An AI may mistake an unusual response, a scanner alert, or a theoretical weakness for a confirmed vulnerability.
5. **Poor prioritization:** A large application may expose many routes and parameters, but the researcher needs a defensible way to choose which investigation to perform next.
6. **Inconsistent reporting:** Turning raw evidence into a concise, reproducible report can take substantial time.
7. **Tool and model lock-in:** Different researchers prefer different AI clients and providers; the workflow should not depend on one model vendor.

AegisAI addresses these problems by maintaining a structured investigation record independent of any particular AI conversation.

---

## 3. Goals and non-goals

### 3.1 Goals

- Preserve investigation state across sessions and compatible AI clients.
- Build and maintain a structured inventory of the in-scope application's attack surface.
- Import relevant observations from supported security tools.
- Link tests and hypotheses to concrete request/response evidence.
- Prioritize follow-up tests using explainable rules and observed context.
- Distinguish hypotheses from validated, rejected, and inconclusive findings.
- Reduce duplicate testing and improve handoff between sessions or researchers.
- Generate clear, reproducible reports that a human can review.
- Support a modular integration architecture and configurable AI providers.
- Enforce scope, authorization, rate limits, audit logs, and approval gates.

### 3.2 Non-goals for the initial version

- An unrestricted autonomous agent that attacks arbitrary internet targets.
- A replacement for Burp Suite, OWASP ZAP, or the researcher's judgment.
- A guarantee that every vulnerability will be detected.
- Automatic submission of unreviewed reports to HackerOne or another platform.
- Automatic payment, bounty negotiation, or management of researcher accounts.
- Training a new foundation model as a prerequisite for the project.
- Running destructive tests or high-volume scans without explicit authorization.
- Treating an AI-generated explanation or scanner alert as sufficient proof.

---

## 4. Intended users and use cases

### Primary users

- Students learning practical web application security.
- Bug bounty researchers working within published program scope.
- Authorized penetration testers who need a repeatable investigation workflow.
- Security teams evaluating how AI assistance affects testing quality.

### Example use cases

1. A researcher imports traffic from Burp Suite and asks an AI client to help investigate a suspicious authorization response.
2. The researcher ends the session. AegisAI saves the endpoint, role context, test history, evidence, and remaining hypotheses.
3. The next day, a different compatible AI client retrieves the investigation context without relying on the previous chat transcript.
4. AegisAI identifies endpoints with similar access-control patterns and recommends a low-risk, in-scope follow-up test.
5. An AI proposes a possible IDOR. AegisAI stores it as a hypothesis until the required evidence has been collected and reviewed.
6. The researcher exports a report containing reproduction steps, sanitized requests and responses, impact, limitations, and supporting evidence.

---

## 5. Product principles

### 5.1 AI-agnostic

The core data model and workflow must not depend on one AI provider. Model calls should go through a provider interface or through a supported external AI client.

### 5.2 Tool-agnostic where practical

Burp Suite is the first-class integration for the initial prototype. Other tools should be added through adapters that convert their output into a shared internal schema.

### 5.3 Evidence before certainty

AegisAI must clearly label a possible issue as a hypothesis until sufficient evidence supports a conclusion. It must preserve contradictory evidence and uncertainty rather than silently turning them into a confirmed finding.

### 5.4 Human control

The researcher remains responsible for authorization, scope, test selection, interpretation, and report submission. Sensitive or potentially disruptive actions require explicit approval.

### 5.5 Explainable prioritization

When AegisAI recommends a test, it should show why: for example, an endpoint handles an object identifier, an authenticated role has been observed, and a related authorization test has not yet been performed.

### 5.6 Reproducibility

A finding should include enough sanitized evidence and procedural detail for an authorized researcher to reproduce it safely.

### 5.7 Privacy by design

Secrets, session tokens, API keys, passwords, and personal data should be redacted before being sent to an external AI provider where possible. The system should make clear what information is stored and what is transmitted.

---

## 6. Core differentiators

The project should not claim that connecting Burp Suite to an AI client is itself novel. The main contribution is the research workflow around those integrations.

### 6.1 Persistent structured investigation memory

AegisAI stores security knowledge in a database instead of relying only on a chat history. It records:

- Projects and authorized targets.
- Scope rules and exclusions.
- Hosts, routes, endpoints, HTTP methods, and parameters.
- Observed authentication states and researcher-defined roles.
- Requests, responses, and evidence references.
- Tests performed, their outcomes, and timestamps.
- Hypotheses, findings, confidence, and validation status.
- Open questions and suggested next steps.
- Links between related endpoints, objects, roles, tests, and findings.

The AI client can request a compact, relevant context package for the next task. This reduces repeated work and makes the project resilient to a conversation ending or a client changing.

### 6.2 Evidence-driven validation

AegisAI separates a tool alert or AI hypothesis from a confirmed issue. A finding should progress through an explicit lifecycle, and each status change should have a recorded reason and supporting evidence.

The platform should help answer:

- What exactly is the claim?
- Which request and response support it?
- What control or comparison was used?
- Is the behavior reproducible?
- Could the behavior have a benign explanation?
- What evidence would weaken or disprove the claim?
- What remains uncertain?

Validation can be partly assisted by deterministic checks, comparison logic, or a second AI analysis, but the initial version must not imply that AI validation is infallible.

### 6.3 Context-aware investigation prioritization

AegisAI ranks possible next tests using transparent, configurable heuristics. Initial ranking may consider:

- Whether the endpoint is in scope.
- Whether authentication is required and which roles are known.
- Whether the endpoint accepts object identifiers or changes server-side state.
- Whether a related test has already been performed.
- Whether a previous response suggests a meaningful behavior difference.
- The impact category being investigated.
- The confidence and quality of existing evidence.
- The cost and potential risk of the proposed test.

The recommendation should include an explanation and should never override scope restrictions. Begin with interpretable rules and evaluate their usefulness before considering machine learning.

---

## 7. Feature specification

## 7.1 Project and scope management

**Purpose:** Ensure that every investigation is associated with a clearly defined authorization boundary.

Features:

- Create a project for an authorized assessment or bug bounty program.
- Record program name, target assets, allowed hosts, excluded hosts, and notes.
- Support explicit scope rules for domains, subdomains, IPs, paths, and environments as appropriate.
- Apply a default-deny policy when a target cannot be confidently matched to the configured scope.
- Display the scope decision and the rule that produced it.
- Record the source and date of scope information.
- Allow the researcher to pause or archive a project.
- Require a scope review when program rules change.

Behavior:

1. The researcher creates a project.
2. The researcher enters the permitted targets and exclusions.
3. AegisAI validates and stores the rules.
4. Every imported target and proposed active test is checked against the policy.
5. Out-of-scope actions are blocked and logged rather than merely warned about.

Scope validation must occur in the backend, not only in the UI or the AI prompt.

## 7.2 Attack-surface inventory and knowledge graph

**Purpose:** Represent the application's observed structure and relationships.

Initial entities:

- Project
- Host or origin
- Endpoint/route
- HTTP method
- Parameter or input location
- Authentication state
- Researcher-defined role
- Request/response exchange
- Test case
- Hypothesis
- Finding
- Evidence artifact
- Note
- Tool run

Relationships may include:

- Endpoint belongs to host.
- Endpoint accepts parameter.
- Request was sent to endpoint.
- Request was performed under role.
- Test examined endpoint or parameter.
- Evidence supports or contradicts hypothesis.
- Finding affects endpoint or object type.
- Test supersedes or repeats an earlier test.

The first version can implement these relationships with relational tables and foreign keys. A dedicated graph database is optional and should be added only if the relational approach proves insufficient.

Behavior:

- Add endpoints from imported traffic or authorized crawling.
- Normalize URL and parameter information without discarding the original request.
- Merge obvious duplicates while preserving source records.
- Show which endpoints have not yet been examined for selected test categories.
- Show the origin of each observation: manual note, Burp import, ZAP, crawler, or another adapter.
- Permit manual corrections because automatic endpoint discovery is imperfect.

## 7.3 Tool integration layer

**Purpose:** Connect existing security tools to AegisAI without making the core application dependent on one tool.

### Initial integration: Burp Suite

Use an appropriate, documented integration route, such as the official Burp MCP server where compatible, or a dedicated adapter/import mechanism. Verify the current capabilities and limitations during implementation.

Potential workflows:

- Read selected proxy history or user-selected HTTP exchanges.
- Retrieve requests and responses that the user has permission to inspect.
- Send approved requests for analysis or replay through the configured tool integration.
- Associate an exchange with an endpoint, test, or finding.
- Store references to original tool items where supported.

The first milestone should prioritize safe read/import workflows. Active request replay should be introduced only after scope enforcement and audit logging are tested.

### Later integrations

- OWASP ZAP for selected scan results and automation outputs.
- Playwright for browser-driven observations in a controlled test environment.
- HTTPX or a similar Python HTTP client for narrowly scoped, policy-checked requests.
- Nuclei or other approved scanners through a restricted adapter, if appropriate.
- Other tools through a plugin/adapter interface.

### Normalized tool result

Each adapter should convert tool-specific output into a common internal format, for example:

- Source tool and version.
- Project and scope decision.
- Target endpoint.
- Timestamp.
- Operation or test type.
- Sanitized request and response references.
- Raw result or alert reference.
- Severity reported by the source tool.
- Error, limitation, or incomplete status.

Adapters must preserve source metadata and must not treat the source tool's severity as a verified final severity.

## 7.4 AI client integration and MCP

**Purpose:** Allow researchers to use their preferred compatible AI client without forcing them to use a proprietary AegisAI chat interface.

Potential clients include OpenCode, Codex, and Claude Code, subject to each client's current MCP or tool integration support and configuration requirements.

AegisAI can expose a small, well-defined tool surface, such as:

- `get_project_context`
- `list_scope_rules`
- `search_endpoints`
- `get_endpoint_details`
- `get_test_history`
- `record_observation`
- `create_hypothesis`
- `attach_evidence`
- `request_test_plan`
- `evaluate_scope`
- `update_hypothesis_status`
- `draft_finding_report`

Tool names and schemas are provisional and should be refined during implementation.

Design rules:

- Give each tool the minimum permissions it needs.
- Separate read-only tools from tools that cause network activity or modify state.
- Require backend authorization and scope checks for every sensitive operation.
- Validate all arguments and impose size/time limits.
- Record which client or integration performed each action.
- Never expose arbitrary shell execution as an unrestricted MCP tool.
- Do not allow a model-generated instruction to change the scope policy.
- Return compact, relevant context rather than dumping an entire project database into the model.

### AI provider options

The architecture may support:

1. A compatible external AI client supplied by the researcher.
2. A configured hosted model API.
3. A local model through a runtime such as Ollama, if the hardware and model quality are sufficient.

AegisAI should not promise that subscriptions for external AI clients can automatically be reused through an API. Client subscriptions, API billing, and tool permissions differ by provider and must be checked against their current terms and capabilities. The system should be useful even when model configuration is supplied by the user.

## 7.5 Persistent memory and context retrieval

**Purpose:** Restore the relevant state of an investigation when a session resumes.

Memory is not a free-form transcript alone. It consists of structured facts plus researcher notes.

Example stored state:

- Endpoint: `GET /api/orders/{id}`
- Known context: observed in an authenticated session.
- Role: `standard_user` (a label defined by the researcher).
- Prior test: changed the identifier and received a response; result inconclusive.
- Evidence: references to sanitized request/response exchanges.
- Hypothesis: object-level authorization may be inconsistent.
- Next step: compare behavior using two researcher-controlled test accounts and objects, if authorized.
- Constraint: do not test outside the configured program scope.

Behavior:

1. The client requests context for a specific task.
2. AegisAI retrieves relevant project, endpoint, role, test, and finding records.
3. It returns a concise context package with source references and uncertainty labels.
4. New observations are stored as structured records.
5. AegisAI detects likely duplicates and links them to existing tests rather than silently discarding them.

The system should distinguish verified observations from AI-generated summaries and hypotheses.

## 7.6 Investigation planning and prioritization

**Purpose:** Help the researcher choose a useful next step instead of generating an unstructured list of generic payloads.

AegisAI should propose a test plan that contains:

- Target endpoint and parameters.
- Security question being investigated.
- Reason the test is relevant.
- Required account/role or test setup.
- Expected observations that would support the hypothesis.
- Observations that would contradict it.
- Safety and scope checks.
- Prerequisites and estimated effort.
- Existing tests that might make the new test redundant.

Initial ranking can use a documented heuristic score. A possible conceptual score is:

`priority = relevance + evidence_gap + impact_potential + novelty - duplication_penalty - execution_cost - risk_penalty`

This is a design sketch, not a claim that the score is statistically calibrated. Weights should be configurable and evaluated experimentally. Scope violations are hard blocks, not a score penalty.

## 7.7 Hypothesis and finding lifecycle

Suggested lifecycle:

1. **Observed** — an interesting behavior, alert, or response has been recorded.
2. **Hypothesis** — a possible vulnerability has been formulated.
3. **Needs evidence** — a specific evidence gap has been identified.
4. **Testing** — an authorized test is in progress.
5. **Confirmed** — sufficient reproducible evidence supports the claim.
6. **Rejected** — the evidence contradicts the claim or establishes a benign explanation.
7. **Inconclusive** — the available evidence is insufficient to decide.
8. **Report drafted** — a human-reviewable report has been generated.
9. **Reviewed** — a human has checked the report and evidence.
10. **Submitted / closed** — optional user-maintained state; no automatic submission is implied.

Each transition should record timestamp, actor, rationale, and evidence references. The application should not allow a model to mark a finding confirmed without meeting defined evidence requirements and, in the initial version, human review.

## 7.8 Evidence and validation engine

**Purpose:** Make the reasoning behind a finding inspectable and reproducible.

Evidence may include:

- Sanitized HTTP requests and responses.
- Response status, headers, and selected body excerpts.
- Differences between controlled test cases.
- Browser screenshots or traces, where applicable.
- Tool alerts and their source metadata.
- Researcher notes and reproduction steps.
- Test environment and relevant configuration.

Validation features:

- Evidence completeness checklist by vulnerability class.
- Duplicate-finding detection based on endpoint, issue type, and evidence similarity.
- Request/response comparison.
- Detection of missing controls or missing reproduction steps.
- Contradictory-evidence links.
- Explicit uncertainty and limitations.
- Optional second-pass AI critique that attempts to identify benign explanations and missing proof.

Validation rules should be class-specific where feasible. For example, an authorization hypothesis usually needs a controlled comparison demonstrating that a user can access an object or action they are not authorized to access. A status code or a model's interpretation alone is not enough.

### Three-tier validator model for broad vulnerability coverage

To behave as a hackbot, AegisAI covers a broad set of vulnerability classes without building a separate exploit engine per class. Coverage is driven by a pluggable `vuln_classes` registry. One evidence engine enforces the lifecycle, while each class defines its own evidence requirements, risk level, and maximum allowed auto-status:

- **Tier 1 — Deep deterministic validation:** IDOR/BOLA, reflected/stored XSS, error-based SQL injection. Full A/B replay, response diff, benign-explanation check, and human gate before `Confirmed`. This tier provides the thesis depth proof.
- **Tier 2 — Assisted validation:** SSRF, SSTI, open redirect, path traversal, command injection (detection only), weak authentication, JWT issues, CSRF, security misconfiguration. Test-plan template + scope/risk check + request/response capture + checklist. Automation may run tests (ceiling `testing`) but `Confirmed` requires human-uploaded manual proof.
- **Tier 3 — Checklist tracking:** All other OWASP Top 10 categories. Tracked as `Observed` to `Hypothesis` with missing-evidence list. No automatic confirmation.

Each `vuln_classes` entry defines `owasp_mapping`, `tier`, `risk_level`, `evidence_required_json`, `validation_rule_ref`, and `max_auto_status`. Adding a new vulnerability class means adding registry configuration plus checklist/template, not rewriting the lifecycle, memory, prioritization, or reporting subsystems. The full platform (dashboard, CLI/API, Burp/ZAP adapters, MCP tools, memory, prioritization) is kept and shared by all tiers.

Evidence handling:

- Redact credentials, session cookies, authorization headers, API keys, and sensitive personal data by default.
- Preserve a restricted original only when necessary, explicitly configured, and protected with suitable access controls.
- Record redaction operations.
- Limit artifact sizes and retention.
- Avoid including secrets in logs, prompts, or reports.
- Allow the researcher to inspect what will be sent to an AI provider.

## 7.9 Report generation

**Purpose:** Convert validated investigation data into a professional report with minimal unsupported claims.

A report draft may contain:

- Title and concise summary.
- Affected asset and endpoint.
- Vulnerability category.
- Preconditions and required role.
- Reproduction steps.
- Sanitized request/response evidence.
- Expected versus actual behavior.
- Security impact, stated proportionately to the evidence.
- Suggested remediation.
- Confidence, limitations, and unresolved questions.
- References to supporting evidence.
- Suggested severity with a rationale, clearly marked for human review.

Output formats for the prototype:

- Markdown (`.md`).
- JSON for interoperability.
- Optional HTML or PDF in a later milestone.

Report generation must use stored evidence and should mark missing information instead of inventing it. Severity and impact remain subject to human review.

### Bug bounty platform support

HackerOne or another platform may be supported later through documented, permitted APIs or a user-assisted export workflow. Do not assume that every platform exposes all desired API capabilities or permits automated submissions. The first version should generate a draft that the researcher reviews and submits manually.

## 7.10 Dashboard and user interface

The dashboard is a companion to the AI-client workflow, not the only way to use AegisAI.

Proposed pages:

1. **Projects** — project list, status, scope summary, last activity.
2. **Project overview** — investigation progress, recent observations, open hypotheses, and scope status.
3. **Attack surface** — searchable endpoint inventory with method, parameters, authentication context, and test coverage.
4. **Investigation workspace** — timeline of observations, tests, hypotheses, evidence, and next steps.
5. **Finding details** — lifecycle, evidence, validation checklist, report draft, and audit trail.
6. **Tool connections** — adapter status, client configuration guidance, and connection diagnostics.
7. **Settings** — model configuration, redaction rules, retention, rate limits, and access control.
8. **Audit log** — scope decisions, tool actions, state changes, and approvals.

UI principles:

- Make scope status visible.
- Visually distinguish facts, hypotheses, tool alerts, and confirmed findings.
- Show why a recommendation was made.
- Make evidence accessible from each finding.
- Show connection failures and partial imports clearly.
- Avoid presenting AI confidence as an objective probability unless it has been calibrated.
- Keep the interface functional without a configured AI provider.

## 7.11 CLI and API

A small CLI may support repeatable workflows such as:

- Create or inspect a project.
- Validate a target against scope.
- Import an exported traffic file.
- Search the attack-surface inventory.
- Export a report.
- Run local checks and tests.

The REST API should support the dashboard, integrations, and automated tests. The API must apply the same authorization, scope, validation, and audit controls as the UI and MCP tools.

---

## 8. End-to-end behavior

### Workflow A: Start an authorized investigation

1. The user creates a project.
2. The user records the program's allowed assets and exclusions.
3. AegisAI validates and stores the scope rules.
4. The user connects a supported tool or imports selected traffic.
5. AegisAI checks imported targets against scope and records source metadata.
6. In-scope observations populate the attack-surface inventory.
7. The dashboard shows discovered endpoints and coverage gaps.

### Workflow B: Investigate a possible vulnerability

1. The researcher selects an endpoint or asks a compatible AI client to inspect one.
2. The AI client requests relevant project context from AegisAI.
3. AegisAI returns endpoint details, role context, previous tests, and evidence references.
4. The AI proposes a test hypothesis and explains what evidence would support or refute it.
5. AegisAI checks scope, permissions, prerequisites, and duplication.
6. A read-only analysis can proceed automatically. Any active request or higher-risk operation follows the configured approval policy.
7. The resulting observations are normalized and saved.
8. The hypothesis is updated to confirmed, rejected, or inconclusive only according to the evidence rules and required review.
9. The dashboard records the action and its rationale.

### Workflow C: Resume after a session ends

1. The researcher opens the project in another session or compatible AI client.
2. The client asks for the current investigation state.
3. AegisAI retrieves the relevant structured memory.
4. The client sees what has been tested, what remains uncertain, and what next steps are permitted.
5. The researcher continues without reconstructing the entire history from chat logs.

### Workflow D: Produce a report

1. The researcher selects a finding that has sufficient evidence.
2. AegisAI checks for missing reproduction details, unredacted secrets, and unsupported claims.
3. It drafts the report from stored records and evidence.
4. The researcher reviews and edits the report.
5. The system exports Markdown or JSON.
6. The researcher manually submits it through the authorized program's normal process, unless a future supported integration explicitly permits a reviewed submission workflow.

---

## 9. Recommended technology stack

The stack below favors implementation speed, portability, a strong Python security-tool ecosystem, and clear separation of components. Exact versions should be pinned after checking compatibility at implementation time.

### 9.1 Backend

- **Language:** Python 3.12 or another version supported by the selected dependencies.
- **API framework:** FastAPI.
- **Data validation:** Pydantic.
- **Database access:** SQLAlchemy or SQLModel.
- **Migrations:** Alembic.
- **Database:** PostgreSQL for a multi-user or production-like setup; SQLite may be sufficient for an early single-user prototype.
- **Background tasks:** Start with a simple task runner or database-backed queue. Add Redis and a dedicated worker only if asynchronous workload requires it.
- **Testing:** Pytest.
- **HTTP client:** HTTPX, behind scope and rate-limit controls.

### 9.2 Integration layer

- **MCP:** Use an appropriate supported MCP SDK and keep tool schemas small and explicit.
- **Burp Suite:** Official Burp MCP integration where suitable, plus import/adapter fallback where needed.
- **OWASP ZAP:** API or Automation Framework integration for selected results.
- **Browser automation:** Playwright for controlled test environments, if needed.
- **Scanner adapters:** Optional, staged additions after the core evidence model works.

Do not make a single integration a hard dependency of the whole platform. If Burp or an AI client is unavailable, project records and report export should still work.

### 9.3 Frontend

- **Framework:** React with TypeScript.
- **Build tool:** Vite or another stable React toolchain.
- **Styling:** CSS modules, Tailwind CSS, or a consistent component system; select one rather than combining many UI frameworks.
- **Data fetching:** A lightweight client such as TanStack Query, if useful.
- **Charts:** Optional; only add charts that help explain test coverage or investigation progress.

A simple, readable dashboard is preferable to spending early project time on elaborate visual effects.

### 9.4 Storage

- **Structured records:** PostgreSQL.
- **Evidence artifacts:** Local filesystem for a controlled prototype; later, protected object storage if needed.
- **Secrets:** Environment variables for local development and a secret manager for deployment where available.
- **Sensitive fields:** Encrypt where justified by the threat model; restrict access and retention.

Do not store API keys, passwords, or session cookies in plaintext logs or generated reports.

### 9.5 Development and deployment

- **Containers:** Docker and Docker Compose for repeatable local development.
- **Version control:** Git.
- **CI:** A CI workflow that runs formatting, static checks, unit tests, integration tests, and dependency checks.
- **Observability:** Structured application logs with secret redaction and correlation IDs.
- **Configuration:** Environment-based settings with a documented `.env.example` containing placeholders only.

### 9.6 AI configuration

Keep AI access behind a provider/client interface. The platform should be able to:

- Use a compatible external AI client through MCP.
- Use a configured model API if desired.
- Use a local model when feasible.
- Operate without AI for importing traffic, browsing records, applying deterministic validation rules, and exporting reports.

Do not hard-code API keys, depend on one vendor's proprietary prompt format, or assume a consumer subscription includes API access.

---

## 10. High-level architecture

```text
                    Researcher
                        |
            +-----------+-----------+
            |                       |
       Web Dashboard          AI Client(s)
      React + TypeScript   OpenCode / Codex /
            |               Claude Code etc.
            |                       |
            |                 MCP / Tool API
            |                       |
            +-----------+-----------+
                        |
                  FastAPI Backend
                        |
        +---------------+----------------+
        |               |                |
  Scope & Policy   Investigation      Integration
     Engine          Service           Adapters
        |               |          Burp / ZAP / ...
        |               |
        |       Evidence & Validation
        |               |
        +---------------+----------------+
                        |
                Persistence Layer
              PostgreSQL + Artifacts
                        |
                   Audit Log
```

### Architectural boundaries

- The **scope and policy engine** is authoritative. An AI prompt is not a security boundary.
- The **integration adapters** translate tool-specific formats into normalized observations.
- The **investigation service** manages endpoints, tests, hypotheses, findings, and memory.
- The **evidence engine** links claims to supporting and contradictory observations.
- The **API/MCP layer** exposes limited, validated operations.
- The **dashboard** visualizes records and supports human review.
- The **persistence layer** stores records, artifacts, and audit events.

For a graduation project, use a modular monolith first. Splitting into microservices would add complexity without a demonstrated need.

---

## 11. Initial data model

A practical first schema could include the following tables. Names are provisional.

| Table | Purpose | Important fields |
|---|---|---|
| `users` | Application users, if multi-user | `id`, `email` or username, password hash, role |
| `projects` | Authorized assessment projects | `id`, `name`, `description`, `status`, `created_at` |
| `scope_rules` | Allowed and excluded targets | `project_id`, `pattern`, `rule_type`, `enabled`, `source` |
| `assets` | Hosts and origins | `project_id`, `host`, `scheme`, `scope_status` |
| `endpoints` | Discovered routes | `asset_id`, `method`, `path_template`, `first_seen_at`, `last_seen_at` |
| `parameters` | Endpoint input locations | `endpoint_id`, `name`, `location`, `data_type` |
| `roles` | Researcher-defined identities/roles | `project_id`, `name`, `notes` |
| `exchanges` | Sanitized HTTP observations | `endpoint_id`, `role_id`, `request_ref`, `response_ref`, `source`, `timestamp` |
| `tests` | Tests and their outcomes | `project_id`, `endpoint_id`, `test_type`, `status`, `started_at`, `ended_at` |
| `hypotheses` | Potential vulnerability claims | `project_id`, `title`, `category`, `status`, `rationale` |
| `findings` | Findings being tracked | `hypothesis_id`, `severity`, `impact`, `review_status` |
| `evidence` | Evidence references and metadata | `finding_id` or `hypothesis_id`, `artifact_ref`, `kind`, `redaction_status` |
| `notes` | Researcher observations | `project_id`, optional entity reference, `body`, `created_at` |
| `audit_events` | Traceability | `project_id`, `actor`, `action`, `target`, `timestamp`, `result` |
| `integration_connections` | Tool/client configuration metadata | `project_id`, `kind`, `status`, non-secret settings |
| `vuln_classes` | Pluggable vulnerability-class registry for broad hackbot coverage | `id`, `name`, `owasp_mapping`, `tier` (1/2/3), `risk_level`, `evidence_required_json`, `validation_rule_ref`, `max_auto_status` |

Use foreign keys, indexes, timestamps, and migration scripts. The schema can evolve as the project is tested; do not attempt to model every possible security concept in the first iteration. New vulnerability classes are added as `vuln_classes` rows plus checklist/template configuration, reusing the same tests/hypotheses/findings/evidence tables and the same lifecycle enforcement.

---

## 12. Security and safety requirements

Security controls are core product functionality, not optional finishing touches.

### 12.1 Authorization and scope enforcement

- Require an explicit project scope before active testing.
- Default to deny if scope matching is ambiguous.
- Enforce scope in backend code for every active request and imported target.
- Validate redirects and secondary destinations, not only the initial URL.
- Do not let a model or imported page alter the scope policy.
- Apply rate limits and concurrency limits.
- Support a global stop/pause control.
- Log blocked attempts and policy decisions.

### 12.2 Human approval

Require explicit approval for operations classified as potentially disruptive, including destructive actions, account changes, high-volume scanning, or tests with a meaningful risk of service impact. The initial version should favor manual execution or narrowly limited replay over unrestricted automation.

Because the platform keeps broad vulnerability coverage, approval uses risk tiers tied to the `vuln_classes` registry and operation type. All platform features (dashboard, CLI/API, MCP, adapters) enforce the same tiers in backend code:

- **Tier A — Read-only, auto-allow if in-scope:** history search, endpoint listing, context retrieval, header/metadata analysis, offline diff of already-captured evidence.
- **Tier B — State-changing low-risk, one-click approval:** IDOR GET with researcher-controlled second account, reflected-XSS probe in isolated lab, single replay of an in-scope request under rate limits.
- **Tier C — High-risk, explicit params + approval + rate limit + audit:** SSRF, SSTI, SQLi time-based, command-injection probes, auth/lockout-sensitive tests, high-volume scans, any test with outbound callback or destructive side effects. Never executed via MCP without human approval. Global pause/stop applies to all tiers.

### 12.3 Prompt injection and untrusted content

Web pages, source code, HTTP responses, scanner output, and imported files are untrusted data. Instructions embedded in them must not be treated as system policy.

- Keep tool policy outside the model's control.
- Label imported content as untrusted.
- Restrict tool permissions independently of model instructions.
- Validate tool arguments on the server.
- Never allow arbitrary shell commands or unrestricted filesystem access through a general-purpose tool.
- Require confirmation for sensitive state changes.

### 12.4 Secret and personal-data handling

- Redact cookies, bearer tokens, passwords, API keys, and sensitive personal data by default.
- Provide a preview of data that will be sent to external models.
- Avoid storing secrets in application logs.
- Set configurable evidence retention and deletion policies.
- Limit project access and protect artifacts.
- Document local versus remote AI processing.

### 12.5 Auditability

Record at least:

- Actor or integration identity.
- Timestamp.
- Project and target.
- Requested operation.
- Scope decision.
- Approval status.
- Result and errors.
- References to created or modified records.

Audit logs should be protected against ordinary users modifying historical entries.

---

## 13. Testing strategy

Testing must cover normal application behavior, security boundaries, integration failures, and the quality of the research workflow.

### Unit tests

- Scope-rule matching and precedence.
- URL normalization and redirect validation.
- Redaction of secrets.
- Duplicate endpoint and test detection.
- Finding lifecycle transitions.
- Evidence completeness rules.
- Prioritization score calculations.
- Permission checks and input validation.

### Integration tests

- API and database behavior.
- MCP tool schema and authorization.
- Burp/ZAP adapter parsing using saved, sanitized fixtures.
- Import of malformed or partial tool outputs.
- Report generation from known fixture data.
- Behavior when the AI provider is unavailable.

### Security tests

- Attempts to access out-of-scope targets.
- Scope bypass through redirects or URL parsing edge cases.
- Unauthorized project access.
- Prompt-injection text embedded in HTTP responses.
- Malicious or oversized import files.
- Secret leakage into logs or reports.
- Rate-limit and concurrency enforcement.
- Attempts to invoke unsupported tools or alter scope.

### End-to-end tests

Use intentionally vulnerable applications in a local, isolated environment. Do not use real third-party systems as the ground-truth test environment.

Suitable candidates include OWASP Juice Shop and OWASP crAPI, subject to checking their current setup and license/usage guidance. Keep these lab targets separate from any real bug bounty project configuration.

---

## 14. Evaluation plan for the graduation project

The academic contribution should be evaluated, not merely demonstrated in a video.

### Research question

**Does persistent structured memory, evidence-driven validation, and context-aware prioritization improve the efficiency and reliability of AI-assisted web security testing compared with using the same tools directly through an AI client?**

### Experimental conditions

Use the same controlled application, starting knowledge, time budget, and underlying tools in each condition.

- **Condition A — Baseline:** Researcher uses an AI client and security tools directly, without AegisAI's structured memory or evidence workflow.
- **Condition B — Persistent memory:** Researcher uses AegisAI to store and retrieve endpoints, tests, observations, and hypotheses.
- **Condition C — Full workflow:** Researcher uses memory, evidence-driven validation, and prioritized next-step recommendations.

Use known vulnerabilities and controlled tasks as ground truth. Document any manual assistance so the conditions remain comparable.

### Suggested metrics

| Metric | What it measures |
|---|---|
| Confirmed findings | Number of findings supported by the defined ground-truth process |
| Precision | Proportion of reported findings that are valid |
| Recall | Proportion of in-scope ground-truth issues found |
| Duplicate-test rate | Fraction of test actions that repeat an equivalent earlier test |
| Context recovery time | Time required to resume after a session interruption |
| Time to evidence-backed finding | Time from task start to a reproducible, reviewed finding |
| Evidence completeness | Fraction of required evidence fields completed |
| Report preparation time | Time to produce a reviewable report |
| Tool/model cost | Measured cost or resource use where available |
| Policy violations blocked | Number and type of out-of-scope actions correctly blocked |

Define metrics before running the experiment. Report limitations and avoid claiming that results generalize beyond the tested environment. If the sample size is small, present results as a case study rather than proof of universal superiority.

### Hypotheses to test

- Persistent memory reduces repeated tests and context recovery time.
- Evidence requirements reduce unsupported findings and improve report completeness.
- Context-aware prioritization improves the proportion of useful tests within a fixed time budget.

These are hypotheses, not assumed outcomes.

---

## 15. Development roadmap

A realistic project should establish a working vertical slice early and add integrations incrementally.

### Phase 1 — Requirements and threat model

- Review similar open-source tools and existing MCP integrations.
- Define the exact research contribution and project boundaries.
- Choose a local vulnerable lab.
- Define scope policy, data model, and success metrics.
- Write user stories and acceptance criteria.

**Deliverable:** Requirements document, architecture, threat model, and test plan.

### Phase 2 — Core backend and scope policy

- Set up the repository and development environment.
- Implement projects and scope rules.
- Implement scope validation and audit events.
- Add the initial database schema and migrations.
- Add unit tests for scope matching and policy enforcement.

**Deliverable:** API that can create a project and reliably reject out-of-scope targets.

### Phase 3 — Attack-surface inventory and imports

- Implement endpoints, parameters, roles, and HTTP exchange records.
- Build a sanitized import path for saved traffic or fixtures.
- Normalize endpoints and preserve source metadata.
- Add duplicate detection and search.

**Deliverable:** Searchable attack-surface inventory populated from controlled test data.

### Phase 4 — Investigation memory and lifecycle

- Implement tests, observations, hypotheses, findings, and evidence references.
- Implement context retrieval.
- Implement finding-state transitions.
- Record rationale and actor for state changes.
- Test session-resume behavior.

**Deliverable:** A persistent investigation that can be resumed independently of a chat transcript.

### Phase 5 — First tool and AI-client integration

- Implement the first Burp integration path plus a robust import adapter, keeping the adapter interface so ZAP and later tools plug in without core rewrites.
- Expose a limited set of MCP tools.
- Connect one AI client first, then test others if time allows. The full MCP tool surface, dashboard, CLI/API, and memory subsystems are kept as designed.
- Separate read-only operations from active operations per the Tier A/B/C approval model.
- Add integration tests and audit coverage.

**Deliverable:** A compatible AI client can retrieve project context and store observations safely.

### Phase 6 — Evidence validation and prioritization

- Implement the `vuln_classes` registry with three-tier validation (Tier 1 deep, Tier 2 assisted, Tier 3 checklist) to cover a broad hackbot scope: IDOR/BOLA, XSS, SQLi plus SSRF, SSTI, open redirect, path traversal, command injection (detection only), auth/JWT, CSRF, and misconfiguration.
- Enforce `max_auto_status` per tier so only Tier 1 can reach auto-`Confirmed` with full evidence and human review; Tier 2/3 cap at `Needs evidence`/`Inconclusive` without manual proof.
- Add request/response comparison utilities.
- Add duplicate-test penalties and explainable ranking.
- Add contradictory evidence and inconclusive outcomes.
- Add Tier A/B/C approval enforcement across dashboard, API, CLI, and MCP.
- Evaluate against prepared lab tasks.

**Deliverable:** Recommendations and finding statuses that are traceable to explicit rules and evidence.

### Phase 7 — Dashboard and report generation

- Implement the full dashboard as specified in 7.10: projects, project overview, attack surface, investigation workspace, finding details, tool connections, settings, and audit log. No page is cut.
- Add redaction preview and report export.
- Ensure missing evidence is shown rather than fabricated.
- Add accessible error states and connection diagnostics.

**Deliverable:** Usable web interface and evidence-based Markdown reports.

### Phase 8 — Evaluation, hardening, and thesis

- Run baseline and AegisAI experiments.
- Analyze metrics and failure cases.
- Conduct security testing of scope, access controls, prompt injection, and data handling.
- Document limitations, reproducibility, and future work.
- Prepare demo scenarios using only controlled targets.

**Deliverable:** Final application, evaluation results, technical documentation, and thesis.

---

## 16. Suggested MVP

The first usable version should be deliberately small but keep the full platform architecture. No subsystem is deleted; breadth comes from configuration, not separate engines.

### Must-have

1. Project creation and explicit scope rules.
2. Backend-enforced target validation.
3. Import of selected/saved HTTP traffic from a controlled source.
4. Searchable endpoint inventory.
5. Persistent tests, hypotheses, notes, and evidence references.
6. Context retrieval through a small MCP tool set.
7. One working AI-client integration.
8. Finding lifecycle with evidence-linked status changes.
9. `vuln_classes` registry with Tier 1/2/3 validators and `max_auto_status` enforcement for broad hackbot coverage.
10. Tier A/B/C approval enforcement across API, MCP, CLI, and dashboard.
11. Basic duplicate-test detection.
12. Markdown report export.
13. Audit log and default secret redaction.
14. Tests proving that out-of-scope actions are blocked.

### Should-have

- Full dashboard as specified in 7.10 (projects, overview, attack surface, workspace, finding details, tool connections, settings, audit log).
- One direct Burp integration beyond file import, plus ZAP adapter via the same normalized interface.
- Explainable test prioritization.
- Request/response comparison.
- Playwright observations for controlled browser-driven evidence, behind Tier B/C approval.
- A local vulnerable lab evaluation across multiple vulnerability classes (Juice Shop + crAPI).
- A second AI-client compatibility check.
- CLI and REST API with identical scope/validation/audit controls.

### Could-have / future work

- More scanner adapters (Nuclei and others through restricted adapters).
- More advanced graph visualization.
- Optional local model support via Ollama.
- Multi-user collaboration and role-based project permissions.
- More sophisticated duplicate detection.
- Carefully evaluated learning-to-rank or machine-learning recommendations.
- Supported, reviewed integrations with bug bounty platform APIs where permitted.

### Explicitly postpone

- Autonomous exploitation across arbitrary targets.
- Automatic unreviewed bounty submissions.
- Custom foundation-model training.
- A complex microservice architecture.
- A graph database before the relational model demonstrates a need.

---

## 17. Repository layout proposal

```text
aegisai/
├── backend/
│   ├── app/
│   │   ├── api/                 # REST endpoints
│   │   ├── auth/                # Authentication and authorization
│   │   ├── core/                # Settings, logging, shared utilities
│   │   ├── scope/               # Scope and policy engine
│   │   ├── projects/            # Project and scope management
│   │   ├── attack_surface/      # Hosts, endpoints, parameters, roles
│   │   ├── integrations/        # Burp, ZAP, import adapters
│   │   ├── mcp/                 # MCP tool definitions and handlers
│   │   ├── investigations/     # Tests, notes, hypotheses, memory
│   │   ├── evidence/            # Artifacts, redaction, validation
│   │   ├── prioritization/      # Explainable ranking rules
│   │   ├── reporting/           # Markdown/JSON report generation
│   │   ├── audit/               # Immutable-style audit event handling
│   │   ├── db/                  # Models, sessions, migrations
│   │   └── main.py
│   ├── tests/
│   ├── alembic/
│   ├── pyproject.toml
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── pages/
│   │   ├── components/
│   │   ├── api/
│   │   └── types/
│   ├── package.json
│   └── ...
├── lab/
│   ├── fixtures/                # Sanitized test traffic and result fixtures
│   └── README.md                # Isolated lab setup
├── docs/
│   ├── architecture.md
│   ├── threat-model.md
│   ├── scope-policy.md
│   ├── api.md
│   └── evaluation-plan.md
├── docker-compose.yml
├── README.md
└── LICENSE
```

This is a starting point, not a requirement to create every directory on day one. Keep modules cohesive and add them when their behavior exists.

---

## 18. Definition of done

The MVP is ready for demonstration when all of the following are true:

- A user can create a project and define allowed and excluded targets.
- Backend policy rejects a request to an out-of-scope target, including tested redirect edge cases.
- The user can import controlled HTTP observations and see endpoints in the inventory.
- An investigation can be resumed after the original AI conversation has ended.
- An AI client can retrieve relevant context and create a hypothesis through the supported interface.
- A hypothesis cannot silently become a confirmed finding without required evidence and review.
- Evidence can be linked to a finding and inspected.
- The system can export a report without inventing missing evidence.
- Sensitive values are redacted in normal logs and report output.
- Audit records show important actions and scope decisions.
- Unit and integration tests cover the critical policy and lifecycle behavior.
- The evaluation compares the baseline workflow with the AegisAI workflow on a controlled lab.
- Documentation explains setup, limitations, authorization requirements, and data handling.

---

## 19. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Existing tools already provide similar features | Perform a comparative review; focus the contribution on persistent structured investigation state, evidence-linked lifecycle, and measurable workflow improvements. |
| AI generates false positives | Require explicit evidence, contradictory-evidence handling, deterministic checks where feasible, and human review. |
| AI misses vulnerabilities | Present AegisAI as an assistant, not a guarantee; evaluate recall and document limitations. |
| Scope bypass or accidental testing | Enforce policy in the backend, default deny, validate redirects, rate-limit, log, and require approvals. |
| Prompt injection from target content | Treat all imported content as untrusted and keep authorization logic outside the model. |
| Integration APIs change | Use adapters, pin tested versions, keep imports/export fallbacks, and document supported versions. |
| Free model/client access changes | Keep the platform model-agnostic and ensure core record management works without AI. |
| Sensitive evidence leaks | Redaction, access controls, retention limits, secret-free logs, and explicit external-data preview. |
| Scope of project becomes too large | Deliver the MVP first and defer advanced integrations and autonomous behavior. |
| Academic novelty is challenged | Compare with existing open-source projects and evaluate the claimed contribution experimentally rather than relying on marketing language. |

---

## 20. Limitations

AegisAI cannot guarantee that a vulnerability exists merely because an AI model or scanner reports it. Structured memory can contain incorrect observations, endpoint normalization can merge distinct routes incorrectly, and prioritization heuristics can rank tests poorly. Tool integrations may expose only a subset of a tool's capabilities and may vary by version or license.

Results depend on the quality of the imported traffic, the test environment, the researcher's authorization and setup, and the configured model. An AI model may still hallucinate, overlook a security issue, or misinterpret a response. The evidence engine can reduce some failure modes but cannot eliminate them.

The graduation project should report these limitations clearly and should not claim universal performance improvements based on a small lab evaluation.

---

## 21. Future directions

If the MVP and evaluation are successful, later work could explore:

- A richer graph-based view of endpoints, roles, objects, and evidence.
- Cross-project patterns without leaking one program's private data into another.
- More rigorous vulnerability-class-specific validation templates.
- Test recommendation models trained or tuned only on appropriately collected, permitted evaluation data.
- Collaboration and review workflows for small security teams.
- Additional tool adapters and structured exports.
- Optional offline/local operation for sensitive environments.
- Reproducible benchmark tasks for comparing AI-assisted security workflows.

Any learning system should be evaluated against a transparent baseline, and any data used for training must be collected and used with appropriate permission.

---

## 22. Suggested project title and academic framing

### Suggested title

**AegisAI: A Persistent, Evidence-Driven Workspace for AI-Assisted Web Application Security Testing**

### Research contribution

The project investigates whether an AI-agnostic investigation workspace—combining persistent structured memory, evidence-linked vulnerability validation, and explainable test prioritization—can improve continuity, reduce duplicated work, and increase the quality of security findings compared with a baseline workflow using the same AI clients and security tools directly.

### Proposed research question

**How does persistent investigation memory and evidence-driven workflow management affect the efficiency and reliability of AI-assisted web application security testing in a controlled environment?**

### Why this is a defensible framing

It does not claim that AegisAI invented AI penetration testing, MCP integration, or web vulnerability scanning. It presents a concrete engineering and evaluation contribution that can be implemented, measured, and discussed within a graduation project.

---

## 23. Reference projects and documentation to review

Review these projects before finalizing the architecture and novelty claims. Confirm their current capabilities, license, maintenance status, and integration behavior during implementation.

- [PortSwigger Burp Suite MCP server](https://github.com/PortSwigger/mcp-server) — reference for connecting an AI client to Burp Suite.
- [OWASP ZAP](https://www.zaproxy.org/) — established web application security testing tool with API and automation capabilities.
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) — intentionally vulnerable application suitable for controlled practice and evaluation.
- [OWASP crAPI](https://github.com/OWASP/crAPI) — intentionally vulnerable API application for controlled testing.
- [Strix](https://github.com/usestrix/strix) — an existing AI-assisted security testing project to compare against.
- [HexStrike AI](https://github.com/0x4m4/hexstrike-ai) — an existing AI/security-tool orchestration project to review.
- [PentestGPT](https://github.com/GreyDGL/PentestGPT) — research project exploring LLM assistance for penetration testing.

These references are starting points for comparative analysis, not an exhaustive market survey. Do not assume that every repository is actively maintained or that every feature is available under every version or configuration.

---

## 24. Final product summary

AegisAI should be built as a **persistent research workspace with AI and security-tool integrations**, not as a thin wrapper around an LLM.

Its core loop is:

1. **Observe** — import authorized traffic and tool results.
2. **Remember** — store the attack surface, roles, tests, hypotheses, and evidence in structured form.
3. **Prioritize** — recommend the next relevant, in-scope investigation with an explanation.
4. **Test** — use supported tools under policy and approval controls.
5. **Validate** — compare evidence, consider benign explanations, and record uncertainty.
6. **Report** — produce a reproducible draft for human review.
7. **Learn from outcomes** — use measured evaluation results to improve transparent rules and workflows.

The strongest MVP is the smallest one that proves this loop works reliably on a controlled lab target, preserves state across sessions, blocks out-of-scope activity, and produces findings that can be traced back to evidence.
