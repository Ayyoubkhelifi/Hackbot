# AegisAI (Hackbot) — API Contract & Tool Specification

> Master API Contract — REST Endpoints, SSE Streaming & Model Context Protocol (MCP) Tools
>
> HackBot interface map (canonical: `WORKFLOW.md §3`): every HackBot-concept
> operation below is a first-class MCP alias over the same backend — no DB
> access from agents, no state fragmentation. `list_projects` → `GET /projects`;
> `get_scope` → scope-rules/scope-check; `start_recon` → recon run or
> `full-recon` skill; `run_skill` → `POST /projects/{pid}/skills/run`;
> `get_attack_surface` → endpoints/assets; `get_findings` → hypotheses+findings;
> `submit_finding_candidate` → hypothesis+evidence (lands as Lead, never
> auto-confirmed); `get_live_status` → agent status + job events + SSE stream;
> `burp_*` → Burp adapter imports/repeater (scope-checked).

---

## 1. REST API Specification

All REST endpoints operate on `http://localhost:8000` (or configured base URL). All requests and responses are strictly typed JSON, unless specified as Server-Sent Events (SSE).

### 1.1 Projects & Scope Management

#### `POST /projects`
Creates a new security research project.
- **Request Body**:
  ```json
  {
    "name": "juice-shop-assessment",
    "description": "Authorized security assessment of local Juice Shop lab"
  }
  ```
- **Response** (`200 OK`):
  ```json
  {
    "id": 1,
    "name": "juice-shop-assessment",
    "description": "Authorized security assessment of local Juice Shop lab",
    "status": "active",
    "created_at": "2026-10-10T14:30:00Z"
  }
  ```

#### `POST /projects/{pid}/scope-rules`
Adds an allow or exclude rule to the project.
- **Request Body**:
  ```json
  {
    "pattern": "http://localhost:3000/*",
    "rule_type": "allow",
    "source": "program_brief"
  }
  ```
- **Response** (`200 OK`):
  ```json
  {
    "id": 1,
    "project_id": 1,
    "pattern": "http://localhost:3000/*",
    "rule_type": "allow",
    "enabled": true,
    "source": "program_brief",
    "created_at": "2026-10-10T14:30:00Z"
  }
  ```

#### `GET /projects/{pid}/scope-check?url={url}`
Validates a target URL against active project scope rules.
- **Response** (`200 OK`):
  ```json
  {
    "url": "http://localhost:3000/rest/user/login",
    "decision": "allowed",
    "rule": "http://localhost:3000/*",
    "checked_at": "2026-10-10T14:30:01Z"
  }
  ```

---

### 1.2 Agent Orchestrator & Live SSE Telemetry

#### `POST /projects/{pid}/agent/launch`
Launches the embedded autonomous agent on the project with defined focus and tools.
- **Request Body**:
  ```json
  {
    "focus_categories": ["IDOR", "XSS", "SQLi"],
    "enabled_tools": ["httpx", "burp_mcp", "zap"],
    "max_iterations": 25,
    "require_human_approval_tier": "B"
  }
  ```
- **Response** (`202 Accepted`):
  ```json
  {
    "run_id": "run-48f8a12e",
    "project_id": 1,
    "status": "running",
    "started_at": "2026-10-10T14:30:02Z"
  }
  ```

#### `GET /projects/{pid}/agent/live-stream`
Server-Sent Events (SSE) stream for real-time telemetry, thoughts, tool execution logs, and findings.
- **Response Headers**:
  - `Content-Type: text/event-stream`
  - `Cache-Control: no-cache`
  - `Connection: keep-alive`
- **Stream Event Format**:
  ```
  event: thought
  data: {"run_id":"run-48f8a12e","timestamp":"2026-10-10T14:30:03Z","thought":"Analyzing endpoint /api/BasketItems/1. Parameter 'id' accepts integer identifiers. Formulating IDOR hypothesis."}

  event: tool_call
  data: {"run_id":"run-48f8a12e","timestamp":"2026-10-10T14:30:04Z","tool":"request_test_plan","params":{"endpoint_id":4,"vuln_class_id":1}}

  event: approval_required
  data: {"approval_id":"appr-123","run_id":"run-48f8a12e","tier":"B","action":"Replay GET /rest/basket/2 with User-B token","risk":"Accessing other user's basket in lab","target_url":"http://localhost:3000/rest/basket/2"}

  event: hypothesis_created
  data: {"id":1,"title":"BOLA / IDOR in Basket Retrieval","category":"IDOR","status":"testing","endpoint_id":4}
  ```

#### `POST /projects/{pid}/agent/approve`
Approves or denies a pending Tier B/C action.
- **Request Body**:
  ```json
  {
    "approval_id": "appr-123",
    "approved": true,
    "rationale": "Authorized lab test under researcher supervision"
  }
  ```

#### `POST /projects/{pid}/agent/control`
Pauses, resumes, or aborts an active agent run.
- **Request Body**:
  ```json
  {
    "action": "pause" // "pause" | "resume" | "stop"
  }
  ```

---

### 1.3 Attack Surface & Investigation Management

#### `POST /projects/{pid}/import`
Imports raw or tool-generated HTTP exchanges (Burp, ZAP, HAR). Out-of-scope items are automatically dropped and logged.
- **Request Body**:
  ```json
  [
    {
      "url": "http://localhost:3000/api/users",
      "method": "GET",
      "request": "GET /api/users HTTP/1.1\r\nHost: localhost:3000\r\n\r\n",
      "response": "HTTP/1.1 200 OK\r\n\r\n[{\"id\":1}]",
      "status": 200,
      "source": "burp_proxy",
      "role": "admin"
    }
  ]
  ```
- **Response** (`200 OK`):
  ```json
  {
    "imported": 1,
    "blocked": 0,
    "created_endpoints": 1
  }
  ```

#### `GET /projects/{pid}/endpoints`
Returns the attack-surface inventory for the project with filtering options.
- **Query Params**: `q` (path search), `method`, `untested_only` (boolean).
- **Response** (`200 OK`):
  ```json
  [
    {
      "id": 1,
      "asset_id": 1,
      "method": "GET",
      "path_template": "/api/users",
      "parameters": [{"name": "id", "location": "query"}],
      "first_seen_at": "2026-10-10T14:30:00Z",
      "last_seen_at": "2026-10-10T14:30:00Z"
    }
  ]
  ```

#### `GET /projects/{pid}/context`
Returns a compact, structured resume package for resuming investigations without raw chat logs.
- **Query Params**: `endpoint_id` (optional).
- **Response** (`200 OK`):
  ```json
  {
    "project": {"id": 1, "name": "juice-shop-assessment"},
    "scope_rules": [{"pattern": "http://localhost:3000/*", "rule_type": "allow"}],
    "open_hypotheses": [{"id": 1, "title": "Possible IDOR in /api/BasketItems", "status": "testing"}],
    "tested_endpoints_count": 5,
    "untested_endpoints_count": 12,
    "uncertainty_label": "Hypotheses require differential proof before confirmation"
  }
  ```

---

### 1.4 Findings, Evidence & Reporting

#### `POST /projects/{pid}/hypotheses`
Formulates a new vulnerability hypothesis.
- **Request Body**:
  ```json
  {
    "endpoint_id": 1,
    "vuln_class_id": 1,
    "title": "BOLA in Order History Endpoint",
    "category": "IDOR",
    "rationale": "Identifier 'order_id' increments predictably without role check"
  }
  ```

#### `POST /hypotheses/{hid}/transition`
Updates the hypothesis lifecycle state with tier constraint enforcement.
- **Request Body**:
  ```json
  {
    "to": "confirmed",
    "human_review": true,
    "rationale": "Verified A/B differential responses between standard_user and attacker"
  }
  ```
- **Error Responses**:
  - `400 Bad Request`: Missing required evidence checklist for tier.
  - `403 Forbidden`: Automated transition to `confirmed` without `human_review=true`.

#### `POST /hypotheses/{hid}/evidence`
Attaches sanitized evidence artifact to the hypothesis.
- **Query Params**: `kind` (`request_response` | `diff` | `screenshot`), `artifact_ref`, `supports` (boolean).
- **Behavior**: Sensitive tokens automatically masked and redaction metadata attached.

#### `GET /hypotheses/{hid}/report`
Generates a structured, professional report draft in Markdown and JSON.
- **Response** (`200 OK`):
  ```json
  {
    "markdown": "# Vulnerability Report: BOLA in Order History\n...",
    "json": {
      "title": "BOLA in Order History",
      "severity": "High",
      "cvss": 7.5,
      "affected_endpoint": "GET /api/orders/{id}",
      "reproduction_steps": ["1. Login as user A...", "2. Request order B..."],
      "missing_fields": []
    }
  }
  ```

#### `POST /projects/{pid}/agent/instruct`
Sends an operator directive / instruction to the running agent without stopping or resetting state.
- **Request Body**:
  ```json
  {
    "instruction": "Focus strictly on authorization bypass / IDOR vulnerabilities on user profile and order routes."
  }
  ```
- **Response** (`200 OK`):
  ```json
  {
    "ok": true,
    "instruction": "Focus strictly on authorization bypass / IDOR vulnerabilities on user profile and order routes.",
    "status": "running"
  }
  ```

#### `DELETE /projects/{pid}`
Deletes an assessment project and all associated observations, hypotheses, and scope rules.
- **Response** (`200 OK`):
  ```json
  {
    "ok": true,
    "deleted": 1
  }
  ```

---


## 2. Model Context Protocol (MCP) Tool Registry

The AegisAI MCP server exposes 13 safe, policy-checked tools to external AI clients (Claude Code, OpenCode, Codex, Cursor) via stdio or SSE.

| Tool Name | Type | Description | Safety Properties |
|-----------|------|-------------|-------------------|
| `get_project_context` | Read | Retrieves compact project investigation summary & scope | `openWorldHint=False`, `destructiveHint=False` |
| `list_scope_rules` | Read | Lists active allow and exclude scope rules | `openWorldHint=False`, read-only |
| `evaluate_scope` | Read | Validates whether a target URL is strictly in-scope | Authoritative backend evaluation |
| `search_endpoints` | Read | Queries discovered attack-surface inventory by pattern | Read-only |
| `get_endpoint_details`| Read | Returns HTTP methods, parameters, and prior test history | Read-only |
| `get_test_history` | Read | Fetches prior tests and outcomes for an endpoint | Read-only |
| `request_test_plan` | Plan | Computes explainable priority score & test outline | Read-only planning |
| `draft_finding_report`| Read | Generates sanitized Markdown/JSON report draft | Read-only |
| `record_observation` | Write | Stores in-scope HTTP exchange observations | Enforces backend scope, auto-redacts |
| `create_hypothesis` | Write | Registers a new vulnerability hypothesis | Starts in `observed`/`hypothesis` state |
| `attach_evidence` | Write | Attaches supporting/contradicting evidence to hypothesis | Truncates & redacts secrets |
| `update_hypothesis_status`| Write | Requests lifecycle transition; blocks without evidence | Tier ceiling & human review enforced |
| `start_hunt` | Setup| Initial setup tool for fresh target projects | Read/write project setup |
