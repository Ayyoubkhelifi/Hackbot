"""Single SQLModel registry for the whole platform (modular monolith v1)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Field, SQLModel


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Project(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    description: str = ""
    status: str = "active"  # active | paused | archived
    scope_confirmed: bool = False  # human confirmed auto-parsed scope (setup flow); manual /projects attests directly
    created_at: datetime = Field(default_factory=_now)


class ScopeRule(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    pattern: str  # e.g. *.juiceshop.local, http://localhost:3000/api/*
    rule_type: str  # allow | exclude
    enabled: bool = True
    source: str = ""  # where the scope text came from
    created_at: datetime = Field(default_factory=_now)


class VulnClass(SQLModel, table=True):
    """Pluggable hackbot coverage registry — new vulns = new rows, not new engines."""

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str  # e.g. IDOR/BOLA
    owasp_mapping: str = ""
    tier: int = 3  # 1 deep | 2 assisted | 3 checklist
    risk_level: str = "medium"  # low | medium | high
    evidence_required_json: str = "[]"  # JSON list of required evidence kinds
    validation_rule_ref: str = ""
    max_auto_status: str = "needs-evidence"  # highest status automation may set


class Asset(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    host: str
    scheme: str = "http"
    port: int = 0  # 0 = scheme default (80/443); explicit otherwise
    service: str = ""  # service hint, e.g. "http:Juice Shop" (first-seen wins)
    scope_status: str = "unknown"  # in-scope | out-of-scope | unknown


class Endpoint(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    asset_id: int = Field(foreign_key="asset.id")
    method: str = "GET"
    path_template: str  # normalized, e.g. /api/orders/{id}
    raw_path_example: str = ""
    priority: str = ""  # "" = auto-suggested; else critical|high|normal|low (operator override)
    first_seen_at: datetime = Field(default_factory=_now)
    last_seen_at: datetime = Field(default_factory=_now)


class Parameter(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    endpoint_id: int = Field(foreign_key="endpoint.id")
    name: str
    location: str = "query"  # query | path | body | header | cookie
    data_type: str = "string"


class Role(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    name: str
    notes: str = ""


class Exchange(SQLModel, table=True):
    """Sanitized HTTP observation. Originals only stored if explicitly configured."""

    id: Optional[int] = Field(default=None, primary_key=True)
    endpoint_id: int = Field(foreign_key="endpoint.id")
    role_id: Optional[int] = Field(default=None, foreign_key="role.id")
    request_ref: str = ""  # artifact path / inline sanitized ref
    response_ref: str = ""
    source: str = "manual"  # manual | burp | zap | playwright | httpx
    status_code: int = 0
    created_at: datetime = Field(default_factory=_now)


class Test(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    endpoint_id: Optional[int] = Field(default=None, foreign_key="endpoint.id")
    test_type: str = ""
    vuln_class_id: Optional[int] = Field(default=None, foreign_key="vulnclass.id")
    status: str = "planned"  # planned | running | passed | failed | blocked
    approval_tier: str = "A"  # A read-only | B low-risk | C high-risk
    started_at: datetime = Field(default_factory=_now)
    ended_at: Optional[datetime] = None


class Hypothesis(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    endpoint_id: Optional[int] = Field(default=None, foreign_key="endpoint.id")
    vuln_class_id: Optional[int] = Field(default=None, foreign_key="vulnclass.id")
    title: str
    category: str = ""
    status: str = "observed"  # observed|hypothesis|needs-evidence|testing|confirmed|rejected|inconclusive|report-drafted|reviewed|closed|fixed
    rationale: str = ""
    fingerprint: str = ""
    poe_level: str = "none"  # none | weak | strong | verified
    retest_status: str = ""  # "" | still_reproducible | fixed | cannot_confirm
    # Machine verification (ARTEX S1 parity): independent from human triage status.
    verification_status: str = "not_assessed"  # not_assessed | verified | unverified | blocked | false_positive
    verification_note: str = ""
    verification_run_id: Optional[int] = None
    updated_at: datetime = Field(default_factory=_now)


class Finding(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    hypothesis_id: int = Field(foreign_key="hypothesis.id")
    severity: str = "info"  # info|low|medium|high|critical (human-reviewed)
    impact: str = ""
    review_status: str = "draft"  # draft | reviewed | submitted | closed


class Evidence(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    hypothesis_id: Optional[int] = Field(default=None, foreign_key="hypothesis.id")
    finding_id: Optional[int] = Field(default=None, foreign_key="finding.id")
    artifact_ref: str = ""
    kind: str = "note"  # request | response | diff | screenshot | tool-alert | note | repro-steps
    redaction_status: str = "redacted"
    supports: bool = True  # False = contradictory evidence
    created_at: datetime = Field(default_factory=_now)


class Note(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    entity_ref: str = ""
    body: str = ""
    created_at: datetime = Field(default_factory=_now)


class AuditEvent(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: Optional[int] = None
    actor: str = "researcher"
    action: str = ""
    target: str = ""
    result: str = ""  # allowed | blocked | error
    detail: str = ""
    created_at: datetime = Field(default_factory=_now)


class IntegrationConnection(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    kind: str = ""  # burp | zap | playwright | mcp-client | local-model
    status: str = "disconnected"
    settings_json: str = "{}"  # non-secret settings only


class ProjectSettings(SQLModel, table=True):
    """Per-project settings override. Global /settings/llm remains the default.

    When use_global_llm is True (default) the project inherits the global
    runtime/env LLM config. When False, the stored provider/key/model is used
    for that project's agent runs. API keys are never returned raw — only
    masked via llm.mask_key.
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id", unique=True)
    use_global_llm: bool = True
    llm_provider: str = ""  # openai | anthropic | gemini | openrouter | none
    llm_api_key: str = ""  # stored server-side, only ever exposed masked
    llm_model: str = ""
    disabled_recon_tools_json: str = "[]"
    noise_profile: str = "balanced"  # off | quiet | balanced | aggressive
    agent_mode: str = "supervised"  # supervised | autonomous
    updated_at: datetime = Field(default_factory=_now)


class VulnClassPlaybook(SQLModel, table=True):
    """Operator-editable override of a built-in hacker playbook.

    The registry in backend/app/playbooks/registry.py is the built-in default;
    a row here replaces it for matching, test-plans, and the agent. Delete the
    row to reset to default. All fields are JSON-encoded lists/dicts of plain
    text — rendered escaped, never executed.
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    vuln_class_id: int = Field(foreign_key="vulnclass.id", unique=True)
    summary: str = ""
    signals_json: str = "{}"  # {"paths": [...], "params": [...], "methods": [...]}
    scenarios_json: str = "[]"  # [{id,title,steps[],payload_family,safety,evidence[]}]
    workflow_json: str = "[]"  # [step, ...]
    fp_checks_json: str = "[]"  # [check, ...]
    approval: str = ""
    trigger: str = ""  # router-card line; empty = inherit built-in
    family: str = ""  # access-control|injection|session|client-side|config; empty = inherit
    updated_at: datetime = Field(default_factory=_now)


class ReconProfile(SQLModel, table=True):
    """HackBot recon profile: named tool-set + flags + phase order.

    project_id NULL = global template (fast/thorough); otherwise per-project.
    tools_json: {"subdomains": {"tool": "subfinder", "flags": ""}, ...}
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: Optional[int] = Field(default=None, foreign_key="project.id")
    name: str = "custom"  # fast | thorough | custom | ...
    tools_json: str = "{}"
    phase_order_json: str = '["subdomains", "live", "crawl", "bruteforce", "scan"]'
    created_at: datetime = Field(default_factory=_now)


class ReconRun(SQLModel, table=True):
    """Durable recon run record so history/results survive backend restarts.

    The live pipeline keeps an in-memory `RUNS` entry for fast polling; this
    row is the source of truth once a run finishes (summary_json + artifacts).
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    run_id: str = Field(index=True, unique=True)
    project_id: int = Field(foreign_key="project.id")
    domain: str = ""
    status: str = "running"  # running | completed | stopped | error
    stages_json: str = "[]"
    summary_json: str = "{}"
    outdir: str = ""
    error: str = ""
    started_at: datetime = Field(default_factory=_now)
    ended_at: Optional[datetime] = None


class Job(SQLModel, table=True):
    """HackBot Job: every run (recon phase, skill execution, agent session).

    Persisted so timelines survive restarts; the live SSE stream replays from
    job_events. status: queued|running|paused|cancelled|completed|error.
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    kind: str = "skill"  # recon | skill | agent | verify | oob
    ref: str = ""  # skill name / recon domain / run_id
    status: str = "queued"
    config_json: str = "{}"
    created_at: datetime = Field(default_factory=_now)
    finished_at: Optional[datetime] = None


class JobEvent(SQLModel, table=True):
    """Persisted structured event for a Job (replayable timeline)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    job_id: int = Field(foreign_key="job.id")
    project_id: int = Field(foreign_key="project.id")
    type: str = "log"  # started|phase|tool_call|tool_result|progress|approval|done|error|thought
    payload_json: str = "{}"
    created_at: datetime = Field(default_factory=_now)


class ChatSession(SQLModel, table=True):
    """Named chat conversation within a project."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    title: str = "New chat"
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)


class ChatMessage(SQLModel, table=True):
    """Per-project persistent chat (dashboard pane or MCP-driven)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    session_id: Optional[int] = Field(default=None, foreign_key="chatsession.id")
    role: str = "user"  # user | agent | system
    content: str = ""
    linked_job_id: Optional[int] = Field(default=None, foreign_key="job.id")
    created_at: datetime = Field(default_factory=_now)


class RoleCredential(SQLModel, table=True):
    """Encrypted test-account credential for role-differential testing.

    secret_enc holds a Fernet token (never plaintext). Only the backend
    replayer/macro runner decrypts; API/MCP never return it raw.
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    role_id: Optional[int] = Field(default=None, foreign_key="role.id")
    label: str = ""  # e.g. owner / attacker / admin
    username: str = ""
    secret_enc: str = ""
    updated_at: datetime = Field(default_factory=_now)


class LoginMacro(SQLModel, table=True):
    """Server-side login recipe: ordered steps with {{username}}/{{password}}
    placeholders, token extraction rule, refresh policy. Executed by the
    backend only — agents reference it by id, never see credentials."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    name: str = ""
    steps_json: str = "[]"  # [{method,url,body,headers}]
    extract_json: str = "{}"  # {token_path, header_name}
    refresh_on_401: bool = True
    created_at: datetime = Field(default_factory=_now)


class Flow(SQLModel, table=True):
    """Named multi-step business flow (checkout, transfer, invite) for logic-bug work."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    name: str = ""
    steps_json: str = "[]"  # [{endpoint_id|method+path, params, role, note}]
    tested: bool = False
    notes: str = ""
    created_at: datetime = Field(default_factory=_now)


class ProgramPolicy(SQLModel, table=True):
    """Program-specific rules beyond allow/exclude: banned test types,
    no-automated-scanning, protected paths (payments), data handling notes."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id", unique=True)
    banned_test_types_json: str = "[]"  # e.g. ["sqli-time", "mass-fuzz", "dos"]
    no_automated_scanning: bool = False
    protected_paths_json: str = "[]"  # e.g. ["/payments/*", "/billing/*"]
    notes: str = ""
    updated_at: datetime = Field(default_factory=_now)


class KnownIssue(SQLModel, table=True):
    """Program's disclosed/known issues for novelty checks before spending time."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    title: str = ""
    vuln_class: str = ""
    endpoint_pattern: str = ""
    source: str = ""  # disclosed-report | program-note | prior-finding
    url: str = ""
    created_at: datetime = Field(default_factory=_now)


class ProjectBudget(SQLModel, table=True):
    """Token/cost guardrails per project for the API-key agent mode."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id", unique=True)
    token_limit: int = 0  # 0 = unlimited
    tokens_used: int = 0
    cost_limit_usd: float = 0.0
    cost_used_usd: float = 0.0
    triage_model: str = ""
    reasoning_model: str = ""
    updated_at: datetime = Field(default_factory=_now)


class Watcher(SQLModel, table=True):
    """Continuous-monitoring schedule: periodic recon + diff alerts."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    name: str = ""
    domain: str = ""
    interval_hours: int = 24
    webhook_url_enc: str = ""  # encrypted alert webhook (Telegram/Discord)
    last_checked_at: Optional[datetime] = None
    last_summary_json: str = "{}"
    enabled: bool = True
    created_at: datetime = Field(default_factory=_now)


class CoverageEntry(SQLModel, table=True):
    """Per-surface, per-risk-class coverage ledger (ARTEX-style coverage tracking)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    surface: str  # URL, endpoint template, parameter, or host
    risk_area: str  # vuln class, e.g. idor, sqli, xss, ssrf
    outcome: str = "needs_follow_up"  # reported | no_issue_found | ruled_out | not_applicable | needs_follow_up
    evidence: str = ""  # required for no_issue_found / reported (exchange_id, test_id, etc.)
    reason: str = ""  # required for ruled_out / not_applicable
    updated_at: datetime = Field(default_factory=_now)


class InterceptRule(SQLModel, table=True):
    """Operator interception/approval rules (string, regex, or argv_prefix)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: Optional[int] = Field(default=None, foreign_key="project.id")
    name: str = ""
    match_type: str = "argv_prefix"  # string | regex | argv_prefix
    pattern: str = ""  # JSON array for argv_prefix, else string/regex
    action: str = "ask"  # allow | deny | ask
    enabled: bool = True
    created_at: datetime = Field(default_factory=_now)


class TrafficSnapshot(SQLModel, table=True):
    """Immutable SHA-256-hashed HTTP exchange snapshot bound to verified findings."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    source_exchange_id: Optional[int] = Field(default=None, foreign_key="exchange.id")
    url: str
    method: str = "GET"
    status_code: int = 0
    req_head: str = ""
    resp_head: str = ""
    req_hash: str = ""
    resp_hash: str = ""
    req_len: int = 0
    resp_len: int = 0
    created_at: datetime = Field(default_factory=_now)


class FindingTrafficBinding(SQLModel, table=True):
    """Links a Hypothesis/Finding to an immutable TrafficSnapshot."""

    id: Optional[int] = Field(default=None, primary_key=True)
    hypothesis_id: int = Field(foreign_key="hypothesis.id")
    snapshot_id: int = Field(foreign_key="trafficsnapshot.id")
    role: str = "supporting"  # supporting | baseline | retest
    note: str = ""
    created_at: datetime = Field(default_factory=_now)


class ExplorationNode(SQLModel, table=True):
    """Per-project/run exploration graph node (goal | intent | fact | finding | hint | digest)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    run_id: str = ""
    kind: str = "intent"  # goal | intent | fact | finding | hint | digest
    state: str = "open"  # open | running | done | blocked | confirmed | dismissed | active
    title: str = ""
    payload_json: str = "{}"
    priority: int = 0
    worker: str = ""
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)


class ExplorationEdge(SQLModel, table=True):
    """Directed lineage edge between ExplorationNodes."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    src_id: int = Field(foreign_key="explorationnode.id")
    dst_id: int = Field(foreign_key="explorationnode.id")
    rel: str = "spawns"  # spawns | derived_from | yields | proves | covers
    created_at: datetime = Field(default_factory=_now)


class ExplorationAnchor(SQLModel, table=True):
    """Anchors an ExplorationNode to an Asset or Endpoint in the surface graph."""

    id: Optional[int] = Field(default=None, primary_key=True)
    node_id: int = Field(foreign_key="explorationnode.id")
    asset_id: Optional[int] = Field(default=None, foreign_key="asset.id")
    endpoint_id: Optional[int] = Field(default=None, foreign_key="endpoint.id")


class ChainTodo(SQLModel, table=True):
    """Durable multi-step attack-chain todolist persisted across wake-ups/resumes."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    run_id: str = ""
    step_order: int = 0
    title: str
    prerequisite: str = ""
    status: str = "pending"  # pending | in_progress | done | blocked
    result_note: str = ""
    updated_at: datetime = Field(default_factory=_now)


class LLMCallRecord(SQLModel, table=True):
    """Per-call LLM accounting & failover audit log."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: Optional[int] = Field(default=None, foreign_key="project.id")
    provider: str = ""
    model: str = ""
    role: str = "orchestrator"  # orchestrator | planner | worker | side_question
    status: str = "ok"  # ok | error | failover
    latency_ms: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cost_usd: float = 0.0
    error_detail: str = ""
    created_at: datetime = Field(default_factory=_now)


class VerificationRun(SQLModel, table=True):
    """A real, network-active vulnerability verification attempt.

    Every class-specific verifier (XSS render proof, SQLi differential, IDOR
    multi-role replay, subdomain takeover DNS/fingerprint, OOB blind checks,
    memory-corruption crash oracle, postMessage harness, ...) writes one row so
    the verdict, probes, exchanges and evidence quotes are auditable and
    replayable. The verdict is deterministic; the LLM never upgrades it.
    """

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    hypothesis_id: Optional[int] = Field(default=None, foreign_key="hypothesis.id")
    endpoint_id: Optional[int] = Field(default=None, foreign_key="endpoint.id")
    vuln_class: str = ""
    target_url: str = ""
    method: str = "GET"
    engine: str = "hackbot-verifier-v2"
    verdict: str = "inconclusive"  # confirmed | rejected | inconclusive | blocked
    confidence: str = "low"  # high | medium | low
    poe_level: int = 0  # 0-4 (L3+ required for a verified finding)
    reason: str = ""
    checks_json: str = "[]"
    exchange_ids_json: str = "[]"
    evidence_json: str = "[]"  # verbatim quotes / DOM excerpts / callback records
    oob_token: str = ""
    duration_ms: int = 0
    error: str = ""
    created_at: datetime = Field(default_factory=_now)
    finished_at: Optional[datetime] = None


class OOBToken(SQLModel, table=True):
    """Out-of-band interaction token (SSRF/XXE/RCE/blind) with durable callbacks."""

    id: Optional[int] = Field(default=None, primary_key=True)
    token: str = Field(index=True, unique=True)
    project_id: int = Field(foreign_key="project.id")
    hypothesis_id: Optional[int] = Field(default=None, foreign_key="hypothesis.id")
    note: str = ""
    callbacks_json: str = "[]"
    confirmed: bool = False
    issued_at: datetime = Field(default_factory=_now)
    expires_at: Optional[datetime] = None


class Capability(SQLModel, table=True):
    """Capability ledger: what the runtime can actually execute right now."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: Optional[int] = Field(default=None, foreign_key="project.id")
    key: str = ""  # browser | dnspython | nuclei | docker | oob_public
    status: str = "unknown"  # available | limited | unavailable | unknown
    detail: str = ""
    updated_at: datetime = Field(default_factory=_now)


class TrafficRewriteRule(SQLModel, table=True):
    """Tamper/rewrite rule applied in replayer and recording proxy."""

    id: Optional[int] = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id")
    name: str = ""
    host_pattern: str = "*"
    path_pattern: str = "*"
    method: str = "*"
    target: str = "request_header"  # request_header | request_body | query_param
    key: str = ""
    value: str = ""
    enabled: bool = True
    created_at: datetime = Field(default_factory=_now)
