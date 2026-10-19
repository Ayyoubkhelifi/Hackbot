"""MCP tool surface (spec 7.4). Small, typed, backend-enforced.

Wire to an MCP SDK later; handlers below are the source of truth so REST and
MCP share scope/validation/audit. Never expose shell exec. Scope policy cannot
be changed by model input.
"""
from __future__ import annotations

TOOLS: list[dict] = [
    {"name": "get_project_context", "kind": "read", "description": "Compact resume package for a task."},
    {"name": "list_scope_rules", "kind": "read", "description": "List allow/exclude rules."},
    {"name": "search_endpoints", "kind": "read", "description": "Search attack-surface inventory."},
    {"name": "get_endpoint_details", "kind": "read", "description": "Endpoint + params + roles + test history."},
    {"name": "get_test_history", "kind": "read", "description": "Prior tests for an endpoint."},
    {"name": "record_observation", "kind": "write", "description": "Store a normalized observation."},
    {"name": "create_hypothesis", "kind": "write", "description": "File a hypothesis (never auto-confirmed)."},
    {"name": "attach_evidence", "kind": "write", "description": "Link redacted evidence to a hypothesis."},
    {"name": "request_test_plan", "kind": "plan", "description": "Explainable next-test proposal with hacker playbook (scenarios/workflow/FP checks)."},
    {"name": "evaluate_scope", "kind": "read", "description": "Backend scope decision for a URL."},
    {"name": "update_hypothesis_status", "kind": "write", "description": "Lifecycle transition with tier + evidence gates."},
    {"name": "draft_finding_report", "kind": "read", "description": "Draft report from stored evidence only."},
    {"name": "start_hunt", "kind": "write", "description": "Create a project + scope from a target URL in one call. New projects only — never alters existing scope."},
    {"name": "report_thought", "kind": "write", "description": "Narrate current reasoning (1-2 lines) so the human dashboard follows the hunt live."},
]

# HackBot-concept aliases (WORKFLOW.md §3): first-class names over the same
# backend-enforced operations. Agents may use either name; behavior is identical.
ALIASES: dict[str, str] = {
    "list_projects": "get_project_context",
    "get_scope": "list_scope_rules",
    "start_recon": "request_test_plan",
    "run_skill": "request_test_plan",
    "get_attack_surface": "search_endpoints",
    "get_findings": "get_test_history",
    "submit_finding_candidate": "create_hypothesis",
    "get_live_status": "get_project_context",
}

READ_ONLY = {t["name"] for t in TOOLS if t["kind"] in ("read", "plan")}
