"""Markdown, JSON, and HTML vulnerability report generator.

Built ONLY from verified stored evidence. Missing reproduction fields are explicitly
tagged with `[MISSING — not invented]` rather than hallucinated.
Supports HackerOne, Bugcrowd, Academic Thesis, and Default formats.
"""
from __future__ import annotations

import html
from typing import Any
from sqlmodel import Session, select

from backend.app.db.models import Endpoint, Evidence, Finding, Hypothesis, Project, ScopeRule, VulnClass
from backend.app.reporting.cvss import default_cvss_for_vuln


def mark_missing(v: str, field_name: str = "") -> str:
    """Explicit gap identification: never invent unverified data."""
    if v and str(v).strip():
        return str(v).strip()
    return f"[MISSING — {field_name or 'not verified in evidence'}]"


def supporting_refs(evs: list) -> list:
    return [e.artifact_ref for e in evs]


def draft_report(
    session: Session,
    hypothesis_id: int,
    template: str = "default",
    format_type: str = "markdown",
) -> dict[str, Any]:
    """Generate vulnerability report from stored facts and evidence only.

    Args:
        session: Database session
        hypothesis_id: Target hypothesis ID
        template: 'default' | 'hackerone' | 'bugcrowd' | 'intigriti' | 'academic'
        format_type: 'markdown' | 'json' | 'html'
    """
    h = session.get(Hypothesis, hypothesis_id)
    if not h:
        raise ValueError("hypothesis not found")

    evs = session.exec(select(Evidence).where(Evidence.hypothesis_id == hypothesis_id)).all()
    finding = session.exec(select(Finding).where(Finding.hypothesis_id == hypothesis_id)).first()
    endpoint = session.get(Endpoint, h.endpoint_id) if h.endpoint_id else None
    vuln_class = session.get(VulnClass, h.vuln_class_id) if h.vuln_class_id else None

    # Compute CVSS
    cvss = default_cvss_for_vuln(h.category or (vuln_class.name if vuln_class else ""))
    severity_label = finding.severity if finding and finding.severity != "info" else cvss["severity"]

    supports = [e for e in evs if e.supports]
    contradicts = [e for e in evs if not e.supports]
    kinds = [e.kind for e in evs]

    ep_str = f"{endpoint.method} {endpoint.path_template}" if endpoint else mark_missing("", "endpoint")

    # Structured data object
    report_data = {
        "hypothesis_id": h.id,
        "project_id": h.project_id,
        "title": h.title,
        "category": mark_missing(h.category, "vulnerability category"),
        "status": h.status,
        "affected_endpoint": ep_str,
        "severity": severity_label,
        "cvss": cvss,
        "impact": finding.impact if finding and finding.impact else mark_missing("", "business impact analysis"),
        "reproduction_steps": h.rationale if h.rationale else mark_missing("", "reproduction steps"),
        "evidence_kinds": kinds,
        "supporting_count": len(supports),
        "contradicting_count": len(contradicts),
        "evidence": [
            {
                "kind": e.kind,
                "supports": e.supports,
                "artifact_ref": e.artifact_ref,
                "redaction_status": e.redaction_status,
            }
            for e in evs
        ],
        "limitations": "Findings verified inside authorized laboratory boundary only. AI summaries are not standalone proof.",
    }

    # Render template
    if template.lower() == "hackerone":
        md = _render_hackerone(report_data)
    elif template.lower() == "bugcrowd":
        md = _render_bugcrowd(report_data)
    elif template.lower() == "intigriti":
        md = _render_intigriti(report_data)
    elif template.lower() == "academic":
        md = _render_academic(report_data)
    else:
        md = _render_default(report_data)

    html_content = _render_html(md, report_data["title"]) if format_type.lower() == "html" else ""

    return {
        "markdown": md,
        "html": html_content,
        "json": report_data,
        "format": format_type,
        "template": template,
    }


def _render_default(data: dict[str, Any]) -> str:
    lines = [
        f"# {data['title']}",
        "",
        f"- **Vulnerability Class**: {data['category']}",
        f"- **Lifecycle Status**: {data['status']}",
        f"- **Target Endpoint**: `{data['affected_endpoint']}`",
        f"- **Severity Rating**: {data['severity']} (CVSS {data['cvss']['base_score']} — `{data['cvss']['vector_string']}`)",
        f"- **Assessed Impact**: {data['impact']}",
        "",
        "## Reproduction Steps & Rationale",
        data['reproduction_steps'],
        "",
        f"## Evidence Artifacts ({data['supporting_count']} supporting, {data['contradicting_count']} contradicting)",
    ]
    for e in data["evidence"]:
        sup = "supports" if e["supports"] else "CONTRADICTS"
        lines.append(f"- **[{e['kind']}]** `{sup}` | Redaction: {e['redaction_status']}\n  ```\n  {e['artifact_ref'][:1000]}\n  ```")
    if not data["evidence"]:
        lines.append("- *[MISSING — no evidence linked to hypothesis]*")

    lines.extend([
        "",
        "## Defense & Limitations",
        f"- {data['limitations']}",
    ])
    return "\n".join(lines)


def _render_hackerone(data: dict[str, Any]) -> str:
    lines = [
        f"# [Vulnerability Report] {data['title']}",
        "",
        f"**Severity**: {data['severity']} ({data['cvss']['base_score']}) `{data['cvss']['vector_string']}`  ",
        f"**Asset / Endpoint**: `{data['affected_endpoint']}`  ",
        f"**Weakness**: {data['category']}  ",
        "",
        "## Summary",
        f"During an authorized assessment, a potential security vulnerability was discovered in `{data['affected_endpoint']}`. "
        f"Status: {data['status']}.",
        "",
        "## Steps To Reproduce",
        data['reproduction_steps'],
        "",
        "## Impact",
        data['impact'],
        "",
        "## Supporting Evidence & Proof of Concept",
    ]
    for e in data["evidence"]:
        if e["supports"]:
            lines.append(f"### Evidence: {e['kind'].upper()}\n```http\n{e['artifact_ref'][:1200]}\n```")
    if not data["evidence"]:
        lines.append("[MISSING — PoC evidence required before report submission]")

    lines.extend([
        "",
        "---",
        "*Report compiled by AegisAI research platform. Sensitive credentials automatically redacted.*"
    ])
    return "\n".join(lines)


def _render_bugcrowd(data: dict[str, Any]) -> str:
    lines = [
        f"# Bugcrowd Submission: {data['title']}",
        "",
        f"- **Target URL / Asset**: `{data['affected_endpoint']}`",
        f"- **Vulnerability Category**: {data['category']}",
        f"- **Priority / Severity**: {data['severity']} (CVSS {data['cvss']['base_score']})",
        "",
        "## Vulnerability Description",
        f"Investigation hypothesis #{data['hypothesis_id']} identifies an issue categorized under {data['category']}.",
        "",
        "## Proof of Concept / Reproduction",
        data['reproduction_steps'],
        "",
        "## Business & Security Impact",
        data['impact'],
        "",
        "## Attached Evidence Log",
    ]
    for e in data["evidence"]:
        lines.append(f"- **{e['kind']}**: `{e['artifact_ref'][:300]}`")
    if not data["evidence"]:
        lines.append("- [MISSING — evidence artifacts required]")

    return "\n".join(lines)


def _render_intigriti(data: dict[str, Any]) -> str:
    lines = [
        f"# Intigriti Submission: {data['title']}",
        "",
        f"- **Affected asset**: `{data['affected_endpoint']}`",
        f"- **Vulnerability type**: {data['category']}",
        f"- **Severity**: {data['severity']} (CVSS {data['cvss']['base_score']} `{data['cvss']['vector_string']}`)",
        "",
        "## Impact statement",
        data['impact'],
        "",
        "## Steps to reproduce",
        data['reproduction_steps'],
        "",
        "## Proof of concept",
    ]
    for e in data["evidence"]:
        if e["supports"]:
            lines.append(f"- **{e['kind']}**:\n```http\n{e['artifact_ref'][:1200]}\n```")
    if not data["evidence"]:
        lines.append("- [MISSING — PoC required before submission]")

    lines.extend([
        "",
        "## Notes",
        f"- Status: {data['status']}. {data['limitations']}",
    ])
    return "\n".join(lines)


def _render_academic(data: dict[str, Any]) -> str:
    lines = [
        f"# Academic Case Study: Verification of {data['title']}",
        "",
        "## Abstract",
        f"This report records the empirical evaluation of vulnerability hypothesis #{data['hypothesis_id']} "
        f"({data['category']}) on `{data['affected_endpoint']}` as part of research on AI-assisted application security testing.",
        "",
        "## 1. Threat Model & Invariant Context",
        f"- **Target Endpoint**: `{data['affected_endpoint']}`",
        f"- **Calculated CVSS v3.1**: {data['cvss']['base_score']} ({data['severity']})",
        f"- **Vector**: `{data['cvss']['vector_string']}`",
        f"- **Exploitability Subscore**: {data['cvss']['exploitability_subscore']} | **Impact Subscore**: {data['cvss']['impact_subscore']}",
        "",
        "## 2. Experimental Reproduction Protocol",
        data['reproduction_steps'],
        "",
        "## 3. Empirical Evidence Ledger",
        f"A total of {data['supporting_count']} supporting and {data['contradicting_count']} contradictory evidence items were observed.",
    ]
    for e in data["evidence"]:
        lines.append(f"### Artifact [{e['kind']}]\n- Invariant Support: {'Confirmed' if e['supports'] else 'Refuted'}\n- Redaction: {e['redaction_status']}\n\n```\n{e['artifact_ref'][:1000]}\n```")

    lines.extend([
        "",
        "## 4. Threats to Validity & Limitations",
        "- All observations gathered strictly inside the declared scope boundary.",
        "- Multi-tier gates require explicit human sign-off before finding finalization.",
    ])
    return "\n".join(lines)


def _render_html(markdown_text: str, title: str) -> str:
    """Render high-contrast, clean printable HTML report."""
    escaped_body = html.escape(markdown_text).replace("\n", "<br>")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)} — AegisAI Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; background: #0b0f19; color: #e2e8f0; margin: 30px; line-height: 1.6; }}
  .container {{ max-width: 860px; margin: auto; background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 28px 36px; }}
  h1, h2, h3 {{ color: #2dd4bf; margin-top: 24px; }}
  pre {{ background: #030712; padding: 12px; border-radius: 6px; border: 1px solid #374151; overflow-x: auto; color: #38bdf8; font-size: 13px; }}
  code {{ color: #a7f3d0; background: #064e3b33; padding: 2px 6px; border-radius: 4px; }}
  .header {{ border-bottom: 2px solid #2dd4bf; padding-bottom: 12px; margin-bottom: 20px; }}
  .tag {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 12px; background: #0284c7; color: white; margin-right: 6px; }}
  @media print {{ body {{ background: white; color: black; }} .container {{ border: none; padding: 0; }} }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h2>AegisAI Security Research Platform</h2>
    <div>Vulnerability Assessment Report</div>
  </div>
  <div>{escaped_body}</div>
</div>
</body>
</html>"""


def draft_project_report(
    session: Session,
    project_id: int,
    template: str = "default",
    format_type: str = "markdown",
) -> dict[str, Any]:
    """Generate consolidated assessment report for an entire project."""
    project = session.get(Project, project_id)
    if not project:
        raise ValueError("project not found")

    rules = session.exec(select(ScopeRule).where(ScopeRule.project_id == project_id)).all()
    hyps = session.exec(select(Hypothesis).where(Hypothesis.project_id == project_id)).all()

    # Collect individual reports
    hyp_reports = []
    for h in hyps:
        try:
            hyp_reports.append(draft_report(session, h.id, template=template, format_type=format_type))
        except Exception:
            pass

    confirmed_count = sum(1 for h in hyps if h.status == "confirmed")
    testing_count = sum(1 for h in hyps if h.status == "testing")
    open_count = sum(1 for h in hyps if h.status not in ("closed", "rejected"))

    lines = [
        f"# Security Assessment Report: {project.name}",
        "",
        f"- **Project ID**: #{project.id}",
        f"- **Status**: {project.status}",
        f"- **Active Scope Rules**: {len(rules)} declared",
        f"- **Total Hypotheses**: {len(hyps)} ({confirmed_count} confirmed, {testing_count} testing, {open_count} open)",
        "",
        "## Declared Scope Boundary",
    ]
    for r in rules:
        lines.append(f"- `[{r.rule_type.upper()}]` {r.pattern} *(source: {r.source or 'manual'})*")

    lines.extend([
        "",
        "## Executive Summary & Vulnerabilities",
        f"A total of {len(hyps)} hypotheses were investigated under deterministic three-tier validation gates.",
        "",
    ])

    for idx, hr in enumerate(hyp_reports, 1):
        lines.extend([
            f"### {idx}. {hr['json']['title']}",
            f"- Status: `{hr['json']['status']}` | Category: {hr['json']['category']}",
            f"- Severity: **{hr['json']['severity']}** (CVSS {hr['json']['cvss']['base_score']})",
            f"- Endpoint: `{hr['json']['affected_endpoint']}`",
            f"- Evidence items: {hr['json']['supporting_count']} supporting, {hr['json']['contradicting_count']} contradicting",
            "",
            hr['markdown'],
            "---",
            "",
        ])

    md_content = "\n".join(lines)
    html_content = _render_html(md_content, f"Project Assessment: {project.name}") if format_type == "html" else ""

    return {
        "project_id": project.id,
        "project_name": project.name,
        "total_hypotheses": len(hyps),
        "confirmed_count": confirmed_count,
        "markdown": md_content,
        "html": html_content,
        "format": format_type,
        "template": template,
    }
