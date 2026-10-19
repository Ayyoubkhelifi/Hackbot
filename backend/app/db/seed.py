"""Default hackbot coverage: 12 classes across Tier 1/2/3. Config, not code."""
from __future__ import annotations

import json

from sqlmodel import Session, select

from backend.app.db.models import VulnClass

DEFAULTS: list[dict] = [
    {"name": "IDOR/BOLA", "owasp_mapping": "A01:2021-Broken Access Control", "tier": 1,
     "risk_level": "medium", "evidence_required": ["request-a", "request-b", "response-diff", "repro-steps"],
     "validation_rule_ref": "two-role-object-comparison", "max_auto_status": "testing"},
    {"name": "Reflected XSS", "owasp_mapping": "A03:2021-Injection", "tier": 1,
     "risk_level": "medium", "evidence_required": ["request", "response-excerpt", "render-proof", "repro-steps"],
     "validation_rule_ref": "controlled-render-proof", "max_auto_status": "testing"},
    {"name": "Stored XSS", "owasp_mapping": "A03:2021-Injection", "tier": 1,
     "risk_level": "high", "evidence_required": ["request", "stored-proof", "render-proof", "repro-steps"],
     "validation_rule_ref": "controlled-render-proof", "max_auto_status": "testing"},
    {"name": "SQL Injection (error-based)", "owasp_mapping": "A03:2021-Injection", "tier": 1,
     "risk_level": "high", "evidence_required": ["request", "db-error-excerpt", "control-request", "repro-steps"],
     "validation_rule_ref": "error-differential", "max_auto_status": "testing"},
    {"name": "SSRF", "owasp_mapping": "A10:2021-SSRF", "tier": 2,
     "risk_level": "high", "evidence_required": ["request", "dns-http-callback", "repro-steps"],
     "validation_rule_ref": "outbound-callback-proof", "max_auto_status": "testing"},
    {"name": "SSTI", "owasp_mapping": "A03:2021-Injection", "tier": 2,
     "risk_level": "high", "evidence_required": ["request", "template-eval-proof", "repro-steps"],
     "validation_rule_ref": "math-eval-proof", "max_auto_status": "testing"},
    {"name": "Path Traversal", "owasp_mapping": "A01:2021-Broken Access Control", "tier": 2,
     "risk_level": "high", "evidence_required": ["request", "file-content-excerpt", "repro-steps"],
     "validation_rule_ref": "canonical-file-proof", "max_auto_status": "testing"},
    {"name": "Open Redirect", "owasp_mapping": "A01:2021-Broken Access Control", "tier": 2,
     "risk_level": "medium", "evidence_required": ["request", "redirect-location", "repro-steps"],
     "validation_rule_ref": "location-header-proof", "max_auto_status": "testing"},
    {"name": "Broken Authentication", "owasp_mapping": "A07:2021-Auth Failures", "tier": 2,
     "risk_level": "high", "evidence_required": ["request", "auth-bypass-proof", "repro-steps"],
     "validation_rule_ref": "session-comparison", "max_auto_status": "testing"},
    {"name": "JWT Issues", "owasp_mapping": "A02:2021-Crypto Failures", "tier": 2,
     "risk_level": "medium", "evidence_required": ["request", "token-diff", "repro-steps"],
     "validation_rule_ref": "alg-none-proof", "max_auto_status": "testing"},
    {"name": "CSRF", "owasp_mapping": "A01:2021-Broken Access Control", "tier": 2,
     "risk_level": "medium", "evidence_required": ["request", "state-change-proof", "repro-steps"],
     "validation_rule_ref": "cross-site-replay", "max_auto_status": "testing"},
    {"name": "Security Misconfiguration", "owasp_mapping": "A05:2021-Misconfig", "tier": 3,
     "risk_level": "low", "evidence_required": ["observation", "header-excerpt"],
     "validation_rule_ref": "checklist", "max_auto_status": "hypothesis"},
]


def seed_vuln_classes(session: Session) -> None:
    existing = session.exec(select(VulnClass)).all()
    if existing:
        _migrate_tier2_ceiling(session, existing)
        return
    for d in DEFAULTS:
        session.add(VulnClass(
            name=d["name"], owasp_mapping=d["owasp_mapping"], tier=d["tier"],
            risk_level=d["risk_level"],
            evidence_required_json=json.dumps(d["evidence_required"]),
            validation_rule_ref=d["validation_rule_ref"],
            max_auto_status=d["max_auto_status"],
        ))
    session.commit()


def _migrate_tier2_ceiling(session: Session, rows: list[VulnClass]) -> None:
    """Assisted validation legitimately runs tests: Tier-2 automation ceiling is
    `testing` (may run, may never confirm). Upgrades pre-fix databases."""
    changed = False
    for r in rows:
        if r.tier == 2 and r.max_auto_status == "needs-evidence":
            r.max_auto_status = "testing"
            session.add(r)
            changed = True
    if changed:
        session.commit()
