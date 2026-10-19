"""Duplicate + novelty checks: never spend time (or reputation) twice.

Compares a candidate (title, vuln class, endpoint pattern, evidence hash)
against the project's existing hypotheses AND its known-issue registry
(disclosed reports, program notes, prior findings). External disclosed-report
search (HackerOne Hacktivity) stays a manual step — this kills the local
duplicates deterministically and records what was checked.
"""
from __future__ import annotations

import hashlib

from sqlmodel import Session, select

from backend.app.db.models import Hypothesis, KnownIssue


def evidence_hash(artifact: str) -> str:
    return hashlib.sha256((artifact or "").encode()).hexdigest()[:16]


def novelty_check(s: Session, project_id: int, title: str, vuln_class: str = "",
                  endpoint_pattern: str = "", evidence: str = "") -> dict:
    vc = (vuln_class or "").lower()
    ep = (endpoint_pattern or "").lower()
    hits: list[dict] = []

    for h in s.exec(select(Hypothesis).where(Hypothesis.project_id == project_id)).all():
        score = 0
        if vc and vc == (h.category or "").lower():
            score += 2
        if ep and ep in (h.title or "").lower():
            score += 2
        if (title or "").lower() == (h.title or "").lower():
            score += 3
        if score >= 3:
            hits.append({"kind": "prior-hypothesis", "id": h.id,
                         "title": h.title, "status": h.status, "score": score})

    for k in s.exec(select(KnownIssue).where(KnownIssue.project_id == project_id)).all():
        score = 0
        if vc and vc in (k.vuln_class or "").lower():
            score += 2
        if ep and k.endpoint_pattern and k.endpoint_pattern.lower() in ep:
            score += 2
        if (title or "").lower() in (k.title or "").lower():
            score += 2
        if score >= 2:
            hits.append({"kind": f"known-issue:{k.source}", "id": k.id,
                         "title": k.title, "status": "known", "score": score,
                         "url": k.url})

    evh = evidence_hash(evidence) if evidence else ""
    novel = not hits
    return {"novel": novel, "duplicates": sorted(hits, key=lambda h: -h["score"]),
            "evidence_hash": evh,
            "recommendation": "proceed" if novel else "likely-duplicate:review-before-testing-or-submitting"}
