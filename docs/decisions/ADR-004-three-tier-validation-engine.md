# ADR-004: Pluggable Vulnerability Registry & Three-Tier Validation Engine

## Context
A major challenge for cybersecurity agent systems is avoiding the trap of either:
1. Supporting only 1 or 2 narrow exploits (too restricted for a general hackbot), or
2. Promising broad autonomous exploitation across all OWASP categories without reproducible proof (causing hallucinations and false positives).

## Decision
We decouple vulnerability definitions from the validation engine via a **Pluggable Registry (`vuln_classes`)** and a **Three-Tier Validator Model**:
- **Tier 1 (Deterministic)**: IDOR/BOLA, Reflected XSS, Error SQLi. Full automated differential replay + response diffing. Human review required before `Confirmed`.
- **Tier 2 (Assisted)**: SSRF, SSTI, Open Redirect, Path Traversal, Weak Auth, CSRF. Test plan generation + evidence capture. Automation ceiling is `testing`; confirmation requires human proof.
- **Tier 3 (Checklist)**: Broad OWASP Top 10 categories. Gap identification and hypothesis tracking. No auto-confirmation.

Adding a new vulnerability type requires inserting a row into `vuln_classes` with its evidence schema and tier ceiling, without rewriting the lifecycle, memory, or report engines.

## Consequences
- **Positive**: High academic credibility, wide attack surface coverage without brittle custom exploit engines, zero unverified LLM claims, transparent human-in-the-loop gates.
- **Negative**: Certain complex multi-step exploits cannot be 100% automated end-to-end without human intervention.
