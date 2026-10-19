# Thesis outline — AegisAI: A Persistent, Evidence-Driven Workspace for AI-Assisted Web Application Security Testing

Each chapter lists its claim, the artifact that proves it, and where it lives.
Write claims first, then attach evidence — never the reverse.

## Ch.1 Introduction
Problem: AI clients + scanners exist, but investigations lose context, repeat
tests, scatter evidence, and let model guesses pose as findings (spec §2).
Contribution: AI-agnostic workspace combining structured memory, evidence-gated
lifecycle, explainable prioritization (spec §22). Research question + lab-only
ethics framing. Artifact: `AegisAI_Project_Description.md` §§1–5, 22.

## Ch.2 Background & related work
Burp MCP server, OWASP ZAP, Juice Shop/crAPI, PentestGPT, Strix, HexStrike AI
(spec §23 + `docs/architecture.md` invariants). Comparison table: what each
provides vs. the gap (persistent evidence-linked state + enforced scope).
Positioning: assistant, not autonomous hacker; non-goals (spec §3.2).

## Ch.3 Requirements & design
Scope policy (`docs/scope-policy.md`), three-tier validator model + `vuln_classes`
registry (spec §7.8), lifecycle states (spec §7.7), Tier A/B/C approvals
(spec §12.2), architecture + module map (`docs/architecture.md`).
Explain why breadth comes from configuration: one engine, 12 registry rows.

## Ch.4 Implementation
Walk the code, not the buzzwords: scope engine
(`backend/app/scope/engine.py`), redaction + validation gates
(`backend/app/evidence/`), ranking (`backend/app/prioritization/`), FastAPI
routes (`backend/app/main.py`, `docs/api.md`), MCP stdio server
(`backend/app/mcp/server.py`, `docs/mcp-client.md`), CLI (`backend/app/cli.py`),
ZAP/Playwright adapters (`backend/app/integrations/`), dashboard pages
(`frontend/src/pages/`). Definition of done checklist (spec §18) with status.

## Ch.5 Security analysis
Own threat model first (`docs/threat-model.md` STRIDE): prompt injection as data,
secret handling, SSRF-via-tool risk and why MCP tools never fetch, audit
append-only. Then adversarial tests: redirect bypass, oversized/malformed
imports, injection strings in responses, secret-leak grep over logs/reports —
map each to a test in `backend/tests/` + eval probes.

## Ch.6 Evaluation
Plan (`docs/evaluation-plan.md`, `lab/eval/README.md`): Conditions A/B manual
protocol + automated Condition C (`lab/eval/run_eval.py`). Present
`lab/eval/out/results.json/.md`: 3/3 Tier-1 confirmed, 6/6 Tier-2 auto-confirms
blocked, Tier-3 capped, scope blocks, dedup stability, redaction, MISSING-marked
reports, resume timing. Frame as case study; threats to validity paragraph
included in the generated report. Hypotheses verdicts: confirmed / partial /
rejected — with numbers.

## Ch.7 Limitations & future work
From spec §§19–21 + residual risks: CTF-style targets, fixture evidence,
single-user auth gap, canonicalization edges, model fallibility outside gates.
Future: graph views, team workflows, more adapters, local-model offline mode,
benchmark tasks. No new claims without new measurements.

## Appendices
A. API reference (`docs/api.md`). B. Eval results (`lab/eval/out/`).
C. Demo script: create project → allow rule → import fixture → file IDOR
hypothesis → attach A/B evidence → human confirm → export report → show audit.
D. Repo map + setup (`README.md`).

## Defense Q&A bank (prepare one slide each)
1. "Why not just Burp + Claude?" → memory/dedup/evidence numbers from Ch.6.
2. "Where is the novelty?" → registry + gated lifecycle + measured case study.
3. "Is auto-hacking legal?" → authorized lab only, default-deny, human gates, audit.
4. "Why only 3 deep validators?" → depth proves the engine; breadth via config.
5. "Does it generalize?" → no such claim; case study + validity discussion.
