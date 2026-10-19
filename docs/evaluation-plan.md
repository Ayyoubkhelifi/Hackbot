# Evaluation plan

## Research question
How do persistent structured investigation memory and evidence-gated workflow
management affect the efficiency and reliability of AI-assisted web application
security testing in a controlled environment?

## Conditions (same 10 tasks, same lab, same timebox)
- **A — Baseline (manual):** researcher + AI client + Burp/ZAP directly. Log time
  per task, repeated tests, unsupported claims, chat-resume time.
- **B — Memory only (manual):** same, plus recording endpoints/tests/hypotheses
  in AegisAI. No gates, no prioritization.
- **C — Full workflow (automated):** `python lab/eval/run_eval.py` — Tier-1
  confirmations, Tier-2/3 gate blocks, scope blocks, dedup, redaction, report
  honesty, context timing. Results in `lab/eval/out/`.

## Metrics
Confirmed-with-proof count · precision (valid/reported) · duplicate-test rate
(endpoint stability on re-import) · context recovery time (resume latency + open
hypotheses restored) · evidence completeness per required checklist ·
report-preparation honesty (MISSING markers, zero invented fields) ·
policy violations blocked (check + import + redirect hops).

## Reporting rules
Small-n lab pack: present as a **case study with threats to validity**
(fixture evidence, single operator, CTF-style targets), never as universal
proof. Hypotheses under test: memory cuts repeats + resume time; evidence gates
cut unsupported findings; explainable ranking raises useful-test share per
timebox. Each reported with pass/fail counts from `results.json`.
