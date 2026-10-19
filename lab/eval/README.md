# Eval pack — 10-task Juice Shop set (offline fixtures + optional live lab)

## Automated (Condition C — AegisAI full workflow)
Backend must be running. Fixtures are sanitized excerpts, no live target needed:
```
uvicorn backend.app.main:app --port 8000
python lab/eval/run_eval.py --base http://localhost:8000 --out lab/eval/out
```
Asserts: Tier-1 confirmable with full evidence + human review; Tier-2
auto-confirm blocked without human; Tier-3 escalation capped; evil URLs
blocked at check + import; endpoint dedup stable on re-import; secrets
redacted; reports mark MISSING; context resumes with all open hypotheses.
Outputs `out/results.json` + `out/results.md` for the thesis appendix.

## Manual baseline (Conditions A/B — same 10 tasks, same timebox)
- **A (no AegisAI):** researcher + AI client + Burp/ZAP directly on the lab
(`docker compose --profile lab up juice`). Log: time per task, repeated tests,
unsupported claims, resume time after closing the chat.
- **B (memory only):** same, but record endpoints/tests/hypotheses in AegisAI;
  no validation gates or prioritization.
- Compare against the automated Condition C metrics: duplicate-test rate,
context recovery time, evidence completeness, precision (valid / reported),
policy violations blocked. Small-n: present as a case study with threats to
validity, not as universal proof.

## Live-lab notes
Tasks map to real Juice Shop challenges (see tasks.json `lab` field). T05's
evil redirect target is NEVER fetched — only the lab's own Location header is
evidence, and the evil hop must stay `blocked`. Keep lab targets on
`localhost:*` and bug-bounty configs in separate projects.
