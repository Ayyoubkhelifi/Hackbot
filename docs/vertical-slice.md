# Thin vertical slice — proves the whole loop end to end

> Anti-11-sequential-phases insurance: this slice (one project, scope gate,
> two adapters, one skill, one verification check, minimal UI surface) works
> against a real authorized target TODAY. Everything else widens it.

## The slice

1. **One project** — `POST /projects/setup` (auto-parsed scope, UNCONFIRMED) →
   human reviews → `POST /projects/{id}/scope/confirm`. No active work before this.
2. **Scope gate** — `evaluate_scope()` + boundary-aware wildcards + DNS/egress
   in the replayer. Proven by `test_scope.py` + `test_hardening.py` wildcard/DNS tests.
3. **Two adapters** — Burp file import + hardened HTTPX replayer (scope-checked,
   redirect-validated, rate-limited, untrusted-tagged responses).
4. **One skill** — `cors-check.yaml`: inject Origin → capture ACAO →
   `verify_candidate()` catches the hardcoded-ACAO false positive (tested).
5. **One verification check** — baseline → reproduction → class sanity →
   human review; failures stay Leads with reasons.
6. **Minimal UI surface** — project setup → confirm → run skill → job timeline →
   finding draft. REST + MCP + CLI hit the same engine.

## Run it (Juice Shop lab)

```bash
./start.sh  # backend 127.0.0.1:8000, frontend :5173
docker compose --profile lab up juice  # target http://localhost:3000
# 1. Create project (setup) for http://localhost:3000/*
# 2. Confirm scope in Scope & Reports
# 3. Import traffic or run recon profile
# 4. Run cors-check skill → watch job events → verify candidate
```

## Widening order (after the slice is green)

1. Vault + macros → role-differential skills (idor-hunt with two real roles).
2. More skills (already 12 YAMLs) + program policies per target.
3. Watchers for repeat programs (diff alerts).
4. Replay harness in CI (`test_hackbot_body` + `test_hardening` + eval tasks).
5. Report export per platform (HackerOne/Bugcrowd/Intigriti ready).

## Regression proof

- `python -m pytest backend/tests -q` (scope/MCP/validation/recon/hardening).
- `POST /projects/{id}/jobs/{jid}/replay` — same skill, same params, diffed outcome.
- `lab/eval` 10-task pack for thesis conditions A/B/C.
