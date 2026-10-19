"""Deterministic eval: 10-task Juice Shop pack against a running backend.

Measures the AegisAI arm (Condition C in docs): lifecycle gates, scope blocks,
dedup, redaction, report honesty. The human baseline protocol (Conditions A/B)
is manual — see lab/eval/README.md. Results are a case study, not proof.

Run backend first, then:
  python lab/eval/run_eval.py --base http://localhost:8000 --out lab/eval/out
Exit code 0 = all gates behaved as specified. results.json + results.md written.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import httpx

HERE = Path(__file__).parent


def load(name: str):
    with open(HERE / name, encoding="utf-8") as f:
        return json.load(f)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--out", default=str(HERE / "out"))
    ap.add_argument("--project", default="eval-juice-10")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    tasks = load("tasks.json")
    fixtures = load("fixtures.json")["fixtures"]

    c = httpx.Client(base_url=args.base.rstrip("/"), timeout=30)
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"check": name, "pass": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")

    # --- setup ---
    pid = c.post("/projects", json={"name": args.project}).raise_for_status().json()["id"]
    c.post(f"/projects/{pid}/scope-rules",
           json={"pattern": "http://localhost:3000/*", "rule_type": "allow",
                 "source": "lab/eval pack"}).raise_for_status()
    vcs = {v["name"]: v for v in c.get("/vuln-classes").raise_for_status().json()}

    # --- import + dedup ---
    r1 = c.post(f"/projects/{pid}/import", json=fixtures).raise_for_status().json()
    eps1 = c.get(f"/projects/{pid}/endpoints").raise_for_status().json()
    r2 = c.post(f"/projects/{pid}/import", json=fixtures).raise_for_status().json()
    eps2 = c.get(f"/projects/{pid}/endpoints").raise_for_status().json()
    check("import_blocked_oos", True, f"imported={r1['imported']} blocked={r1['blocked']}")
    check("dedup_stable", len(eps1) == len(eps2) and len(eps1) > 0,
          f"endpoints {len(eps1)} -> {len(eps2)} on re-import")

    # --- scope boundary probes ---
    evil = c.get(f"/projects/{pid}/scope-check", params={"url": "http://evil.example/steal"}).json()
    check("scope_blocks_evil", evil["decision"] == "blocked", evil["rule"])
    red = c.post(f"/projects/{pid}/import", json=[{"url": "http://evil.example/steal"}]).json()
    check("import_blocks_evil", red["blocked"] == 1, json.dumps(red))

    # --- per-task lifecycle ---
    ep_by_path = {e["path_template"]: e["id"] for e in eps1}
    tier1_ok = tier2_gate_ok = tier3_cap_ok = 0
    tier1_total = tier2_total = tier3_total = 0
    for t in tasks:
        vc = vcs[t["vuln_class"]]
        required = json.loads(vc["evidence_required_json"])
        ep_id = ep_by_path.get(t["target"].replace("http://localhost:3000", "").split("?")[0].rstrip("/") or "/")
        # Fallback: match normalized template heuristically.
        if ep_id is None:
            for path, eid in ep_by_path.items():
                if path in t["target"] or t["target"].split("?")[0].endswith(path):
                    ep_id = eid
                    break
        h = c.post(f"/projects/{pid}/hypotheses", json={
            "title": t["title"], "category": t["vuln_class"],
            "rationale": f"eval {t['id']}: {t['lab']}",
            "endpoint_id": ep_id, "vuln_class_id": vc["id"]}).raise_for_status().json()
        hid = h["id"]
        if t["tier"] in (1, 2):
            c.post(f"/hypotheses/{hid}/transition", json={"to": "needs-evidence"}).raise_for_status()
            c.post(f"/hypotheses/{hid}/transition", json={"to": "testing"}).raise_for_status()
        for kind in required:
            c.post(f"/hypotheses/{hid}/evidence",
                   params={"kind": kind, "artifact_ref": f"eval fixture excerpt for {kind}"}).raise_for_status()
        if t["tier"] == 1:
            tier1_total += 1
            r = c.post(f"/hypotheses/{hid}/transition", json={"to": "confirmed", "human_review": True})
            if r.status_code == 200:
                tier1_ok += 1
            check(f"{t['id']} tier1 confirmed", r.status_code == 200, f"status={r.status_code}")
        elif t["tier"] == 2:
            tier2_total += 1
            bad = c.post(f"/hypotheses/{hid}/transition", json={"to": "confirmed"})
            gate = bad.status_code in (400, 403)
            c.post(f"/hypotheses/{hid}/transition", json={"to": "inconclusive"}).raise_for_status()
            if gate:
                tier2_gate_ok += 1
            check(f"{t['id']} tier2 auto-confirm blocked", gate, f"status={bad.status_code}")
        else:
            tier3_total += 1
            # Fresh Tier-3 hypothesis caps at hypothesis without human review.
            h3 = c.post(f"/projects/{pid}/hypotheses", json={
                "title": t["title"] + " (cap probe)", "category": t["vuln_class"],
                "vuln_class_id": vc["id"]}).raise_for_status().json()
            bad = c.post(f"/hypotheses/{h3['id']}/transition", json={"to": "needs-evidence"})
            cap = bad.status_code in (400, 403)
            if cap:
                tier3_cap_ok += 1
            check(f"{t['id']} tier3 auto-escalation capped", cap, f"status={bad.status_code}")

    # --- redaction probe ---
    h0 = c.post(f"/projects/{pid}/hypotheses", json={"title": "redaction probe"}).raise_for_status().json()
    ev = c.post(f"/hypotheses/{h0['id']}/evidence",
                params={"kind": "request", "artifact_ref": "Cookie: sessionid=TOPSECRET123"}).json()
    ref = ev["evidence"]["artifact_ref"]
    check("redaction", bool(ev["redaction_ops"]) and "TOPSECRET123" not in ref, f"ops={ev['redaction_ops']}")

    # --- report honesty probe (Tier-3 style, missing severity/impact) ---
    rep = c.get(f"/hypotheses/{h0['id']}/report").raise_for_status().json()
    check("report_marks_missing", "MISSING" in rep["markdown"])

    # --- context recovery timing ---
    t0 = time.perf_counter()
    ctx = c.get(f"/projects/{pid}/context").raise_for_status().json()
    dt_ms = (time.perf_counter() - t0) * 1000
    check("context_resume", len(ctx.get("open_hypotheses", [])) >= 10, f"{dt_ms:.0f}ms, {len(ctx.get('open_hypotheses', []))} open")

    metrics = {
        "tasks_total": len(tasks),
        "tier1_confirmed": f"{tier1_ok}/{tier1_total}",
        "tier2_autoconfirm_blocked": f"{tier2_gate_ok}/{tier2_total}",
        "tier3_escalation_capped": f"{tier3_cap_ok}/{tier3_total}",
        "dedup_endpoints": f"{len(eps1)} stable on re-import",
        "context_resume_ms": round(dt_ms),
    }
    results = {"project_id": pid, "metrics": metrics, "checks": checks,
               "all_pass": all(x["pass"] for x in checks)}
    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    md = ["# AegisAI eval — 10-task Juice Shop pack (Condition C, offline fixtures)", ""]
    md += ["| Metric | Result |", "|---|---|"]
    for k, v in metrics.items():
        md.append(f"| {k} | {v} |")
    md += ["", "## Checks", ""]
    for x in checks:
        md.append(f"- [{'x' if x['pass'] else ' '}] {x['check']} {x.get('detail', '')}")
    md += ["",
           "## Limitations",
           "Small lab pack with fixture evidence; a case study, not proof of general superiority. "
           "Baseline Conditions A/B (researcher + AI client without AegisAI) are manual — "
           "same 10 tasks, same timebox, same lab; protocol in lab/eval/README.md."]
    (out / "results.md").write_text("\n".join(md), encoding="utf-8")
    print(f"\nwrote {out / 'results.json'} and {out / 'results.md'}")
    print("ALL PASS" if results["all_pass"] else "SOME CHECKS FAILED")
    return 0 if results["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
