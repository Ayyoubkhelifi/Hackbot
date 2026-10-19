"""AegisAI CLI — repeatable workflows over the same backend API/UI/MCP use.

Usage (backend must be running):
  python -m backend.app.cli --base http://localhost:8000 create-project --name juice
  python -m backend.app.cli add-rule --project 1 --type allow --pattern "http://localhost:3000/*"
  python -m backend.app.cli check --project 1 --url http://localhost:3000/api/orders/1
  python -m backend.app.cli import --project 1 --file lab/fixtures/juice-sample.json
  python -m backend.app.cli endpoints --project 1 --query orders
  python -m backend.app.cli context --project 1
  python -m backend.app.cli report --hypothesis 1 --out report.md
"""
from __future__ import annotations

import argparse
import json
import sys

import httpx


def client(base: str) -> httpx.Client:
    return httpx.Client(base_url=base.rstrip("/"), timeout=30)


def cmd_create_project(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.post("/projects", json={"name": a.name, "description": a.description or ""})
    r.raise_for_status()
    p = r.json()
    print(json.dumps(p, indent=2))
    return 0


def cmd_list_projects(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.get("/projects")
    r.raise_for_status()
    for p in r.json():
        print(f"#{p['id']} {p['name']} ({p['status']})")
    return 0


def cmd_add_rule(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.post(f"/projects/{a.project}/scope-rules",
               json={"pattern": a.pattern, "rule_type": a.type, "source": a.source or ""})
    r.raise_for_status()
    print(json.dumps(r.json(), indent=2))
    return 0


def cmd_check(c: httpx.Client, a: argparse.Namespace) -> int:
    params = {"url": a.url}
    r = c.get(f"/projects/{a.project}/scope-check", params=params)
    r.raise_for_status()
    data = r.json()
    print(f"{data['decision']}  ({data['rule']})  <- {data['url']}")
    if a.redirects:
        for red in a.redirects:
            rr = c.get(f"/projects/{a.project}/scope-check", params={"url": red})
            rr.raise_for_status()
            d = rr.json()
            print(f"  hop {d['decision']} ({d['rule']}) <- {d['url']}")
            if d["decision"] != "allowed":
                print("CHAIN BLOCKED")
                return 2
    return 0 if data["decision"] == "allowed" else 2


def load_import_file(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    # Accept {"fixtures": [...]} (lab format) or a bare [...] list.
    if isinstance(data, dict) and "fixtures" in data:
        data = data["fixtures"]
    if not isinstance(data, list):
        raise ValueError("import file must be a JSON list or {\"fixtures\": [...]}")
    return data


def cmd_import(c: httpx.Client, a: argparse.Namespace) -> int:
    items = load_import_file(a.file)
    r = c.post(f"/projects/{a.project}/import", json=items)
    r.raise_for_status()
    print(json.dumps(r.json(), indent=2))
    return 0


def cmd_import_zap(c: httpx.Client, a: argparse.Namespace) -> int:
    import json as _json

    from backend.app.integrations.zap import parse_zap_export

    with open(a.file, encoding="utf-8") as f:
        items = parse_zap_export(_json.load(f))
    if not items:
        print("No importable ZAP alerts (all lacked URLs).")
        return 0
    r = c.post(f"/projects/{a.project}/import", json=items)
    r.raise_for_status()
    print(json.dumps(r.json(), indent=2))
    return 0


def cmd_endpoints(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.get(f"/projects/{a.project}/endpoints", params={"q": a.query or ""})
    r.raise_for_status()
    rows = r.json()
    if not rows:
        print("No endpoints yet — import traffic first.")
        return 0
    for e in rows:
        print(f"#{e['id']} {e['method']} {e['path_template']}")
    return 0


def cmd_context(c: httpx.Client, a: argparse.Namespace) -> int:
    url = f"/projects/{a.project}/context"
    if a.endpoint:
        url += f"?endpoint_id={a.endpoint}"
    r = c.get(url)
    r.raise_for_status()
    print(json.dumps(r.json(), indent=2))
    return 0


def cmd_hypothesize(c: httpx.Client, a: argparse.Namespace) -> int:
    body: dict = {"title": a.title, "category": a.category or "", "rationale": a.rationale or ""}
    if a.endpoint:
        body["endpoint_id"] = a.endpoint
    if a.vuln:
        body["vuln_class_id"] = a.vuln
    r = c.post(f"/projects/{a.project}/hypotheses", json=body)
    r.raise_for_status()
    print(json.dumps(r.json(), indent=2))
    return 0


def cmd_transition(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.post(f"/hypotheses/{a.hypothesis}/transition",
               json={"to": a.to, "human_review": bool(a.human_review), "rationale": a.rationale or ""})
    if r.status_code >= 400:
        print(f"BLOCKED ({r.status_code}): {r.text}", file=sys.stderr)
        return 1
    print(json.dumps(r.json(), indent=2))
    return 0


def cmd_evidence(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.post(f"/hypotheses/{a.hypothesis}/evidence",
               params={"kind": a.kind, "artifact_ref": a.ref,
                       "supports": str(not a.contradicts).lower()})
    r.raise_for_status()
    print(json.dumps(r.json(), indent=2))
    return 0


def cmd_test_plan(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.post(f"/projects/{a.project}/test-plan", json={
        "endpoint_id": a.endpoint, "vuln_class_id": a.vuln,
        "relevance": a.relevance, "evidence_gap": a.gap, "impact_potential": a.impact,
        "novelty": 0, "execution_cost": a.cost, "risk_penalty": a.risk})
    r.raise_for_status()
    d = r.json()
    print(f"{d['endpoint']}  score={d['score']:.2f}\n{d['explanation']}\nSafety: {d['safety']}")
    return 0


def cmd_report(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.get(f"/hypotheses/{a.hypothesis}/report")
    r.raise_for_status()
    md = r.json()["markdown"]
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"wrote {a.out}")
    else:
        print(md)
    return 0


def cmd_audit(c: httpx.Client, a: argparse.Namespace) -> int:
    r = c.get(f"/projects/{a.project}/audit")
    r.raise_for_status()
    for e in r.json():
        print(f"{e['created_at']} {e['actor']} {e['action']} -> {e['target']} [{e['result']}]")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis", description="AegisAI CLI — same policy as UI/API/MCP.")
    p.add_argument("--base", default="http://localhost:8000")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("create-project"); s.add_argument("--name", required=True); s.add_argument("--description", default=""); s.set_defaults(fn=cmd_create_project)
    s = sub.add_parser("list-projects"); s.set_defaults(fn=cmd_list_projects)
    s = sub.add_parser("add-rule"); s.add_argument("--project", type=int, required=True); s.add_argument("--type", choices=["allow", "exclude"], required=True); s.add_argument("--pattern", required=True); s.add_argument("--source", default=""); s.set_defaults(fn=cmd_add_rule)
    s = sub.add_parser("check"); s.add_argument("--project", type=int, required=True); s.add_argument("--url", required=True); s.add_argument("--redirects", nargs="*", default=[]); s.set_defaults(fn=cmd_check)
    s = sub.add_parser("import"); s.add_argument("--project", type=int, required=True); s.add_argument("--file", required=True); s.set_defaults(fn=cmd_import)
    s = sub.add_parser("import-zap"); s.add_argument("--project", type=int, required=True); s.add_argument("--file", required=True, help="ZAP API /JSON/core/view/alerts export or alert list"); s.set_defaults(fn=cmd_import_zap)
    s = sub.add_parser("endpoints"); s.add_argument("--project", type=int, required=True); s.add_argument("--query", default=""); s.set_defaults(fn=cmd_endpoints)
    s = sub.add_parser("context"); s.add_argument("--project", type=int, required=True); s.add_argument("--endpoint", type=int, default=None); s.set_defaults(fn=cmd_context)
    s = sub.add_parser("hypothesize"); s.add_argument("--project", type=int, required=True); s.add_argument("--title", required=True); s.add_argument("--endpoint", type=int, default=None); s.add_argument("--vuln", type=int, default=None); s.add_argument("--category", default=""); s.add_argument("--rationale", default=""); s.set_defaults(fn=cmd_hypothesize)
    s = sub.add_parser("transition"); s.add_argument("--hypothesis", type=int, required=True); s.add_argument("--to", required=True); s.add_argument("--human-review", action="store_true"); s.add_argument("--rationale", default=""); s.set_defaults(fn=cmd_transition)
    s = sub.add_parser("evidence"); s.add_argument("--hypothesis", type=int, required=True); s.add_argument("--kind", required=True); s.add_argument("--ref", required=True); s.add_argument("--contradicts", action="store_true"); s.set_defaults(fn=cmd_evidence)
    s = sub.add_parser("test-plan"); s.add_argument("--project", type=int, required=True); s.add_argument("--endpoint", type=int, required=True); s.add_argument("--vuln", type=int, default=None); s.add_argument("--relevance", type=float, default=1); s.add_argument("--gap", type=float, default=1); s.add_argument("--impact", type=float, default=1); s.add_argument("--cost", type=float, default=0); s.add_argument("--risk", type=float, default=0); s.set_defaults(fn=cmd_test_plan)
    s = sub.add_parser("report"); s.add_argument("--hypothesis", type=int, required=True); s.add_argument("--out", default=""); s.set_defaults(fn=cmd_report)
    s = sub.add_parser("audit"); s.add_argument("--project", type=int, required=True); s.set_defaults(fn=cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    with client(args.base) as c:
        try:
            return args.fn(c, args)
        except httpx.HTTPStatusError as e:
            print(f"HTTP {e.response.status_code}: {e.response.text}", file=sys.stderr)
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
