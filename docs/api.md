# API reference (v0.1.0 — all JSON, all scope-enforced)

Base `http://localhost:8000`. Interactive docs at `/docs`.

## Projects & scope
- `POST /projects {name, description}` → project
- `GET /projects` → list
- `POST /projects/{pid}/scope-rules {pattern, rule_type: allow|exclude, source}`
- `GET /projects/{pid}/scope-rules`
- `GET /projects/{pid}/scope-check?url=` → `{url, decision: allowed|blocked, rule}`

## Attack surface
- `POST /projects/{pid}/import [ {url, method, request, response, status, source, role} ]`
  → `{imported, blocked}`; out-of-scope items blocked + logged, never stored.
- `GET /projects/{pid}/endpoints?q=` → `[{id, method, path_template}]`
- `GET /projects/{pid}/context?endpoint_id=` → resume package
  (project, scope rules, open hypotheses, endpoint + test history, uncertainty label)

## Investigation
- `GET /vuln-classes` → 12-row registry (tier, risk, evidence_required_json, max_auto_status)
- `GET /projects/{pid}/hypotheses?status=` → list
- `POST /projects/{pid}/hypotheses {title, category, rationale, endpoint_id?, vuln_class_id?}`
- `POST /hypotheses/{hid}/transition {to, human_review, rationale}`
  → 400 illegal transition or missing evidence; 403 tier-cap without human review.
- `POST /hypotheses/{hid}/evidence?kind=&artifact_ref=&supports=` → stored redacted + `redaction_ops`
- `POST /projects/{pid}/test-plan {endpoint_id, relevance, evidence_gap, impact_potential, ...}`
  → `{endpoint, score, explanation, prior_tests, safety}`

## Reporting & audit
- `GET /hypotheses/{hid}/report` → `{markdown, json}`; gaps rendered `[MISSING]`.
- `GET /projects/{pid}/audit` → append-only event list.
- `GET /mcp/tools` → live 12-tool surface. `GET /health` → `{ok: true}`

## Errors
- `400` illegal lifecycle jump / incomplete confirmation evidence.
- `403` tier ceiling without `human_review=true`.
- `404` unknown project/hypothesis/endpoint.
