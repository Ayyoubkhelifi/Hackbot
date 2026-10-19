# Asset management: nothing important gets forgotten

## Storage

- **Assets** (`host`, `scheme`, `port`, `service`): same host on a different
  explicit port is a **distinct asset** (`localhost:3000` ≠ `localhost:8888`),
  so recon on Juice Shop + crAPI never merges. Scheme-default ports collapse
  (`:80`/`:443` hidden in display).
- **Endpoints** (`method`, `path_template`, `priority`): `priority` is empty
  = auto-suggested, otherwise an operator override (`PUT
  /projects/{pid}/endpoints/{eid}/priority`, audited; empty resets to auto).
- **Parameters**: every query param extracted at ingest (`location=query`),
  inventoried at `GET /projects/{pid}/parameters` with a `tested` flag.
- **Service hints**: recon/import may pass `service` (e.g. httpx title/tech);
  first-seen wins, shown on asset cards.

Auto-priority rules (`assets/intel.py::suggest_priority`): auth/session
flows → `critical`; admin surfaces + state-changing methods → `high`;
id-bearing/parameterized API reads → `high`/`normal`; static files → `low`.

## Anti-forget engine

`GET /projects/{pid}/attention` — deterministic ranked list, capped:
1. uncovered `critical`/`high` endpoints (no hypothesis yet),
2. untested params on important endpoints,
3. interesting open ports (non-80/443 from a curated set),
4. stalled hypotheses (in testing/needs-evidence with no supporting evidence).

The dashboard shows it as a ⚠️ banner; the LLM gets the top-5 inside
`get_project_context` + `coverage` rollup (assets/endpoints/params counts,
per-priority breakdown, `uncovered_critical`) — no new MCP tool needed.

## Display

Attack Surface tab: attention banner → asset cards (`scheme://host:port`,
service, per-priority counts) → endpoint table sorted critical-first with
priority badges (`*` = operator override), expandable params, hyp counts,
real observed counts / status codes / roles (previously the table rendered
fields the backend never returned — now served), priority override dropdown,
and Send-to-Replayer (now with the full host).
