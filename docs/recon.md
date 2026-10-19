# Recon pipeline: `recon.sh` in the app, on every OS

> HackBot model: the pipeline is also a skill (`full-recon`) and runs from a
> **ReconProfile** (named tool-set + flags + phase order: `fast`, `thorough`,
> custom). Every run is a persisted **Job** with replayable `job_events`
> (pause / cancel / re-scope mid-run). Canonical loop: `WORKFLOW.md §2–§8`.

`backend/app/recon/` is a faithful, cross-platform port of `recon.sh`
(same 5 stages, same output layout under `artifacts/recon/<domain>/`).
`recon.sh` + `install_recon_tools.sh` stay untouched for Kali-native use.

## Stage mapping (identical order and defaults)

| # | recon.sh | app (`pipeline.py`) | Binary missing? |
|---|---|---|---|
| 1 | `subfinder -d` | subfinder binary, else **crt.sh fallback** (built-in) | runs anyway |
| 2 | `httpx -title -tech-detect …` | httpx binary (`-json`), else **httpx-library prober** | runs anyway |
| 3 | `katana -jc -kf all -d 3` | katana binary, else **shallow crawler** (depth 2) | runs anyway |
| 4 | `ffuf -mc 200,204,301,302,307,401,403` | ffuf binary only | skipped + noted |
| 5 | `nuclei -severity low,medium,high,critical` | nuclei binary (`-jsonl` for import) | skipped + noted |

Derived URL filters (`interesting_extensions`, `admin_panels`, `api_endpoints`,
`params`) and `SUMMARY.txt` are preserved byte-for-byte in spirit.

## What the app adds over the `.sh`

- **Scope gates**: the domain needs allow-rule coverage or the run aborts
  before any probing; every host/URL is scope-checked first (default-deny,
  blocked targets are skipped + audited, the run continues).
- **Authorization gate**: API requires `authorization_confirmed: true`,
  CLI requires `-y` or interactive `y/N` (same prompt as the `.sh`).
- **DB import**: discoveries flow into the attack-surface inventory via the
  shared `integrations/ingest.py` choke point (same as REST/MCP imports);
  nuclei findings parse through the existing nuclei adapter.
- **Live progress**: `recon_stage` / `recon_done` events on the SSE bus
  (dashboard terminal), run history per project, audit trail.

## OS support matrix

| OS | Binaries via | Notes |
|---|---|---|
| Kali / Debian | `install_recon_tools.sh` (unchanged) or `python -m backend.app.recon.install` | apt path identical |
| Generic Linux | `python -m backend.app.recon.install` | Go tarball + `go install` |
| Windows | `python -m backend.app.recon.install` | winget/choco for Go, release zips for nuclei, SecLists via git clone; stages 1–3 always work via fallbacks |
| macOS | `python -m backend.app.recon.install` | brew for Go |

Wordlist order: explicit `--wordlist` > SecLists `common.txt`
(`/usr/share`, `~/seclists`, `%ProgramData%`) > bundled
`artifacts/wordlists/common-mini.txt` (ships with the repo, so ffuf works
with zero setup).

## Entry points

- Dashboard: Attack Surface & Tools → 🛰️ Recon Pipeline tab.
- API: `GET /projects/{pid}/recon/tools`, `POST /projects/{pid}/recon/run`,
  `GET /projects/{pid}/recon/runs[/{run_id}]`.
- Terminal: `python -m backend.app.recon.run -d target.com --project 1 -y`
  (files-only without `--project`).
- MCP: intentionally no new tool (13-tool contract holds) — recon results
  land in the endpoint inventory that `search_endpoints` already exposes.
