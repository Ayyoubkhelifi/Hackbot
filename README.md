# AegisAI (HackBot)

Persistent, evidence-driven workspace for authorized web security testing.
HackBot is the **operating system**, the AI is just the brain: state, tools,
scope rules, evidence, and UI live here — see
`HackBot — Professional Platform Spec & Workflow.md` for the product vision and
**`WORKFLOW.md` for the canonical hunt loop** (9 steps, dual interface, skills,
scope gate, verification pipeline).

## Quickstart (One Command)
Run both backend and frontend together with a single command:
```bash
# Linux / macOS / Git Bash / WSL:
./start.sh

# Windows Command Prompt:
start.bat
```
- **Frontend Dashboard**: `http://localhost:5173`
- **Backend API & Swagger**: `http://localhost:8000` (`http://localhost:8000/docs`)
- **Backend Test Suite**: `python -m pytest backend/tests -q` (48 passed)

---

## Manual Startup

### Backend
```bash
pip install -r backend/requirements.txt
uvicorn backend.app.main:app --reload --port 8000
```

### Frontend
```bash
cd frontend && npm install && npm run dev
```

---

## App Workflow & Bug Hunter Architecture

AegisAI (Hackbot) is organized around a strict bug hunter mental model:

1. **Portal & Entry Dashboard**:
   - Clean, uncluttered view showing existing target projects, real-time discovery stats, and findings counters.
   - Global **Settings (`⚙️`)** for configuring AI Model providers (Anthropic Claude, OpenAI GPT-4o, Google Gemini), testing live credentials, configuring MCP bridges (Claude Desktop, Cursor, Windsurf), and setting global security guardrails.

2. **Target Onboarding Stepper (`+ New Target Project`)**:
   - **Step 1: Target & Scope (Most Critical)**: Base target URL, automatic wildcard allow patterns, and explicit out-of-scope exclusions (`*/logout`, `*/delete*`).
   - **Step 2: Bug Focus**: Target specific vulnerability classes (IDOR, SQLi, SSRF, Auth, SSTI).
   - **Step 3: Tools & Rate Limits**: Enable Burp Suite, OWASP ZAP, Nuclei, and HTTPX sliding-window replayer.
   - **Step 4: AI Model Engine**: Engine selection and one-click launch.

3. **In-Mission Project Workspace (4 Focused Tabs)**:
   - **`💬 Live Mission & Steering`**: Real-time terminal streaming thoughts, requests, and hypotheses via SSE. Includes a **Live Operator Steering Bar** to direct or constrain the agent in real time without stopping it.
   - **`🎯 Findings & Proof`**: Notification-badged workspace separating confirmed findings from potential hypotheses. Features side-by-side A/B differential replay, evidence checklists, and one-click report exports.
   - **`🌐 Attack Surface & Tools`**: Deduplicated attack surface inventory with ID parameter templating (`{id}`), direct proxy traffic ingestion (Burp/ZAP/Nuclei), and a safe request replayer.
   - **`⚙️ Scope & Reports`**: Authoritative scope policy rule enforcement, multi-template bug bounty export (HackerOne, Bugcrowd, Academic), interactive CVSS v3.1 calculator, and academic lab evaluation benchmarks.

## MCP server (13 tools for OpenCode / Claude Code / Codex)
```
uvicorn backend.app.main:app --port 8000
python -m backend.app.mcp.server --base http://localhost:8000
```
Client config + safety properties: `docs/mcp-client.md`.
To make an agent hunt: fill in your target in `HUNT.md` and paste it into the agent chat.
HackBot-concept aliases (`list_projects`, `start_recon`, `run_skill`,
`get_findings`, `get_attack_surface`, `get_scope`, `submit_finding_candidate`,
`get_live_status`, `burp_*`) map 1:1 onto these tools — see `WORKFLOW.md §3`.

## Skills, jobs, and recon profiles
- Declarative skills: `backend/app/skills/*.yaml` (`run_skill` /
  `POST /projects/{pid}/skills/run`). Preconditions decide what is runnable now.
- Recon profiles: named tool-set + flags + phase order
  (`/projects/{pid}/recon-profiles`). Every recon run is a persisted **Job**
  with a replayable event timeline (`/projects/{pid}/jobs`).
- Per-project chat history (`/projects/{pid}/chat`) keeps full context across
  sessions and agents.

## Hardening (second phase)
Auto-parsed scope needs human confirm before active work; wildcards are
boundary-aware; DNS/CNAME/IP + egress gates sit in the replayer (TOCTOU
recheck); program policies ban test types and protect paths; tool output is
untrusted-tagged and LLM-sanitized; tools run sandboxed; role credentials live
in a Fernet vault with server-side login macros; budgets + model routing cap
costs; kill switch halts everything; novelty/target scoring, platform scope
import (H1/Bugcrowd/Intigriti), watchers with webhook diffs, job replay/resume,
and X-API-Key auth close the loop. Thin slice + keep/rewrite audit:
`docs/vertical-slice.md`, `docs/phase0-audit.md`.

## Tool adapters
- Burp file import: CLI `import --file` (proxy history / selected exchanges as JSON).
- ZAP: `python -m backend.app.cli import-zap --project 1 --file zap-alerts.json`
  (Automation Framework or `/JSON/core/view/alerts` export; risk kept as tool
  metadata, never verified severity).
- Playwright (optional, lab-only, approval-gated):
  `pip install playwright && playwright install chromium`, then
  `backend/app/integrations/playwright_capture.py::capture` after a backend
  scope-check + Tier B/C approval. Attach the screenshot via `attach_evidence`.

## Eval (10-task Juice Shop pack, thesis appendix material)
```
uvicorn backend.app.main:app --port 8000
python lab/eval/run_eval.py --base http://localhost:8000 --out lab/eval/out
```
Protocol for manual baseline Conditions A/B: `lab/eval/README.md`.

## Lab (isolated targets only — never real bounty programs)
```
docker compose --profile lab up juice   # Juice Shop -> http://localhost:3000
```

## Rules
- Backend scope engine is authoritative; prompts never change policy.
- Models cannot mark Confirmed without full tier evidence + human review.
- Reports mark missing fields, never invent them. Secrets redacted by default.
