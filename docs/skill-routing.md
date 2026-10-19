# Skill routing: how the LLM finds the right playbook

> HackBot Skills Layer (canonical: `WORKFLOW.md §4`): routing below is Layer 0
> (which skill). Execution is declarative YAML in `backend/app/skills/*.yaml`
> (name/goal/preconditions/steps/verification/risk-tier) run via `run_skill` /
> `POST /projects/{pid}/skills/run` as a persisted Job. Playbooks
> (`playbooks/registry.py`, operator-editable) supply the planning content that
> skills load; skills supply the scope-checked execution + verification.

Three layers (progressive disclosure — the agent-skills.io pattern):

| Layer | Content | Cost | Served by |
|---|---|---|---|
| **L0 — router card** | one `trigger` line per skill (endpoint signals first, opening move second) | ~25 tokens/skill, always loaded | `GET /playbooks/router` (cached by `revision`), MCP server instructions, `HUNT.md` table |
| **L1 — full playbook** | scenarios, workflow, FP checks, references | ~1–2k tokens, on match only | `request_test_plan` (top-1 injected + `matched_playbooks` top-3 to choose from), `GET /vuln-classes/{id}/playbook` |
| **L2 — references** | WSTG v4.2 + PayloadsAllTheThings links | 0 until opened | viewer links, `docs/references.md` |

Typed edges (`EDGES` in `registry.py`: `requires` / `builds-on` /
`alternative-to`) answer "what do I read next" — surfaced as `suggested_next`
in test-plan and playbook responses, and as ➡️ chips in the UI.

## Scale policy

- **≤ ~50 skills:** flat router card (today: 12 rows ≈ 300 tokens). One hop,
  no second routing level — benchmarks show a second level adds nothing here.
- **50–500:** group the card by `family` (`router_card` already carries it);
  matching stays O(total signals), microseconds per skill.
- **500+:** replace `_match_against` with vector/graph retrieval **behind the
  same `match_effective` interface** — callers don't change.

## Adding skill #13

1. Add the entry in `PLAYBOOKS` (`registry.py`): summary, distinctive
   `trigger` (≤160 chars, signal-first), `family`, signals, scenarios,
   workflow, FP checks, approval.
2. Add `REFERENCES` entry (`references.py`) + WSTG id; run
   `python -m backend.app.playbooks.check_references`.
3. Add `EDGES` rows if it relates to existing skills.
4. Copy the trigger line into the `HUNT.md` router table
   (`test_skill_router_hunt_in_sync` enforces this).
5. Run pytest — the distinctiveness lint (`test_skill_router_triggers_distinctive`)
   rejects boilerplate triggers that would confuse routing (SkillSight lesson).

## Guardrails (enforced by tests)

- Every skill has a non-empty trigger ≤160 chars and a valid family.
- Pairwise trigger Jaccard similarity < 0.55 (distinctive, not boilerplate).
- Router card stays compact (< 4800 chars at current size).
- `HUNT.md` names every playbook (no drift between docs and registry).
- Revision bumps on every PUT/DELETE so clients can cache the card.
