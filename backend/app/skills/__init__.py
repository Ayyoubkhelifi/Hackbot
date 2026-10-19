"""HackBot declarative Skills Layer (WORKFLOW.md §4).

Skills are YAML specs (name/goal/preconditions/steps/verification/risk_tier),
not hardcoded flows. The runner validates preconditions against recon data,
executes steps through scope-checked adapters as a persisted Job, then hands
evidence to the verification orchestrator. Planning content comes from the
vuln playbooks (request_test_plan); this package is the execution wrapper.
"""
from __future__ import annotations

from pathlib import Path

import yaml

SKILLS_DIR = Path(__file__).parent

_REQUIRED = ("name", "goal", "steps")


def load_skill(name: str) -> dict:
    path = SKILLS_DIR / f"{name}.yaml"
    if not path.exists():
        raise KeyError(f"unknown skill: {name}")
    with path.open(encoding="utf-8") as fh:
        spec = yaml.safe_load(fh) or {}
    missing = [k for k in _REQUIRED if not spec.get(k)]
    if missing:
        raise ValueError(f"skill {name} missing required keys: {missing}")
    spec.setdefault("preconditions", [])
    spec.setdefault("verification", [])
    spec.setdefault("risk_tier", "B")
    return spec


def list_skills() -> list[dict]:
    out = []
    for path in sorted(SKILLS_DIR.glob("*.yaml")):
        try:
            spec = load_skill(path.stem)
        except Exception:
            continue
        out.append({
            "name": spec["name"],
            "goal": spec.get("goal", ""),
            "preconditions": spec.get("preconditions", []),
            "verification": spec.get("verification", []),
            "risk_tier": spec.get("risk_tier", "B"),
            "steps": len(spec.get("steps", [])),
        })
    return out
