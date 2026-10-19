"""Token/cost budgets + model routing for the API-key agent mode.

Budgets are guardrails, not billing: before an LLM call, `spend()` checks the
project's limits and records usage. `route_model()` picks the cheap triage
model for classification/summarization and the strong model for reasoning,
so 50k subdomains never meet GPT-4 at full price.
"""
from __future__ import annotations

from sqlmodel import Session, select

from backend.app.db.models import ProjectBudget

PRICE_PER_1K = {"triage": 0.0005, "reasoning": 0.01}  # rough defaults, override per project


def get_budget(s: Session, project_id: int) -> ProjectBudget:
    row = s.exec(select(ProjectBudget).where(ProjectBudget.project_id == project_id)).first()
    if not row:
        row = ProjectBudget(project_id=project_id)
        s.add(row)
        s.commit()
        s.refresh(row)
    return row


def route_model(task: str, s: Session | None = None,
                project_id: int = 0) -> dict:
    """Pick triage vs reasoning model. Project overrides win; else sane defaults."""
    triage, reasoning = "triage-default", "reasoning-default"
    if s is not None and project_id:
        b = get_budget(s, project_id)
        triage = b.triage_model or triage
        reasoning = b.reasoning_model or reasoning
    cheap_tasks = {"triage", "classify", "summarize", "dedup", "rank"}
    tier = "triage" if (task or "").lower() in cheap_tasks else "reasoning"
    return {"tier": tier, "model": triage if tier == "triage" else reasoning}


def spend(s: Session, project_id: int, tokens: int, tier: str = "triage") -> dict:
    """Record usage; refuse when over budget. Returns {ok, reason}."""
    b = get_budget(s, project_id)
    cost = max(0, tokens) / 1000.0 * PRICE_PER_1K.get(tier, 0.001)
    if b.token_limit and b.tokens_used + tokens > b.token_limit:
        return {"ok": False, "reason": f"token-budget-exceeded:{b.tokens_used}/{b.token_limit}"}
    if b.cost_limit_usd and b.cost_used_usd + cost > b.cost_limit_usd:
        return {"ok": False, "reason": f"cost-budget-exceeded:{b.cost_used_usd:.4f}/{b.cost_limit_usd}"}
    b.tokens_used += max(0, tokens)
    b.cost_used_usd += cost
    s.add(b)
    s.commit()
    return {"ok": True, "tokens_used": b.tokens_used, "cost_used_usd": round(b.cost_used_usd, 4)}
