"""Explainable heuristic ranking. Scope violations are hard blocks, not penalties."""
from __future__ import annotations


def score_priority(
    relevance: float = 0,
    evidence_gap: float = 0,
    impact_potential: float = 0,
    novelty: float = 0,
    duplication_penalty: float = 0,
    execution_cost: float = 0,
    risk_penalty: float = 0,
) -> tuple[float, str]:
    score = relevance + evidence_gap + impact_potential + novelty - duplication_penalty - execution_cost - risk_penalty
    explanation = (
        f"relevance={relevance} + gap={evidence_gap} + impact={impact_potential} + novelty={novelty} "
        f"- dup={duplication_penalty} - cost={execution_cost} - risk={risk_penalty} = {score:.2f}"
    )
    return score, explanation
