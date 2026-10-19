"""Target selection: help the hunter pick programs/assets worth the effort.

Scores a candidate program from researcher-supplied facts (no scraping):
scope breadth, asset count, tech novelty, payout history, known-issue density,
and personal edge (familiar stack, prior finds). Transparent weights — the
hunter sees WHY a target ranks, and tunes it.
"""
from __future__ import annotations

WEIGHTS = {"scope_breadth": 2.0, "asset_count": 1.0, "tech_novelty": 1.5,
           "payout_history": 2.0, "edge": 1.5, "known_issue_density": -2.0}


def score_program(name: str, features: dict) -> dict:
    """features: scope_breadth/assets/tech_novelty/payout_history/edge (0..5),
    known_issue_density (0..5, penalized). Returns score + reasons."""
    reasons = []
    total = 0.0
    for k, w in WEIGHTS.items():
        v = max(0.0, min(5.0, float(features.get(k, 0))))
        total += v * w
        if v >= 3 and w > 0:
            reasons.append(f"+{k}={v}")
        elif k == "known_issue_density" and v >= 3:
            reasons.append(f"crowded:{k}={v}")
    verdict = "strong-pick" if total >= 15 else ("worth-a-look" if total >= 8 else "skip-unless-bored")
    return {"program": name, "score": round(total, 1), "verdict": verdict,
            "reasons": reasons, "weights": WEIGHTS}
