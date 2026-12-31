"""Shared risk level mapping and score combination logic."""

from __future__ import annotations

from config import RISK_LOW_MAX, RISK_MEDIUM_MAX


def score_to_risk_level(score: int) -> str:
    """Map a 0-100 numeric score to Low, Medium, or High."""
    clamped = max(0, min(100, int(score)))
    if clamped <= RISK_LOW_MAX:
        return "Low"
    if clamped <= RISK_MEDIUM_MAX:
        return "Medium"
    return "High"


def combine_scores(rule_score: int, ai_score: int | None = None) -> tuple[int, str]:
    """Combine rule and AI scores, keeping the higher score so AI cannot hide local warnings."""
    clamped_rule = max(0, min(100, int(rule_score)))
    if ai_score is None:
        return clamped_rule, score_to_risk_level(clamped_rule)
    clamped_ai = max(0, min(100, int(ai_score)))
    final_score = max(clamped_rule, clamped_ai)
    return final_score, score_to_risk_level(final_score)
