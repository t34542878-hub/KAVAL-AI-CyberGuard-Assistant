"""Shared risk scoring levels, score blending, and accessible UI badges."""

from __future__ import annotations

from config import RISK_COLORS, RISK_LOW_MAX, RISK_MEDIUM_MAX


def clamp_score(score: int | float) -> int:
    """Clamp any numeric risk score to the integer range 0..100."""
    return max(0, min(100, int(round(score))))


def score_to_risk_level(score: int | float) -> str:
    """Map a 0..100 score to 'Low', 'Medium', or 'High'."""
    value = clamp_score(score)
    if value <= RISK_LOW_MAX:
        return "Low"
    if value <= RISK_MEDIUM_MAX:
        return "Medium"
    return "High"


def combine_scores(
    rule_score: int | float,
    ai_score: int | float | None,
    ai_weight: float = 0.45,
) -> tuple[int, str]:
    """Blend rule-based and optional AI risk scores into a final score and level.

    Uses a safety-biased floor: if either engine flags High risk strongly, the
    blended score does not drop artificially low.
    """
    local = clamp_score(rule_score)
    if ai_score is None:
        return local, score_to_risk_level(local)

    ai_val = clamp_score(ai_score)
    weight = max(0.0, min(1.0, ai_weight))
    blended = (1.0 - weight) * local + weight * ai_val

    # Keep strong rule-based warnings visible even if the AI underrates them
    if local >= 70:
        blended = max(blended, local * 0.85)

    final_score = clamp_score(blended)
    return final_score, score_to_risk_level(final_score)


def risk_color(risk_level: str) -> str:
    """Return the hex color assigned to a risk level."""
    return RISK_COLORS.get(risk_level, "#94A3B8")


def risk_icon(risk_level: str) -> str:
    """Return an accessible text/symbol indicator paired with the risk label."""
    mapping = {
        "Low": "✓",
        "Medium": "⚠",
        "High": "⛔",
    }
    return mapping.get(risk_level, "•")


def render_risk_badge_html(risk_level: str, score: int | None = None) -> str:
    """Return HTML for an accessible risk badge (color + icon + text)."""
    level = risk_level if risk_level in ("Low", "Medium", "High") else "Low"
    css_class = f"kaval-badge kaval-badge-{level.lower()}"
    icon = risk_icon(level)
    score_text = f" · {clamp_score(score)}/100" if score is not None else ""
    return f'<span class="{css_class}">{icon} {level.upper()} RISK{score_text}</span>'


def render_score_bar_html(score: int | float, risk_level: str | None = None) -> str:
    """Return HTML for a horizontal score progress bar."""
    val = clamp_score(score)
    level = risk_level or score_to_risk_level(val)
    color = risk_color(level)
    return (
        '<div class="kaval-score-track" role="progressbar" '
        f'aria-valuenow="{val}" aria-valuemin="0" aria-valuemax="100">'
        f'<div class="kaval-score-fill" style="width: {val}%; background-color: {color};"></div>'
        "</div>"
    )
