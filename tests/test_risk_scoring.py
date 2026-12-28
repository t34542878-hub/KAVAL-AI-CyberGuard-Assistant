"""Tests for core.risk_scoring thresholds, clamping, and score combination."""

from core.risk_scoring import clamp_score, combine_scores, score_to_risk_level


def test_clamp_score_bounds():
    assert clamp_score(-10) == 0
    assert clamp_score(0) == 0
    assert clamp_score(50) == 50
    assert clamp_score(120) == 100


def test_score_to_risk_level_boundaries():
    assert score_to_risk_level(0) == "Low"
    assert score_to_risk_level(34) == "Low"
    assert score_to_risk_level(35) == "Medium"
    assert score_to_risk_level(64) == "Medium"
    assert score_to_risk_level(65) == "High"
    assert score_to_risk_level(100) == "High"


def test_combine_scores_without_ai():
    score, level = combine_scores(72, None)
    assert score == 72
    assert level == "High"


def test_combine_scores_preserves_strong_local_warning():
    score, level = combine_scores(80, 20)
    assert score >= 68
    assert level == "High"
