"""Tests for core.risk_scoring."""

from core.risk_scoring import combine_scores, score_to_risk_level


def test_score_boundaries():
    assert score_to_risk_level(0) == "Low"
    assert score_to_risk_level(34) == "Low"
    assert score_to_risk_level(35) == "Medium"
    assert score_to_risk_level(69) == "Medium"
    assert score_to_risk_level(70) == "High"
    assert score_to_risk_level(100) == "High"


def test_combine_scores_keeps_higher():
    score, level = combine_scores(75, 20)
    assert score == 75
    assert level == "High"
