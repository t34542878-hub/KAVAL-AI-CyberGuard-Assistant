"""Tests for features.autopay_protection cost calculation and alerts."""

from datetime import date, timedelta

from features.autopay_protection import (
    calculate_yearly_cost,
    evaluate_subscription_alerts,
)


def test_calculate_yearly_cost_cycles():
    assert calculate_yearly_cost(100, "Monthly") == 1200.0
    assert calculate_yearly_cost(999, "Yearly") == 999.0
    assert calculate_yearly_cost(50, "Weekly") == 2600.0


def test_flags_trial_ending_in_two_days():
    today = date(2026, 12, 28)
    sub = {
        "service_name": "DemoPlus",
        "trial_end_date": (today + timedelta(days=2)).isoformat(),
        "renewal_date": None,
    }
    alerts = evaluate_subscription_alerts(sub, today=today)
    assert len(alerts) == 1
    assert alerts[0]["type"] == "trial"


def test_does_not_flag_trial_ending_in_thirty_days():
    today = date(2026, 12, 28)
    sub = {
        "service_name": "DemoPlus",
        "trial_end_date": (today + timedelta(days=30)).isoformat(),
        "renewal_date": None,
    }
    alerts = evaluate_subscription_alerts(sub, today=today)
    assert alerts == []


def test_flags_renewal_within_seven_days():
    today = date(2026, 12, 28)
    sub = {
        "service_name": "CloudBox",
        "trial_end_date": None,
        "renewal_date": (today + timedelta(days=5)).isoformat(),
    }
    alerts = evaluate_subscription_alerts(sub, today=today)
    assert len(alerts) == 1
    assert alerts[0]["type"] == "renewal"
