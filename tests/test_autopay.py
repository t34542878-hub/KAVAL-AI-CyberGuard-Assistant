"""Tests for features.autopay_protection."""

from datetime import date, timedelta

from features.autopay_protection import calculate_yearly_cost, get_subscription_alerts


def test_yearly_cost_calculation():
    assert calculate_yearly_cost(100, "Monthly") == 1200.0
    assert calculate_yearly_cost(999, "Yearly") == 999.0
    assert calculate_yearly_cost(50, "Weekly") == 2600.0


def test_trial_alert_within_3_days():
    today = date(2026, 12, 28)
    sub_soon = {
        "trial_end_date": (today + timedelta(days=2)).isoformat(),
        "renewal_date": (today + timedelta(days=30)).isoformat(),
    }
    sub_later = {
        "trial_end_date": (today + timedelta(days=20)).isoformat(),
        "renewal_date": (today + timedelta(days=30)).isoformat(),
    }
    assert any("Trial ends in 2 day(s)" in a for a in get_subscription_alerts(sub_soon, today=today))
    assert get_subscription_alerts(sub_later, today=today) == []
