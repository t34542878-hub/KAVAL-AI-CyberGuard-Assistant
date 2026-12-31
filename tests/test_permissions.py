"""Tests for features.permission_checker."""

from features.permission_checker import evaluate_permissions


def test_flashlight_with_contacts_is_high_risk():
    res = evaluate_permissions("BrightTorch Flashlight", ["Camera", "Contacts", "SMS"])
    assert res.overall_risk == "High"
    actions = {i["permission"]: i["action"] for i in res.items}
    assert actions["Contacts"] == "Review"
    assert actions["SMS"] == "Review"
