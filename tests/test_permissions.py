"""Tests for features.permission_checker local knowledge evaluation."""

from features.permission_checker import assess_permissions


def test_flashlight_with_contacts_and_mic_is_flagged():
    res = assess_permissions("Bright Flashlight", ["Contacts", "Microphone"])
    assert res["overall_risk"] in ("Medium", "High")
    assert any("Mismatch" in r for r in res["reasons"])


def test_maps_with_location_is_low_risk():
    res = assess_permissions("City Maps", ["Location"])
    assert res["overall_risk"] == "Low"
    assert len(res["details"]) == 1
