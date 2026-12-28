"""Tests for features.scam_detector and Gemini fallback behavior."""

from core.gemini_client import generate_json
from features.scam_detector import analyze_message, analyze_message_rules


def test_high_risk_otp_urgency_scam():
    msg = "Your account will be blocked in 24 hrs. Share OTP to verify immediately."
    res = analyze_message_rules(msg, source_type="SMS")
    assert res["risk_level"] == "High"
    assert res["score"] >= 65


def test_low_risk_delivery_message():
    msg = "Your parcel is out for delivery today."
    res = analyze_message_rules(msg, source_type="SMS")
    assert res["risk_level"] == "Low"


def test_analyze_message_uses_local_rules_without_gemini():
    msg = (
        "Congratulations! You won a lottery prize. Click http://paypal-secure.xyz now!"
    )
    res = analyze_message(msg, source_type="WhatsApp", use_gemini=False)
    assert res["engine"] == "Local rules"
    assert res["risk_level"] == "High"


def test_gemini_client_fallback_when_key_missing(monkeypatch):
    monkeypatch.setattr("core.gemini_client.GEMINI_API_KEY", "")
    data, err = generate_json("Return JSON", required_keys=("risk_level",))
    assert data is None
    assert err is not None


def test_scam_detector_tc01_and_otp_not_stored():
    from core.privacy_guard import redact_preview, scan_sensitive_data

    msg = "Your account will be blocked in 24 hrs. Share OTP to verify."
    res = analyze_message_rules(msg, source_type="SMS")
    assert res["risk_level"] == "High"

    msg_with_otp = "Your account will be blocked in 24 hrs. Share OTP 482913 to verify."
    privacy = scan_sensitive_data(msg_with_otp)
    assert privacy.has_sensitive_data is True
    assert "482913" not in redact_preview(msg_with_otp)
