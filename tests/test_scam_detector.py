"""Tests for features.scam_detector and core.gemini_client fallback."""

from core.gemini_client import generate_text
from features.scam_detector import analyze_message


def test_scam_message_flagged_high():
    res = analyze_message(
        "URGENT: Your SBI account will be blocked in 24 hours. Share OTP 123456 immediately.",
        source_type="SMS",
        allow_ai=False,
    )
    assert res.risk_level == "High"
    assert "123456" not in res.redacted_preview
    assert "OTP / verification code" in res.sensitive_removed


def test_normal_delivery_message_low():
    res = analyze_message(
        "Your parcel is out for delivery today.",
        source_type="SMS",
        allow_ai=False,
    )
    assert res.risk_level == "Low"


def test_gemini_fallback_when_no_key():
    reply = generate_text("Hello", fallback_text="fallback-ok")
    assert isinstance(reply, str)
    assert len(reply) > 0
