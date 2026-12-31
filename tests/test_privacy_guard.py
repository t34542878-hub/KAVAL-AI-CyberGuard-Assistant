"""Tests for core.privacy_guard."""

from core.privacy_guard import make_safe_preview, scan_and_redact


def test_blocks_otp_and_redacts():
    res = scan_and_redact("Your OTP is 482910. Do not share.")
    assert res.has_sensitive_data is True
    assert "482910" not in res.redacted_text
    assert "[REDACTED_OTP]" in res.redacted_text


def test_blocks_cvv_pin_and_password():
    res = scan_and_redact("CVV 345, UPI PIN 1234, password: mysecretpass")
    assert res.has_sensitive_data is True
    assert "345" not in res.redacted_text
    assert "1234" not in res.redacted_text
    assert "mysecretpass" not in res.redacted_text


def test_allows_normal_order_number():
    msg = "Your order #48213 has shipped and will arrive tomorrow."
    res = scan_and_redact(msg)
    assert res.has_sensitive_data is False
    assert res.redacted_text == msg


def test_make_safe_preview_truncates():
    long_text = "A" * 250
    preview = make_safe_preview(long_text)
    assert len(preview) == 200
    assert preview.endswith("...")
