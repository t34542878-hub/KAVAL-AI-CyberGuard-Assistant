"""Tests for core.privacy_guard sensitive data detection and redaction."""

from core.privacy_guard import redact_preview, scan_sensitive_data


def test_blocks_otp_code():
    res = scan_sensitive_data("Your OTP is 482913. Do not share it.")
    assert res.has_sensitive_data is True
    assert "482913" not in res.redacted_text
    assert "[REDACTED-OTP]" in res.redacted_text


def test_blocks_cvv():
    res = scan_sensitive_data("My card CVV: 742 on the back.")
    assert res.has_sensitive_data is True
    assert "742" not in res.redacted_text
    assert "[REDACTED-CVV]" in res.redacted_text


def test_blocks_upi_pin():
    res = scan_sensitive_data("Enter UPI PIN 123456 to continue.")
    assert res.has_sensitive_data is True
    assert "123456" not in res.redacted_text
    assert "[REDACTED-PIN]" in res.redacted_text


def test_blocks_card_number():
    res = scan_sensitive_data("Card number 4532 1111 2222 3333 expired.")
    assert res.has_sensitive_data is True
    assert "4532" not in res.redacted_text
    assert "[REDACTED-CARD]" in res.redacted_text


def test_blocks_password():
    res = scan_sensitive_data("My account password is SecretPass99!")
    assert res.has_sensitive_data is True
    assert "SecretPass99" not in res.redacted_text
    assert "[REDACTED-PASSWORD]" in res.redacted_text


def test_allows_normal_order_message():
    msg = "Your order #48213 has shipped and will arrive tomorrow."
    res = scan_sensitive_data(msg)
    assert res.has_sensitive_data is False
    assert res.redacted_text == msg


def test_redact_preview_truncates_and_redacts():
    long_msg = "OTP is 998877 " + ("safe text " * 30)
    preview = redact_preview(long_msg, max_len=100)
    assert len(preview) <= 100
    assert "998877" not in preview
