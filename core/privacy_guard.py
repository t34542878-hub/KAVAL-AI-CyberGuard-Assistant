"""Privacy guard for detecting and redacting sensitive user data."""

from __future__ import annotations

import re
from dataclasses import dataclass

from config import PREVIEW_MAX_CHARS

# 4-8 digit codes near OTP/verification keywords
_OTP_PATTERN = re.compile(
    r"(?i)\b(?:otp|one[\s-]*time[\s-]*password|verification\s*code|auth\s*code)\b"
    r"[^\d\n]{0,20}(\d{4,8})\b"
)

# Card-like 13-19 digit sequences (with optional spaces or hyphens)
_CARD_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

# CVV / CVC near security code keywords
_CVV_PATTERN = re.compile(
    r"(?i)\b(?:cvv|cvc|security\s*code)\b[^\d\n]{0,15}(\d{3,4})\b"
)

# UPI PIN or PIN near 4-6 digit numbers
_PIN_PATTERN = re.compile(
    r"(?i)\b(?:upi\s*pin|mpin|atm\s*pin|pin)\b[^\d\n]{0,15}(\d{4,6})\b"
)

# Password-like values following password/pwd
_PASSWORD_PATTERN = re.compile(
    r"(?i)\b(?:password|pwd|passcode)\b\s*[:=is]*\s*([^\s,;]{4,})"
)


@dataclass
class PrivacyCheckResult:
    """Result of scanning text for sensitive secrets."""

    has_sensitive_data: bool
    detected_types: list[str]
    redacted_text: str


def _luhn_valid(digits: str) -> bool:
    """Return True if a digit string passes the Luhn check."""
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def scan_and_redact(text: str) -> PrivacyCheckResult:
    """Detect OTPs, PINs, CVVs, card numbers, and passwords, and redact them."""
    if not text:
        return PrivacyCheckResult(False, [], "")

    detected: list[str] = []
    redacted = text

    if _OTP_PATTERN.search(redacted):
        detected.append("OTP / verification code")
        redacted = _OTP_PATTERN.sub(
            lambda m: m.group(0).replace(m.group(1), "[REDACTED_OTP]"), redacted
        )

    if _CVV_PATTERN.search(redacted):
        detected.append("CVV / security code")
        redacted = _CVV_PATTERN.sub(
            lambda m: m.group(0).replace(m.group(1), "[REDACTED_CVV]"), redacted
        )

    if _PIN_PATTERN.search(redacted):
        detected.append("UPI / ATM PIN")
        redacted = _PIN_PATTERN.sub(
            lambda m: m.group(0).replace(m.group(1), "[REDACTED_PIN]"), redacted
        )

    if _PASSWORD_PATTERN.search(redacted):
        detected.append("Password")
        redacted = _PASSWORD_PATTERN.sub(
            lambda m: m.group(0).replace(m.group(1), "[REDACTED_PASSWORD]"), redacted
        )

    def _replace_card(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            if "Card number" not in detected:
                detected.append("Card number")
            return "[REDACTED_CARD]"
        return raw

    redacted = _CARD_PATTERN.sub(_replace_card, redacted)

    return PrivacyCheckResult(
        has_sensitive_data=bool(detected),
        detected_types=detected,
        redacted_text=redacted,
    )


def make_safe_preview(text: str, max_chars: int = PREVIEW_MAX_CHARS) -> str:
    """Redact sensitive data and truncate to a safe preview length."""
    cleaned = scan_and_redact(text).redacted_text.strip()
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned
