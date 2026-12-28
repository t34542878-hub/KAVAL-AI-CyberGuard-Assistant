"""Sensitive-data detection and redaction guard.

Scans all user input before it reaches external AI APIs or the local database
so OTPs, UPI PINs, CVVs, card numbers, and passwords are never stored or sent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class PrivacyCheckResult:
    """Outcome of scanning user text for sensitive credentials."""

    has_sensitive_data: bool
    detected_types: list[str] = field(default_factory=list)
    redacted_text: str = ""
    warning_message: str = ""


# Compiled regex patterns for sensitive credentials.
_OTP_PATTERN = re.compile(
    r"(?i)\b(otp|one[\s-]?time[\s-]?password|verification\s*code|auth\s*code|"
    r"security\s*code|login\s*code)\b[^0-9]{0,20}\b(\d{4,8})\b"
)
_CODE_REVERSE_PATTERN = re.compile(
    r"(?i)\b(\d{4,8})\b(?:\s+is\s+(?:your|my)\s+|\s+)(otp|verification\s*code|"
    r"one[\s-]?time\s*password|auth\s*code)\b"
)
_CVV_PATTERN = re.compile(
    r"(?i)\b(cvv|cvc|cid|cvv2|security\s*code)\b[^0-9]{0,12}\b(\d{3,4})\b"
)
_PIN_PATTERN = re.compile(
    r"(?i)\b(upi\s*pin|atm\s*pin|mpin|card\s*pin|pin)\b[^0-9]{0,12}\b(\d{4,6})\b"
)
_PASSWORD_PATTERN = re.compile(
    r"(?i)\b(password|passcode|pwd|passphrase)\b\s*(?:is|=|:|-)?\s*([^\s,;\"]{4,})"
)
_CARD_CANDIDATE_PATTERN = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def passes_luhn(digits: str) -> bool:
    """Validate a numeric string with the Luhn checksum algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _redact_card_numbers(text: str) -> tuple[str, bool]:
    """Redact 13-19 digit card-like sequences."""
    found = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal found
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        # Accept valid Luhn numbers or classic 16-digit card blocks (4x4)
        if passes_luhn(digits) or len(digits) == 16:
            found = True
            return "[REDACTED-CARD]"
        return raw

    updated = _CARD_CANDIDATE_PATTERN.sub(_replace, text)
    return updated, found


def scan_sensitive_data(text: str) -> PrivacyCheckResult:
    """Scan text for secrets, redact detected values, and return a warning."""
    if not text:
        return PrivacyCheckResult(has_sensitive_data=False, redacted_text="")

    redacted = text
    detected: list[str] = []

    # 1. Card numbers (check early so digit groups are cleanly redacted)
    redacted, card_found = _redact_card_numbers(redacted)
    if card_found:
        detected.append("Card Number")

    # 2. CVV / CVC
    if _CVV_PATTERN.search(redacted):
        detected.append("CVV/CVC")
        redacted = _CVV_PATTERN.sub(r"\1 [REDACTED-CVV]", redacted)

    # 3. UPI PIN / ATM PIN
    if _PIN_PATTERN.search(redacted):
        detected.append("PIN")
        redacted = _PIN_PATTERN.sub(r"\1 [REDACTED-PIN]", redacted)

    # 4. OTP / verification codes
    if _OTP_PATTERN.search(redacted):
        detected.append("OTP/Verification Code")
        redacted = _OTP_PATTERN.sub(r"\1 [REDACTED-OTP]", redacted)
    if _CODE_REVERSE_PATTERN.search(redacted):
        if "OTP/Verification Code" not in detected:
            detected.append("OTP/Verification Code")
        redacted = _CODE_REVERSE_PATTERN.sub(r"[REDACTED-OTP] \2", redacted)

    # 5. Passwords
    if _PASSWORD_PATTERN.search(redacted):
        detected.append("Password")
        redacted = _PASSWORD_PATTERN.sub(r"\1 [REDACTED-PASSWORD]", redacted)

    if detected:
        types_str = ", ".join(detected)
        warning = (
            f"Sensitive data detected ({types_str}). "
            "KAVAL AI blocked this request to protect your privacy. "
            "Never share OTPs, UPI PINs, CVVs, card numbers, or passwords."
        )
        return PrivacyCheckResult(
            has_sensitive_data=True,
            detected_types=detected,
            redacted_text=redacted,
            warning_message=warning,
        )

    return PrivacyCheckResult(
        has_sensitive_data=False,
        detected_types=[],
        redacted_text=text,
        warning_message="",
    )


def redact_preview(text: str, max_len: int = 200) -> str:
    """Return a privacy-safe, truncated preview suitable for SQLite storage."""
    check = scan_sensitive_data(text or "")
    cleaned = " ".join(check.redacted_text.split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."
