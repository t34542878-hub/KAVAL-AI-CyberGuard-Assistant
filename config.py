"""Central configuration and constants for KAVAL AI."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Final

from dotenv import load_dotenv

# Base paths
BASE_DIR: Final[Path] = Path(__file__).resolve().parent
ASSETS_DIR: Final[Path] = BASE_DIR / "assets"
DATA_DIR: Final[Path] = BASE_DIR / "data"
LOGS_DIR: Final[Path] = BASE_DIR / "logs"

# Ensure runtime directories exist without failing on read-only checks
DATA_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH: Final[Path] = DATA_DIR / "kaval.db"
SAFETY_TIPS_PATH: Final[Path] = DATA_DIR / "safety_tips.json"
LOGO_PATH: Final[Path] = ASSETS_DIR / "kaval_logo.svg"
STYLE_PATH: Final[Path] = ASSETS_DIR / "style.css"
LOG_FILE_PATH: Final[Path] = LOGS_DIR / "kaval.log"

# Load environment variables from .env in project root (if present)
load_dotenv(BASE_DIR / ".env")

# App metadata
APP_NAME: Final[str] = "KAVAL AI"
APP_SUBTITLE: Final[str] = "CyberGuard AI"
APP_TAGLINE: Final[str] = "Think Before You Click. Stay Safe Online."
APP_VERSION: Final[str] = "1.0.0"
RISK_DISCLAIMER: Final[str] = "This is a risk assessment, not a guarantee."

# API keys (empty string when missing or still set to placeholder)
_PLACEHOLDER_PREFIXES = ("your_", "changeme", "replace_")


def _clean_key(name: str) -> str:
    """Return an env var value, treating obvious placeholders as unset."""
    value = os.getenv(name, "").strip()
    if not value or value.lower().startswith(_PLACEHOLDER_PREFIXES):
        return ""
    return value


GEMINI_API_KEY: str = _clean_key("GEMINI_API_KEY")
SAFE_BROWSING_API_KEY: str = _clean_key("SAFE_BROWSING_API_KEY")
VIRUSTOTAL_API_KEY: str = _clean_key("VIRUSTOTAL_API_KEY")
GEMINI_MODEL: str = (
    os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
)

# Network & safety limits
REQUEST_TIMEOUT_SECONDS: Final[int] = 10
INPUT_PREVIEW_MAX_LEN: Final[int] = 200
TRIAL_ALERT_DAYS: Final[int] = 3
RENEWAL_ALERT_DAYS: Final[int] = 7

# Supported languages
SUPPORTED_LANGUAGES: Final[dict[str, dict[str, str]]] = {
    "English": {"code": "en", "stt_locale": "en-IN", "tts_lang": "en"},
    "Tamil": {"code": "ta", "stt_locale": "ta-IN", "tts_lang": "ta"},
}

# Risk scoring thresholds (inclusive upper bounds)
RISK_LOW_MAX: Final[int] = 34
RISK_MEDIUM_MAX: Final[int] = 64
RISK_COLORS: Final[dict[str, str]] = {
    "Low": "#22C55E",
    "Medium": "#F59E0B",
    "High": "#EF4444",
}

# URL heuristic lists
SUSPICIOUS_TLDS: Final[frozenset[str]] = frozenset(
    {
        "zip",
        "xyz",
        "top",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "click",
        "link",
        "work",
        "support",
        "buzz",
        "rest",
        "fit",
        "loan",
        "review",
        "country",
        "kim",
        "stream",
    }
)

URL_SHORTENERS: Final[frozenset[str]] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rb.gy",
        "shorturl.at",
        "cutt.ly",
        "tiny.cc",
        "rebrand.ly",
    }
)

KNOWN_BRANDS: Final[tuple[str, ...]] = (
    "paypal",
    "google",
    "amazon",
    "apple",
    "microsoft",
    "netflix",
    "whatsapp",
    "instagram",
    "facebook",
    "hdfcbank",
    "icicibank",
    "sbi",
    "onlinesbi",
    "axisbank",
    "kotak",
    "paytm",
    "phonepe",
    "gpay",
    "flipkart",
    "aadhaar",
    "uidai",
    "irctc",
    "indiapost",
    "dhl",
    "fedex",
    "bluedart",
)

# Billing cycle multipliers for yearly cost calculation
BILLING_CYCLE_MULTIPLIERS: Final[dict[str, float]] = {
    "Weekly": 52.0,
    "Monthly": 12.0,
    "Quarterly": 4.0,
    "Half-Yearly": 2.0,
    "Yearly": 1.0,
}

# Currencies supported in AutoPay tracker
SUPPORTED_CURRENCIES: Final[tuple[str, ...]] = ("INR", "USD", "EUR", "GBP")

# Permission options
PERMISSION_NAMES: Final[tuple[str, ...]] = (
    "Camera",
    "Microphone",
    "Location",
    "Contacts",
    "Storage",
    "SMS",
    "Notifications",
)

# Gemini system prompts
VOICE_SYSTEM_PROMPT: Final[str] = (
    "You are KAVAL AI, a calm, friendly, beginner-friendly personal digital safety guide. "
    "Explain concepts in very simple language without unnecessary jargon. "
    "Keep replies concise (2 to 5 short sentences). "
    "Never ask the user for OTP, UPI PIN, CVV, card numbers, or passwords. "
    "Never promise 100% safety; phrase guidance as calm advice. "
    "Always reply in the user's requested language."
)


def get_api_status() -> dict[str, bool]:
    """Return availability status of optional external API keys."""
    return {
        "gemini": bool(GEMINI_API_KEY),
        "safe_browsing": bool(SAFE_BROWSING_API_KEY),
        "virustotal": bool(VIRUSTOTAL_API_KEY),
    }


def setup_logging() -> logging.Logger:
    """Configure file-based logging without exposing secrets."""
    logger = logging.getLogger("kaval_ai")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    try:
        handler = logging.FileHandler(LOG_FILE_PATH, encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    except OSError:
        # Fallback silently to NullHandler if filesystem is read-only
        logger.addHandler(logging.NullHandler())
    return logger
