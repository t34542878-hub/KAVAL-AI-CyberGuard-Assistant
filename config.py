"""Configuration and constants for KAVAL AI."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

APP_NAME = "KAVAL AI"
APP_SUBTITLE = "CyberGuard AI"
TAGLINE = "Think Before You Click. Stay Safe Online."
DISCLAIMER_TEXT = "This is a risk assessment, not a guarantee."

DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "kaval.db"
SAFETY_TIPS_PATH = DATA_DIR / "safety_tips.json"
ASSETS_DIR = BASE_DIR / "assets"
LOGS_DIR = BASE_DIR / "logs"
LOG_FILE = LOGS_DIR / "kaval.log"

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()

NETWORK_TIMEOUT_SECONDS = 10
PREVIEW_MAX_CHARS = 200

RISK_LOW_MAX = 34
RISK_MEDIUM_MAX = 69

RISK_LABELS = {
    "Low": {"icon": "✔", "text": "LOW", "color": "#22C55E", "advice": "No strong warning signs found; stay attentive."},
    "Medium": {"icon": "⚠", "text": "MEDIUM", "color": "#F59E0B", "advice": "Verify through an official channel before acting."},
    "High": {"icon": "✖", "text": "HIGH", "color": "#EF4444", "advice": "Do not click, reply, pay, or share details."},
}

SUSPICIOUS_TLDS = {
    ".zip", ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".work", ".click", ".link", ".icu", ".buzz", ".monster",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}

KNOWN_BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "amazon": "amazon.in",
    "flipkart": "flipkart.com",
    "sbi": "onlinesbi.sbi",
    "hdfc": "hdfcbank.com",
    "icici": "icicibank.com",
    "axis": "axisbank.com",
    "paytm": "paytm.com",
    "phonepe": "phonepe.com",
    "gpay": "pay.google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "indiapost": "indiapost.gov.in",
}

TRIAL_ALERT_DAYS = 3
RENEWAL_ALERT_DAYS = 7

SUPPORTED_LANGUAGES = {"English": "en", "Tamil": "ta"}


def get_logger(name: str) -> logging.Logger:
    """Return a configured logger that writes to logs/kaval.log."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def is_degraded_mode() -> bool:
    """Return True when Gemini API key is not configured."""
    return not bool(GEMINI_API_KEY)
