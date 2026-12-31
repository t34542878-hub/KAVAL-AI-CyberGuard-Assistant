"""URL analysis and reputation lookup without ever visiting the target link."""

from __future__ import annotations

import base64
import html
import ipaddress
import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import urlparse

import requests
import streamlit as st

from config import (
    DISCLAIMER_TEXT,
    KNOWN_BRANDS,
    NETWORK_TIMEOUT_SECONDS,
    SAFE_BROWSING_API_KEY,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    VIRUSTOTAL_API_KEY,
    get_logger,
)
from core.database import add_scan
from core.privacy_guard import make_safe_preview
from core.risk_scoring import score_to_risk_level

logger = get_logger(__name__)


@dataclass
class UrlAnalysisResult:
    """Structured result of a URL safety check."""

    normalized_url: str
    score: int
    risk_level: str
    reasons: list[str]
    recommendation: str
    reputation_checked: bool


def normalize_url(raw_url: str) -> str:
    """Add https:// if scheme is missing so urlparse can inspect the host."""
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        return f"https://{cleaned}"
    return cleaned


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _brand_lookalike_reason(host: str) -> str | None:
    """Detect domains that imitate a known brand without being its official domain."""
    host_lower = host.lower()
    for brand, official in KNOWN_BRANDS.items():
        if host_lower == official or host_lower.endswith(f".{official}"):
            continue
        if brand in host_lower:
            return f"Imitates a well-known brand ('{brand}') instead of {official}."
        domain_root = host_lower.split(".")[0]
        if len(domain_root) >= 4 and SequenceMatcher(None, domain_root, brand).ratio() >= 0.82:
            return f"Domain '{domain_root}' looks similar to '{brand}' ({official})."
    return None


def _check_safe_browsing(url: str) -> tuple[bool, str | None]:
    """Query Google Safe Browsing v4 if API key is configured."""
    if not SAFE_BROWSING_API_KEY:
        return False, None
    endpoint = (
        f"https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={SAFE_BROWSING_API_KEY}"
    )
    payload = {
        "client": {"clientId": "kaval-ai", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = requests.post(endpoint, json=payload, timeout=NETWORK_TIMEOUT_SECONDS)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("matches"):
                return True, "Flagged as a threat by Google Safe Browsing."
            return True, None
    except requests.RequestException as exc:
        logger.warning("Safe Browsing lookup failed: %s", type(exc).__name__)
    return False, None


def _check_virustotal(url: str) -> tuple[bool, str | None]:
    """Query VirusTotal URL report if API key is configured."""
    if not VIRUSTOTAL_API_KEY:
        return False, None
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    try:
        resp = requests.get(endpoint, headers=headers, timeout=NETWORK_TIMEOUT_SECONDS)
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            if malicious > 0 or suspicious > 0:
                return True, f"Flagged by VirusTotal ({malicious} malicious, {suspicious} suspicious)."
            return True, None
    except requests.RequestException as exc:
        logger.warning("VirusTotal lookup failed: %s", type(exc).__name__)
    return False, None


def analyze_url(raw_url: str, check_reputation: bool = True) -> UrlAnalysisResult:
    """Analyze a URL using local heuristics and optional reputation APIs."""
    normalized = normalize_url(raw_url)
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()

    if not host or "." not in host and not _is_ip_address(host):
        return UrlAnalysisResult(
            normalized_url=normalized,
            score=0,
            risk_level="Low",
            reasons=["Please enter a valid web address (for example, https://example.com)."],
            recommendation="Check the web address format and try again.",
            reputation_checked=False,
        )

    score = 0
    reasons: list[str] = []

    if parsed.scheme.lower() != "https" and not raw_url.strip().startswith("https://"):
        if raw_url.strip().lower().startswith("http://"):
            score += 15
            reasons.append("Uses unencrypted HTTP instead of HTTPS.")

    if _is_ip_address(host):
        score += 40
        reasons.append("Uses a raw IP address instead of a domain name.")

    if host in URL_SHORTENERS:
        score += 35
        reasons.append(f"Uses a URL shortener ({host}) that hides the final destination.")

    if "@" in raw_url:
        score += 30
        reasons.append("Contains '@' symbol, which can obscure the real destination.")

    if host.count("-") >= 3 or host.count(".") >= 4:
        score += 15
        reasons.append("Contains excessive hyphens or subdomains.")

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 30
            reasons.append(f"Uses a high-risk top-level domain ({tld}).")
            break

    if "xn--" in host or any(ord(ch) > 127 for ch in host):
        score += 40
        reasons.append("Contains Punycode or non-ASCII lookalike characters.")

    brand_reason = _brand_lookalike_reason(host)
    if brand_reason:
        score += 45
        reasons.append(brand_reason)

    reputation_checked = False
    if check_reputation:
        sb_ok, sb_hit = _check_safe_browsing(normalized)
        vt_ok, vt_hit = _check_virustotal(normalized)
        reputation_checked = sb_ok or vt_ok
        if sb_hit:
            score = 100
            reasons.insert(0, sb_hit)
        if vt_hit:
            score = 100
            reasons.insert(0, vt_hit)

    score = min(100, score)
    risk_level = score_to_risk_level(score)

    if risk_level == "High":
        recommendation = "Do not open this link or enter any personal or payment details."
    elif risk_level == "Medium":
        recommendation = "Be careful. Verify this link through the official website or app first."
    else:
        recommendation = "No strong warning signs found locally, but always double-check before logging in."

    if not reasons:
        reasons.append("No common phishing URL patterns detected.")

    return UrlAnalysisResult(
        normalized_url=normalized,
        score=score,
        risk_level=risk_level,
        reasons=reasons,
        recommendation=recommendation,
        reputation_checked=reputation_checked,
    )


def render_url_checker() -> None:
    """Render the URL Checker Streamlit page."""
    st.markdown("## URL Checker")
    st.caption("Inspect any website link safely before opening it. KAVAL never visits the link.")

    url_input = st.text_input(
        "Website link",
        placeholder="https://example.com/login",
    )

    if st.button("Check link", type="primary"):
        if not url_input.strip():
            st.warning("Please enter a website link to check.")
            return

        result = analyze_url(url_input, check_reputation=True)
        add_scan(
            scan_type="url",
            input_preview=make_safe_preview(result.normalized_url),
            risk_level=result.risk_level,
            score=result.score,
            reasons=result.reasons,
        )

        badge_cls = f"kaval-badge-{result.risk_level.lower()}"
        icon = {"Low": "✔", "Medium": "⚠", "High": "✖"}[result.risk_level]
        st.markdown(
            f'<div class="kaval-card">'
            f'<span class="kaval-badge {badge_cls}">{icon} {result.risk_level.upper()} RISK</span>'
            f' &nbsp; <strong>Score: {result.score} / 100</strong>'
            f'<p style="margin-top:12px;"><strong>Safe to open?</strong> {html.escape(result.recommendation)}</p>'
            f'</div>',
            unsafe_allow_html=True,
        )

        st.markdown("**Why this rating:**")
        for reason in result.reasons:
            st.markdown(f"- {reason}")

        st.markdown(
            f'<div class="kaval-code-url">{html.escape(result.normalized_url)}</div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            f'<p class="kaval-disclaimer">{DISCLAIMER_TEXT}</p>',
            unsafe_allow_html=True,
        )
