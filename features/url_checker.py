"""URL Checker: local heuristic engine + optional Safe Browsing & VirusTotal APIs.

Never opens or fetches the submitted URL. Only analyzes the URL string and
reputation API responses.
"""

from __future__ import annotations

import base64
import difflib
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import requests
import streamlit as st

from config import (
    KNOWN_BRANDS,
    REQUEST_TIMEOUT_SECONDS,
    RISK_DISCLAIMER,
    SAFE_BROWSING_API_KEY,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    VIRUSTOTAL_API_KEY,
    setup_logging,
)
from core.database import add_scan_history
from core.privacy_guard import redact_preview, scan_sensitive_data
from core.risk_scoring import (
    clamp_score,
    render_risk_badge_html,
    render_score_bar_html,
    score_to_risk_level,
)

logger = setup_logging()

_LOOKALIKE_CHAR_PATTERN = re.compile(r"[^\x00-\x7F]")


def normalize_url(raw_url: str) -> str:
    """Trim whitespace and prepend http:// if no scheme is provided."""
    url = (raw_url or "").strip()
    if not url:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        return f"http://{url}"
    return url


def _is_ip_address(hostname: str) -> bool:
    """Return True when the hostname is a raw IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _check_brand_lookalike(hostname: str) -> str | None:
    """Detect domains that imitate known brands using substring or typo checks."""
    host = hostname.lower().removeprefix("www.")
    labels = [part for part in host.split(".") if part]
    if len(labels) < 2:
        return None
    registrable = labels[-2]
    full_without_tld = ".".join(labels[:-1])

    for brand in KNOWN_BRANDS:
        # Exact official brand domain (e.g. google.com or www.google.co.in)
        if registrable == brand and len(labels) <= 3:
            continue
        # Brand name stuffed into a hyphenated or subdomain lookalike
        if brand in full_without_tld and registrable != brand:
            return (
                f"Contains brand name '{brand}' inside an unexpected domain ({host})."
            )
        # Typo-squatting similarity (e.g. paypa1, g00gle, amaz0n)
        normalized = (
            registrable.replace("0", "o")
            .replace("1", "l")
            .replace("3", "e")
            .replace("5", "s")
        )
        ratio = difflib.SequenceMatcher(None, normalized, brand).ratio()
        if ratio >= 0.8 and registrable != brand and len(registrable) >= 4:
            return f"Domain '{registrable}' looks very similar to '{brand}' (possible typo-squat)."
    return None


def analyze_url_heuristics(raw_url: str) -> dict[str, Any]:
    """Run local URL safety heuristics without making any network requests."""
    normalized = normalize_url(raw_url)
    if not normalized:
        return {
            "url": "",
            "score": 0,
            "risk_level": "Low",
            "reasons": [],
            "recommendation": "",
        }

    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    had_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url.strip()))

    score = 0
    reasons: list[str] = []

    if parsed.scheme.lower() == "http" and had_scheme:
        score += 18
        reasons.append("Uses unencrypted HTTP instead of HTTPS.")
    elif not had_scheme:
        score += 8
        reasons.append(
            "No HTTPS scheme provided; verify the link starts with https://."
        )

    if _is_ip_address(hostname):
        score += 40
        reasons.append("Uses a raw IP address instead of a normal domain name.")

    if hostname in URL_SHORTENERS or any(
        hostname.endswith(f".{s}") for s in URL_SHORTENERS
    ):
        score += 30
        reasons.append("Uses a URL shortener that hides the true destination.")

    if "@" in raw_url:
        score += 45
        reasons.append("Contains '@', a common trick to disguise the real website.")

    hyphens = hostname.count("-")
    if hyphens >= 3:
        score += 18
        reasons.append(f"Excessive hyphens ({hyphens}) in the domain name.")

    subdomains = hostname.split(".")
    if len(subdomains) >= 5:
        score += 18
        reasons.append(
            "Unusually many subdomains, often used to hide phishing domains."
        )

    tld = subdomains[-1] if subdomains else ""
    if tld in SUSPICIOUS_TLDS:
        score += 30
        reasons.append(f"Uses a high-risk top-level domain (.{tld}).")

    if "xn--" in hostname or _LOOKALIKE_CHAR_PATTERN.search(hostname):
        score += 38
        reasons.append("Contains punycode or non-ASCII lookalike characters.")

    brand_warning = _check_brand_lookalike(hostname)
    if brand_warning:
        score += 42
        reasons.append(brand_warning)

    final_score = clamp_score(score)
    risk_level = score_to_risk_level(final_score)
    if not reasons:
        reasons.append("No common suspicious URL patterns detected locally.")

    return {
        "url": normalized,
        "hostname": hostname,
        "score": final_score,
        "risk_level": risk_level,
        "reasons": reasons,
        "recommendation": _recommendation_for_level(risk_level),
    }


def _recommendation_for_level(risk_level: str) -> str:
    """Return calm, action-oriented guidance for opening a URL."""
    if risk_level == "High":
        return (
            "Do not open this link. It shows strong signs of being unsafe or deceptive."
        )
    if risk_level == "Medium":
        return "Use caution. Only open this link if you directly trust the sender and verify the domain."
    return "Looks relatively low risk based on our checks, but always verify the website before entering personal details."


def check_google_safe_browsing(url: str) -> tuple[list[str], str | None]:
    """Query Google Safe Browsing API v4. Returns (threats, error_note)."""
    if not SAFE_BROWSING_API_KEY:
        return [], None
    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={SAFE_BROWSING_API_KEY}"
    )
    payload = {
        "client": {"clientId": "kaval-ai", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = requests.post(endpoint, json=payload, timeout=REQUEST_TIMEOUT_SECONDS)
        if resp.status_code == 429:
            return [], "Safe Browsing rate limit reached; showing local check."
        resp.raise_for_status()
        matches = resp.json().get("matches", [])
        threats = [
            f"Safe Browsing flagged: {m.get('threatType', 'THREAT')}" for m in matches
        ]
        return threats, None
    except requests.RequestException as exc:
        logger.warning("Safe Browsing lookup failed: %s", type(exc).__name__)
        return [], "Safe Browsing check unavailable right now."


def check_virustotal(url: str) -> tuple[list[str], str | None]:
    """Query VirusTotal v3 URL report. Returns (flags, error_note)."""
    if not VIRUSTOTAL_API_KEY:
        return [], None
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    try:
        resp = requests.get(endpoint, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
        if resp.status_code == 404:
            return [], "URL has no prior report in VirusTotal."
        if resp.status_code == 429:
            return [], "VirusTotal rate limit reached; showing local check."
        resp.raise_for_status()
        stats = (
            resp.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        flags: list[str] = []
        if malicious > 0:
            flags.append(
                f"VirusTotal: {malicious} security vendor(s) flagged this URL as malicious."
            )
        if suspicious > 0:
            flags.append(
                f"VirusTotal: {suspicious} vendor(s) marked this URL as suspicious."
            )
        return flags, None
    except requests.RequestException as exc:
        logger.warning("VirusTotal lookup failed: %s", type(exc).__name__)
        return [], "VirusTotal check unavailable right now."


def analyze_url(raw_url: str, use_apis: bool = True) -> dict[str, Any]:
    """Run local URL heuristics and optional reputation APIs."""
    result = analyze_url_heuristics(raw_url)
    notes: list[str] = []
    if not result["url"]:
        return result

    if use_apis:
        gsb_flags, gsb_note = check_google_safe_browsing(result["url"])
        vt_flags, vt_note = check_virustotal(result["url"])
        if gsb_note:
            notes.append(gsb_note)
        if vt_note:
            notes.append(vt_note)

        api_flags = gsb_flags + vt_flags
        if api_flags:
            result["score"] = clamp_score(max(result["score"] + 45, 75))
            result["reasons"] = api_flags + [
                r for r in result["reasons"] if "No common suspicious" not in r
            ]
            result["risk_level"] = score_to_risk_level(result["score"])
            result["recommendation"] = _recommendation_for_level(result["risk_level"])

    result["api_notes"] = notes
    return result


def render_url_checker() -> None:
    """Render the Streamlit UI for the URL Checker page."""
    st.subheader("🔗 URL Checker")
    st.write(
        "Paste a suspicious link below. KAVAL AI inspects the link text and reputation "
        "data without ever opening or visiting the website."
    )

    if not SAFE_BROWSING_API_KEY and not VIRUSTOTAL_API_KEY:
        st.info(
            "Running in **local heuristic mode** (no Safe Browsing or VirusTotal API key set). "
            "Common phishing tricks are still checked automatically."
        )

    raw_url = st.text_input(
        "Enter URL to inspect",
        placeholder="e.g., https://paypal-secure-login.xyz or http://192.168.1.5/login",
    )

    if st.button("Check link", type="primary", use_container_width=True):
        if not raw_url.strip():
            st.warning("Please enter a URL to check.")
            return

        privacy = scan_sensitive_data(raw_url)
        if privacy.has_sensitive_data:
            st.error(privacy.warning_message)
            st.caption(f"Redacted input: `{privacy.redacted_text}`")
            return

        with st.spinner("Analyzing link safely..."):
            result = analyze_url(raw_url, use_apis=True)

        add_scan_history(
            scan_type="url",
            input_preview=redact_preview(result["url"]),
            risk_level=result["risk_level"],
            score=result["score"],
            reasons=result["reasons"],
        )

        st.markdown(
            f'<div class="kaval-card">'
            f'{render_risk_badge_html(result["risk_level"], result["score"])}'
            f'{render_score_bar_html(result["score"], result["risk_level"])}'
            f'<div class="kaval-code-url">{result["url"]}</div>'
            f'<p style="margin-top:12px;"><strong>Safe to open?</strong> {result["recommendation"]}</p>'
            f"</div>",
            unsafe_allow_html=True,
        )

        st.markdown("**Findings**")
        for reason in result["reasons"]:
            st.write(f"- {reason}")

        for note in result.get("api_notes", []):
            st.caption(f"ℹ️ {note}")

        st.markdown(
            f'<div class="kaval-disclaimer">{RISK_DISCLAIMER}</div>',
            unsafe_allow_html=True,
        )
