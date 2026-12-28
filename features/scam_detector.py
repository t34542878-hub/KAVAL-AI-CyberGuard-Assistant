"""Scam Detector: local rule engine + optional Gemini structured JSON analysis."""

from __future__ import annotations

import re
from typing import Any

import streamlit as st

from config import RISK_DISCLAIMER, VOICE_SYSTEM_PROMPT
from core.database import add_scan_history
from core.gemini_client import generate_json, is_gemini_available
from core.privacy_guard import redact_preview, scan_sensitive_data
from core.risk_scoring import (
    clamp_score,
    combine_scores,
    render_risk_badge_html,
    render_score_bar_html,
    score_to_risk_level,
)
from features.url_checker import analyze_url_heuristics

_URL_EXTRACT_RE = re.compile(
    r"(https?://[^\s<>'\"]+|www\.[^\s<>'\"]+|\b[a-zA-Z0-9-]+\.(?:xyz|top|tk|zip|click|link|bit\.ly|com|in|net|org)/[^\s<>'\"]*)",
    re.IGNORECASE,
)

_URGENCY_PATTERNS = (
    r"\bimmediately\b",
    r"\burgent(ly)?\b",
    r"\bwithin\s+\d+\s*(?:hrs?|hours?|mins?|minutes?|days?)\b",
    r"\baccount\s+(?:will\s+be\s+|has\s+been\s+)?(?:blocked|suspended|deactivated|frozen)\b",
    r"\blast\s+(?:chance|warning|notice)\b",
    r"\bact\s+now\b",
    r"\bexpires?\s+(?:today|tonight|soon)\b",
)

_REWARD_PATTERNS = (
    r"\byou\s+(?:have\s+)?won\b",
    r"\blottery\b",
    r"\bcashback\b",
    r"\brefund\s+pending\b",
    r"\bclaim\s+(?:your\s+)?(?:prize|reward|gift|bonus)\b",
    r"\bcongratulations\b",
    r"\bfree\s+(?:gift|voucher|money|iphone)\b",
)

_SECRET_REQUEST_PATTERNS = (
    r"\bshare\s+(?:your\s+)?(?:otp|pin|cvv|password)\b",
    r"\benter\s+(?:your\s+)?(?:otp|upi\s*pin|cvv|password|card)\b",
    r"\bkyc\s+(?:re-?verif|update|expired|pending)\b",
    r"\bverify\s+(?:your\s+)?(?:account|identity|pan|aadhaar)\b",
    r"\b(?:otp|upi\s*pin|cvv|password)\b",
)

_IMPERSONATION_PATTERNS = (
    r"\b(?:sbi|hdfc|icici|axis|kotak|rbi|bank\s+manager|income\s+tax|customs)\b",
    r"\b(?:india\s*post|dhl|fedex|courier|parcel\s+held)\b",
    r"\b(?:amazon|flipkart|netflix|whatsapp|google)\s+(?:support|security|team)\b",
)

_MIXED_SCRIPT_RE = re.compile(
    r"[a-zA-Z]+[\u0400-\u04FF\u0370-\u03FF]+|[\u0400-\u04FF\u0370-\u03FF]+[a-zA-Z]+"
)


def _count_hits(patterns: tuple[str, ...], text: str) -> bool:
    """Return True if any regex in patterns matches text."""
    return any(re.search(pat, text, re.IGNORECASE) for pat in patterns)


def analyze_message_rules(
    message: str,
    source_type: str = "SMS",
    sender: str = "",
) -> dict[str, Any]:
    """Run local scam detection rules on a message without any API calls."""
    text = (message or "").strip()
    if not text:
        return {
            "score": 0,
            "risk_level": "Low",
            "red_flags": [],
            "explanation": "Enter a message to analyze.",
            "recommended_action": "Paste the full message text (without any personal OTP or PIN).",
        }

    score = 0
    red_flags: list[str] = []

    if _count_hits(_URGENCY_PATTERNS, text):
        score += 28
        red_flags.append("Creates urgency or threatens account suspension.")

    if _count_hits(_REWARD_PATTERNS, text):
        score += 28
        red_flags.append("Uses unexpected prize, cashback, or refund bait.")

    if _count_hits(_SECRET_REQUEST_PATTERNS, text):
        score += 45
        red_flags.append(
            "Mentions or asks for OTP, PIN, CVV, password, or KYC verification."
        )

    if _count_hits(_IMPERSONATION_PATTERNS, text):
        score += 18
        red_flags.append(
            "References a bank, government office, delivery service, or major brand."
        )

    if _MIXED_SCRIPT_RE.search(text):
        score += 22
        red_flags.append(
            "Uses mixed-script characters (a common trick to bypass spam filters)."
        )

    if text.count("!") >= 3 or (
        len(text) > 20 and sum(1 for c in text if c.isupper()) / len(text) > 0.55
    ):
        score += 12
        red_flags.append(
            "Excessive punctuation or ALL-CAPS wording often seen in scam messages."
        )

    # Check any embedded URLs using the local URL heuristic engine
    urls_found = _URL_EXTRACT_RE.findall(text)
    max_url_score = 0
    for url in urls_found[:3]:
        url_res = analyze_url_heuristics(url)
        if url_res["score"] >= 35:
            max_url_score = max(max_url_score, url_res["score"])
            red_flags.append(
                f"Contains suspicious link ({url_res['hostname']}): {url_res['reasons'][0]}"
            )
    if max_url_score:
        score += min(45, max_url_score // 2 + 15)

    final_score = clamp_score(score)
    risk_level = score_to_risk_level(final_score)

    if risk_level == "High":
        explanation = (
            f"This {source_type} message shows strong scam indicators. "
            "Attackers often combine urgency with OTP/KYC requests or fake links."
        )
        action = "Do not reply, click any link, or share codes. Verify through the official app or website."
    elif risk_level == "Medium":
        explanation = f"This {source_type} message contains a few caution signs worth double-checking."
        action = "Pause and verify the sender independently before taking any action."
    else:
        explanation = f"No strong scam signals were found in this {source_type} message by our local rules."
        action = (
            "Stay cautious with unexpected requests even when a message looks normal."
        )

    return {
        "score": final_score,
        "risk_level": risk_level,
        "red_flags": red_flags or ["No obvious scam indicators detected locally."],
        "explanation": explanation,
        "recommended_action": action,
        "sender": sender.strip(),
        "source_type": source_type,
        "urls_found": urls_found,
    }


def analyze_message(
    message: str,
    source_type: str = "SMS",
    sender: str = "",
    use_gemini: bool = True,
) -> dict[str, Any]:
    """Combine local rule engine with optional Gemini structured analysis."""
    local_res = analyze_message_rules(message, source_type=source_type, sender=sender)
    if not use_gemini or not is_gemini_available():
        local_res["engine"] = "Local rules"
        return local_res

    prompt = (
        f"Analyze this {source_type} message for phishing or scam risk.\n"
        f"Sender (optional): {sender or 'Not provided'}\n"
        f"Message:\n{message}\n\n"
        "Return JSON with exact keys:\n"
        "- risk_level: one of 'Low', 'Medium', 'High'\n"
        "- score: integer 0 to 100\n"
        "- red_flags: list of short plain-language strings\n"
        "- explanation: 1 to 2 simple sentences\n"
        "- recommended_action: 1 short, calm action sentence"
    )
    ai_data, _err = generate_json(
        prompt,
        system_instruction=VOICE_SYSTEM_PROMPT,
        required_keys=(
            "risk_level",
            "score",
            "red_flags",
            "explanation",
            "recommended_action",
        ),
    )
    if not ai_data:
        local_res["engine"] = "Local rules (AI fallback)"
        return local_res

    try:
        ai_score = clamp_score(float(ai_data["score"]))
    except (TypeError, ValueError):
        local_res["engine"] = "Local rules (AI fallback)"
        return local_res

    final_score, final_level = combine_scores(local_res["score"], ai_score)
    combined_flags = list(local_res["red_flags"])
    if isinstance(ai_data.get("red_flags"), list):
        for flag in ai_data["red_flags"]:
            text_flag = str(flag).strip()
            if text_flag and text_flag not in combined_flags:
                if "No obvious scam indicators" in combined_flags[0]:
                    combined_flags = []
                combined_flags.append(text_flag)

    return {
        "score": final_score,
        "risk_level": final_level,
        "red_flags": combined_flags or ["No obvious scam indicators detected."],
        "explanation": str(ai_data["explanation"]).strip() or local_res["explanation"],
        "recommended_action": str(ai_data["recommended_action"]).strip()
        or local_res["recommended_action"],
        "engine": "Local rules + Gemini AI",
        "source_type": source_type,
        "sender": sender.strip(),
        "urls_found": local_res["urls_found"],
    }


def render_scam_detector() -> None:
    """Render the Streamlit UI for the Scam Detector page."""
    st.subheader("📩 Scam Detector")
    st.write(
        "Paste an SMS, WhatsApp, or email message to check for urgency traps, "
        "fake rewards, impersonation, OTP requests, and suspicious links."
    )

    if not is_gemini_available():
        st.info(
            "Running in **local rule engine mode** (Gemini API key not configured)."
        )

    col1, col2 = st.columns(2)
    with col1:
        source_type = st.selectbox("Message source", ["SMS", "WhatsApp", "Email"])
    with col2:
        sender = st.text_input(
            "Sender name or number (optional)",
            placeholder="e.g., VK-HDFCBK or unknown number",
        )

    message = st.text_area(
        "Paste the message text",
        height=140,
        placeholder="Example: Your account will be blocked in 24 hrs. Share OTP to verify.",
    )

    confirm_send = st.checkbox(
        "I confirm this message does not contain my real OTP, PIN, CVV, card number, or password, "
        "and I agree to analyze it (AI mode sends only redacted text to Gemini).",
        value=True,
    )

    if st.button("Check message", type="primary", use_container_width=True):
        if not message.strip():
            st.warning("Please paste a message to analyze.")
            return
        if not confirm_send:
            st.warning("Please confirm permission before analyzing the message.")
            return

        privacy = scan_sensitive_data(message)
        if privacy.has_sensitive_data:
            st.error(privacy.warning_message)
            st.caption(f"Redacted version: `{privacy.redacted_text}`")
            return

        with st.spinner("Checking message for scam signals..."):
            result = analyze_message(
                message, source_type=source_type, sender=sender, use_gemini=True
            )

        add_scan_history(
            scan_type="message",
            input_preview=redact_preview(message),
            risk_level=result["risk_level"],
            score=result["score"],
            reasons=result["red_flags"],
        )

        st.markdown(
            f'<div class="kaval-card">'
            f'{render_risk_badge_html(result["risk_level"], result["score"])}'
            f' &nbsp; <span class="kaval-pill">{result["engine"]}</span>'
            f'{render_score_bar_html(result["score"], result["risk_level"])}'
            f'<p><strong>Explanation:</strong> {result["explanation"]}</p>'
            f'<p><strong>Recommended action:</strong> {result["recommended_action"]}</p>'
            f"</div>",
            unsafe_allow_html=True,
        )

        st.markdown("**Red flags & observations**")
        for flag in result["red_flags"]:
            st.write(f"- {flag}")

        st.markdown(
            f'<div class="kaval-disclaimer">{RISK_DISCLAIMER}</div>',
            unsafe_allow_html=True,
        )
