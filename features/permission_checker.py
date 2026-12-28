"""App Permission Checker: local knowledge base + optional Gemini reasoning."""

from __future__ import annotations

from typing import Any

import streamlit as st

from config import PERMISSION_NAMES, RISK_DISCLAIMER, VOICE_SYSTEM_PROMPT
from core.database import add_permission_check, add_scan_history
from core.gemini_client import generate_text, is_gemini_available
from core.privacy_guard import redact_preview, scan_sensitive_data
from core.risk_scoring import (
    clamp_score,
    render_risk_badge_html,
    render_score_bar_html,
    score_to_risk_level,
)

# Local permission knowledge dictionary
PERMISSION_KNOWLEDGE: dict[str, dict[str, str]] = {
    "Camera": {
        "allows": "Take photos, record video, and scan QR codes.",
        "normal_when": "Camera, video call, payment/QR scanner, or social apps.",
        "red_flag": "Unusual for calculators, flashlights, wallpapers, or simple offline games.",
        "action": "Restrict to 'While using the app' or deny if not needed.",
        "base_risk": "12",
    },
    "Microphone": {
        "allows": "Record audio and listen while the app is active (or allowed in background).",
        "normal_when": "Calling, voice notes, voice assistants, music/recorder apps.",
        "red_flag": "Unusual for flashlight, calculator, shopping, or wallpaper apps.",
        "action": "Restrict to 'While using the app' and deny for apps that do not need voice.",
        "base_risk": "18",
    },
    "Location": {
        "allows": "Read your approximate or precise GPS location.",
        "normal_when": "Maps, ride-hailing, food delivery, weather, and travel apps.",
        "red_flag": "Continuous background location is rarely needed for utilities or games.",
        "action": "Use 'Approximate' and 'While using the app' whenever possible.",
        "base_risk": "16",
    },
    "Contacts": {
        "allows": "Read phone numbers, emails, and names saved in your address book.",
        "normal_when": "Messaging, phone dialer, UPI payment, and email apps.",
        "red_flag": "A major red flag for flashlights, loan apps, wallpapers, or simple games.",
        "action": "Deny unless you actively want the app to find your friends or contacts.",
        "base_risk": "24",
    },
    "Storage": {
        "allows": "Access photos, videos, downloads, or documents stored on your device.",
        "normal_when": "Gallery, file manager, photo editor, document reader, and chat apps.",
        "red_flag": "Broad all-files access is risky for simple utility or game apps.",
        "action": "Grant access only to selected photos/files when supported.",
        "base_risk": "12",
    },
    "SMS": {
        "allows": "Read or receive text messages, including bank alerts and OTP codes.",
        "normal_when": "Default SMS app or strictly verified banking/messaging apps.",
        "red_flag": "High risk for almost all other apps (especially unknown loan or reward apps).",
        "action": "Deny unless the app is your trusted default SMS app.",
        "base_risk": "32",
    },
    "Notifications": {
        "allows": "Show pop-up alerts, reminders, and promotional messages.",
        "normal_when": "Chat, banking alerts, delivery tracking, calendar, and email apps.",
        "red_flag": "Spammy apps can send fake urgency notifications or ad clutter.",
        "action": "Keep enabled only for apps you genuinely want alerts from.",
        "base_risk": "5",
    },
}

# Simple category mismatch rules for common beginner examples
_LOW_NEED_APP_KEYWORDS = (
    "flashlight",
    "torch",
    "calculator",
    "wallpaper",
    "ringtone",
    "dice",
    "compass",
    "clock",
)
_HIGH_SENSITIVITY_FOR_SIMPLE = frozenset(
    {"Contacts", "Microphone", "SMS", "Location", "Camera"}
)


def assess_permissions(
    app_name: str, selected_permissions: list[str]
) -> dict[str, Any]:
    """Evaluate requested permissions for an app using local rules."""
    cleaned_app = (app_name or "").strip() or "Unnamed App"
    lower_app = cleaned_app.lower()
    is_simple_utility = any(k in lower_app for k in _LOW_NEED_APP_KEYWORDS)

    score = 0
    details: list[dict[str, str]] = []
    reasons: list[str] = []

    for perm in selected_permissions:
        info = PERMISSION_KNOWLEDGE.get(perm)
        if not info:
            continue
        perm_score = int(info["base_risk"])
        mismatch_note = ""
        if is_simple_utility and perm in _HIGH_SENSITIVITY_FOR_SIMPLE:
            perm_score += 22
            mismatch_note = f"Mismatch: A simple utility like '{cleaned_app}' usually does not need {perm}."
            reasons.append(mismatch_note)
        elif perm == "SMS":
            reasons.append("SMS permission can read sensitive alerts and OTP messages.")
        elif perm == "Contacts":
            reasons.append("Contacts access reveals your personal address book.")

        score += perm_score
        details.append(
            {
                "permission": perm,
                "allows": info["allows"],
                "normal_when": info["normal_when"],
                "red_flag": mismatch_note or info["red_flag"],
                "action": info["action"],
            }
        )

    final_score = clamp_score(score)
    risk_level = score_to_risk_level(final_score)
    if not reasons:
        if selected_permissions:
            reasons.append(
                "Review whether each selected permission is truly needed for the app's main purpose."
            )
        else:
            reasons.append("No permissions selected.")

    return {
        "app_name": cleaned_app,
        "permissions": selected_permissions,
        "score": final_score,
        "overall_risk": risk_level,
        "details": details,
        "reasons": reasons,
    }


def get_gemini_permission_note(app_name: str, permissions: list[str]) -> str | None:
    """Ask Gemini for brief app-specific permission reasoning if available."""
    if not is_gemini_available() or not permissions:
        return None
    prompt = (
        f"An app named '{app_name}' requests these permissions: {', '.join(permissions)}. "
        "Explain in 2 to 4 short sentences whether this seems normal or risky in general. "
        "Do not claim you can read the user's device."
    )
    text, err = generate_text(prompt, system_instruction=VOICE_SYSTEM_PROMPT)
    return text if text and not err else None


def render_permission_checker() -> None:
    """Render the Streamlit UI for the App Permission Checker page."""
    st.subheader("🔐 App Permission Checker")
    st.write(
        "Check what an app's requested permissions allow it to do. "
        "KAVAL AI explains general behavior only and never reads your device."
    )

    app_name = st.text_input(
        "App name", placeholder="e.g., Bright Flashlight, City Maps, ChatApp"
    )
    selected = st.multiselect(
        "Select permissions the app requests",
        list(PERMISSION_NAMES),
        default=[],
    )

    if st.button("Check permissions", type="primary", use_container_width=True):
        if not app_name.strip():
            st.warning("Please enter an app name.")
            return
        if not selected:
            st.warning("Please select at least one permission to check.")
            return

        privacy = scan_sensitive_data(app_name)
        if privacy.has_sensitive_data:
            st.error(privacy.warning_message)
            return

        result = assess_permissions(app_name, selected)
        ai_note = get_gemini_permission_note(app_name, selected)

        notes_text = "; ".join(result["reasons"])
        add_permission_check(
            app_name=result["app_name"],
            permissions=result["permissions"],
            overall_risk=result["overall_risk"],
            notes=notes_text,
        )
        add_scan_history(
            scan_type="permission",
            input_preview=redact_preview(
                f"{result['app_name']}: {', '.join(result['permissions'])}"
            ),
            risk_level=result["overall_risk"],
            score=result["score"],
            reasons=result["reasons"],
        )

        st.markdown(
            f'<div class="kaval-card">'
            f'{render_risk_badge_html(result["overall_risk"], result["score"])}'
            f'{render_score_bar_html(result["score"], result["overall_risk"])}'
            f'<p><strong>App:</strong> {result["app_name"]}</p>'
            f"</div>",
            unsafe_allow_html=True,
        )

        if ai_note:
            st.info(f"**AI Reasoning:** {ai_note}")

        for item in result["details"]:
            with st.expander(f"{item['permission']} — What to know", expanded=True):
                st.write(f"**What it allows:** {item['allows']}")
                st.write(f"**Normal when:** {item['normal_when']}")
                st.write(f"**Red flags:** {item['red_flag']}")
                st.write(f"**Suggested action:** {item['action']}")

        st.markdown(
            f'<div class="kaval-disclaimer">{RISK_DISCLAIMER}</div>',
            unsafe_allow_html=True,
        )
