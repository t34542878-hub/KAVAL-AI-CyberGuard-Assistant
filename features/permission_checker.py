"""App permission explainer and mismatch detector."""

from __future__ import annotations

from dataclasses import dataclass

import streamlit as st

from config import DISCLAIMER_TEXT, is_degraded_mode
from core.database import add_permission_check, add_scan
from core.gemini_client import generate_text
from core.risk_scoring import score_to_risk_level

PERMISSION_KNOWLEDGE: dict[str, dict[str, str]] = {
    "Camera": {
        "allows": "Take photos, record video, and scan QR codes.",
        "normal": "Normal for camera, video call, or UPI QR scanner apps.",
        "red_flag": "Unusual for calculators, wallpapers, or basic file cleaners.",
    },
    "Microphone": {
        "allows": "Record audio from your device microphone.",
        "normal": "Normal for voice recorders, calling, or language learning apps.",
        "red_flag": "Unusual for flashlight, wallpaper, or shopping apps.",
    },
    "Location": {
        "allows": "Read your approximate or precise GPS location.",
        "normal": "Normal for maps, cab booking, weather, or food delivery apps.",
        "red_flag": "Unusual for basic utilities like flashlights or note-taking apps.",
    },
    "Contacts": {
        "allows": "Read your saved phone numbers and contact names.",
        "normal": "Normal for messaging, dialer, or UPI contact-pay apps.",
        "red_flag": "High privacy risk if requested by games, flashlights, or photo editors.",
    },
    "Storage": {
        "allows": "Read or save photos, downloads, and documents.",
        "normal": "Normal for gallery, document viewer, or messaging apps.",
        "red_flag": "Watch out if an app asks for full storage access without saving files.",
    },
    "SMS": {
        "allows": "Read or receive text messages, including bank alerts.",
        "normal": "Rarely needed; only default SMS apps or specific verification flows.",
        "red_flag": "High risk: malicious apps use SMS access to steal OTPs.",
    },
    "Notifications": {
        "allows": "Show alerts, reminders, and status updates.",
        "normal": "Normal for most apps, though you can turn it off to reduce clutter.",
        "red_flag": "Low risk, unless used for spammy ads.",
    },
}

_APP_EXPECTED_PERMISSIONS: dict[str, set[str]] = {
    "flashlight": {"Camera"},
    "calculator": set(),
    "upi": {"Camera", "Contacts", "Location", "Notifications"},
    "payment": {"Camera", "Contacts", "Location", "Notifications"},
    "shopping": {"Camera", "Location", "Notifications"},
    "maps": {"Location", "Notifications"},
    "messaging": {"Camera", "Microphone", "Contacts", "Storage", "Notifications"},
}


@dataclass
class PermissionAssessment:
    """Result of evaluating an app's requested permissions."""

    app_name: str
    overall_risk: str
    score: int
    items: list[dict[str, str]]
    notes: str


def evaluate_permissions(app_name: str, selected_permissions: list[str]) -> PermissionAssessment:
    """Evaluate requested permissions against app category expectations."""
    lowered = app_name.lower()
    expected: set[str] | None = None
    for keyword, perms in _APP_EXPECTED_PERMISSIONS.items():
        if keyword in lowered:
            expected = perms
            break

    score = 0
    items: list[dict[str, str]] = []
    for perm in selected_permissions:
        info = PERMISSION_KNOWLEDGE.get(perm, {})
        action = "Keep"
        if perm in {"SMS", "Contacts"} and (expected is None or perm not in expected):
            score += 40
            action = "Review"
        elif expected is not None and perm not in expected:
            score += 25
            action = "Review"
        elif perm in {"Location", "Camera", "Microphone"}:
            score += 10
            action = "Limit to while using"

        items.append(
            {
                "permission": perm,
                "allows": info.get("allows", ""),
                "normal": info.get("normal", ""),
                "red_flag": info.get("red_flag", ""),
                "action": action,
            }
        )

    score = min(100, score)
    overall_risk = score_to_risk_level(score)
    notes = (
        "This assessment describes general app behavior and has not inspected your device."
    )
    return PermissionAssessment(
        app_name=app_name,
        overall_risk=overall_risk,
        score=score,
        items=items,
        notes=notes,
    )


def render_permission_checker() -> None:
    """Render the App Permissions Streamlit page."""
    st.markdown("## App Permissions")
    st.caption("Check whether an app asks for more access than its purpose requires.")

    app_name = st.text_input("App name", placeholder="e.g., BrightTorch Flashlight")
    selected = st.multiselect(
        "Permissions requested by the app",
        list(PERMISSION_KNOWLEDGE.keys()),
    )

    if st.button("Check permissions", type="primary"):
        if not app_name.strip() or not selected:
            st.warning("Please enter an app name and select at least one permission.")
            return

        result = evaluate_permissions(app_name.strip(), selected)
        add_permission_check(
            app_name=result.app_name,
            permissions=selected,
            overall_risk=result.overall_risk,
            notes=result.notes,
        )
        add_scan(
            scan_type="permission",
            input_preview=f"{result.app_name} ({', '.join(selected)})",
            risk_level=result.overall_risk,
            score=result.score,
            reasons=[f"{i['permission']}: {i['action']}" for i in result.items],
        )

        badge_cls = f"kaval-badge-{result.overall_risk.lower()}"
        icon = {"Low": "✔", "Medium": "⚠", "High": "✖"}[result.overall_risk]
        st.markdown(
            f'<div class="kaval-card">'
            f'<span class="kaval-badge {badge_cls}">{icon} {result.overall_risk.upper()} RISK</span>'
            f' &nbsp; <strong>{result.app_name}</strong>'
            f'<p style="color:#94A3B8;margin-top:8px;">{result.notes}</p>'
            f'</div>',
            unsafe_allow_html=True,
        )

        for item in result.items:
            st.markdown(
                f'<div class="kaval-card">'
                f'<strong>{item["permission"]}</strong> — Suggested action: <code>{item["action"]}</code><br/>'
                f'<span style="color:#94A3B8;font-size:14px;">Allows: {item["allows"]}</span><br/>'
                f'<span style="color:#94A3B8;font-size:14px;">Watch out: {item["red_flag"]}</span>'
                f'</div>',
                unsafe_allow_html=True,
            )

        if not is_degraded_mode():
            ai_note = generate_text(
                f"In 2 short sentences, explain if the app '{result.app_name}' normally needs {', '.join(selected)}.",
                fallback_text="",
            )
            if ai_note:
                st.info(ai_note)

        st.markdown(f'<p class="kaval-disclaimer">{DISCLAIMER_TEXT}</p>', unsafe_allow_html=True)
