"""KAVAL AI – CyberGuard AI: Streamlit entry point and navigation shell."""

from __future__ import annotations

import base64

import streamlit as st

from config import (
    APP_NAME,
    APP_SUBTITLE,
    APP_TAGLINE,
    LOGO_PATH,
    STYLE_PATH,
    get_api_status,
)
from core.database import clear_all_data, get_setting, init_db, set_setting
from features.autopay_protection import render_autopay_protection
from features.dashboard import render_dashboard
from features.permission_checker import render_permission_checker
from features.scam_detector import render_scam_detector
from features.url_checker import render_url_checker
from features.voice_assistant import render_voice_assistant

st.set_page_config(
    page_title=f"{APP_NAME} – {APP_SUBTITLE}",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _load_theme_css() -> None:
    """Inject custom dark navy and cyan stylesheet from assets/style.css."""
    try:
        css = STYLE_PATH.read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    except OSError:
        pass


def _logo_data_uri() -> str:
    """Return base64 SVG data URI for inline rendering."""
    try:
        svg_bytes = LOGO_PATH.read_bytes()
        encoded = base64.b64encode(svg_bytes).decode("ascii")
        return f"data:image/svg+xml;base64,{encoded}"
    except OSError:
        return ""


def _render_header() -> None:
    """Display the KAVAL AI logo and tagline banner."""
    logo_uri = _logo_data_uri()
    logo_html = (
        f'<img src="{logo_uri}" alt="KAVAL AI Logo" width="48" height="48" />'
        if logo_uri
        else "🛡️"
    )
    st.markdown(
        f'<div class="kaval-header">'
        f"{logo_html}"
        f"<div>"
        f'<p class="kaval-header-title">{APP_NAME} — {APP_SUBTITLE}</p>'
        f'<p class="kaval-header-sub">{APP_TAGLINE}</p>'
        f"</div>"
        f"</div>",
        unsafe_allow_html=True,
    )


def _render_consent_gate() -> bool:
    """Enforce first-launch privacy notice before unlocking analysis features."""
    if get_setting("privacy_consent_accepted") == "true":
        return True

    st.markdown(
        '<div class="kaval-card">'
        "<h3>Welcome to KAVAL AI — Privacy Notice</h3>"
        "<p>Before using KAVAL AI, please review how your data is handled:</p>"
        "<ul>"
        "<li><strong>Manual input only:</strong> KAVAL AI never reads your SMS, emails, contacts, or device accounts.</li>"
        "<li><strong>No secrets collected:</strong> Never enter OTPs, UPI PINs, CVVs, card numbers, or passwords. "
        "Our Privacy Guard automatically blocks and redacts them.</li>"
        "<li><strong>Local storage:</strong> Redacted scan previews, reminders, and chat history stay in a local SQLite database "
        "on this machine and can be deleted anytime.</li>"
        "<li><strong>Honest guidance:</strong> All risk results are assessments, not guarantees of safety.</li>"
        "</ul>"
        "</div>",
        unsafe_allow_html=True,
    )

    c1, c2 = st.columns(2)
    with c1:
        if st.button(
            "I understand and accept", type="primary", use_container_width=True
        ):
            set_setting("privacy_consent_accepted", "true")
            st.rerun()
    with c2:
        if st.button("Decline", use_container_width=True):
            st.warning(
                "Analysis features remain locked until you accept the privacy notice."
            )
    return False


def _render_settings_page() -> None:
    """Render Settings, API status, and Privacy / Clear Data controls."""
    st.subheader("⚙️ Settings and Privacy")

    status = get_api_status()
    st.markdown("**Connected Service Status**")
    st.write(
        f"- Gemini AI: {'✅ Configured' if status['gemini'] else '⚠️ Not set (local fallback active)'}"
    )
    st.write(
        f"- Google Safe Browsing: {'✅ Configured' if status['safe_browsing'] else '⚠️ Not set (local heuristics active)'}"
    )
    st.write(
        f"- VirusTotal: {'✅ Configured' if status['virustotal'] else '⚠️ Not set (local heuristics active)'}"
    )

    st.divider()
    st.markdown("**Privacy Guard & Data Control**")
    st.write(
        "You can erase all saved scan history, chat messages, subscriptions, "
        "permission checks, and consent settings from the local SQLite database."
    )
    confirm_clear = st.checkbox(
        "Yes, I want to permanently delete all local KAVAL AI data."
    )
    if st.button("Clear all data", type="secondary"):
        if confirm_clear:
            clear_all_data()
            st.success("All local data and consent preferences have been cleared.")
            st.rerun()
        else:
            st.warning("Please check the confirmation box first.")


def main() -> None:
    """Initialize app resources and route sidebar navigation."""
    init_db()
    _load_theme_css()

    # Sidebar branding & navigation
    logo_uri = _logo_data_uri()
    if logo_uri:
        st.sidebar.markdown(
            f'<div style="display:flex; align-items:center; gap:10px; margin-bottom:12px;">'
            f'<img src="{logo_uri}" alt="KAVAL AI" width="36" height="36"/>'
            f'<div><strong style="font-size:1.1rem;">{APP_NAME}</strong><br/>'
            f'<span style="font-size:0.78rem; color:#22D3EE;">{APP_SUBTITLE}</span></div>'
            f"</div>",
            unsafe_allow_html=True,
        )

    page = st.sidebar.radio(
        "Navigate",
        [
            "Dashboard",
            "Voice Assistant",
            "Scam Detector",
            "URL Checker",
            "AutoPay Protection",
            "App Permissions",
            "Settings and Privacy",
        ],
    )

    api_status = get_api_status()
    if not api_status["gemini"]:
        st.sidebar.caption(
            "ℹ️ Offline/degraded mode: local rules active (add API keys in `.env`)."
        )

    _render_header()

    if not _render_consent_gate():
        return

    if page == "Dashboard":
        render_dashboard()
    elif page == "Voice Assistant":
        render_voice_assistant()
    elif page == "Scam Detector":
        render_scam_detector()
    elif page == "URL Checker":
        render_url_checker()
    elif page == "AutoPay Protection":
        render_autopay_protection()
    elif page == "App Permissions":
        render_permission_checker()
    elif page == "Settings and Privacy":
        _render_settings_page()


if __name__ == "__main__":
    main()
