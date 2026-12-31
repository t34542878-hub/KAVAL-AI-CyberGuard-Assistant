"""KAVAL AI - CyberGuard AI Streamlit entry point."""

from __future__ import annotations

import streamlit as st

from config import (
    APP_NAME,
    APP_SUBTITLE,
    ASSETS_DIR,
    GEMINI_API_KEY,
    SAFE_BROWSING_API_KEY,
    TAGLINE,
    VIRUSTOTAL_API_KEY,
    is_degraded_mode,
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

init_db()

css_path = ASSETS_DIR / "style.css"
if css_path.exists():
    st.markdown(f"<style>{css_path.read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


def _render_privacy_gate() -> None:
    """Show the first-launch privacy notice until accepted."""
    col_l, col_c, col_r = st.columns([1, 2, 1])
    with col_c:
        logo_path = ASSETS_DIR / "kaval_logo.svg"
        if logo_path.exists():
            st.markdown(
                f'<div style="text-align:center;">{logo_path.read_text(encoding="utf-8")}</div>',
                unsafe_allow_html=True,
            )
        st.markdown(
            f"<h1 style='text-align:center;'>{APP_NAME}</h1>"
            f"<p style='text-align:center;color:#94A3B8;'>{TAGLINE}</p>",
            unsafe_allow_html=True,
        )
        st.markdown("### Welcome to KAVAL AI")
        st.markdown(
            '<div class="kaval-card">🔒 We never ask for OTP, UPI PIN, CVV, or passwords.</div>'
            '<div class="kaval-card">🙈 KAVAL never reads your SMS, email, or accounts. You paste or type what you want checked.</div>'
            '<div class="kaval-card">🧠 Text you analyze may be sent to the AI service. You will see a preview first.</div>',
            unsafe_allow_html=True,
        )
        b1, b2 = st.columns(2)
        with b1:
            if st.button("I understand and accept", type="primary", use_container_width=True):
                set_setting("privacy_consent", "accepted")
                st.rerun()
        with b2:
            if st.button("Not now", use_container_width=True):
                st.info("Analysis features stay locked until you accept the privacy notice.")


def _render_settings(language: str) -> None:
    """Render Settings and Privacy page."""
    st.markdown("## Settings and Privacy")
    st.caption("Manage language, connected services, and your local data.")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("### Language preference")
        new_lang = st.radio(
            "Default language",
            ["English", "Tamil"],
            index=0 if language == "English" else 1,
            horizontal=True,
        )
        if new_lang != language:
            set_setting("language", new_lang)
            st.success(f"Language set to {new_lang}.")
            st.rerun()

        st.markdown("### Service connections")
        st.write(f"- Google Gemini AI: **{'Connected' if GEMINI_API_KEY else 'Not set up'}**")
        st.write(f"- Google Safe Browsing: **{'Connected' if SAFE_BROWSING_API_KEY else 'Not set up'}**")
        st.write(f"- VirusTotal: **{'Connected' if VIRUSTOTAL_API_KEY else 'Not set up'}**")

    with c2:
        st.markdown("### Privacy consent")
        st.success("Accepted. Sensitive OTPs, PINs, CVVs, and card numbers are redacted locally.")
        if st.button("Review privacy notice"):
            set_setting("privacy_consent", "pending")
            st.rerun()

        st.markdown("### Danger zone")
        st.caption("Permanently remove all saved scan history, chat messages, and subscription reminders.")
        confirm_text = st.text_input("Type DELETE to confirm", placeholder="DELETE")
        if st.button("Clear all data"):
            if confirm_text.strip() == "DELETE":
                clear_all_data()
                st.success("All local data has been cleared.")
                st.rerun()
            else:
                st.warning("Please type DELETE exactly to confirm.")


def main() -> None:
    """Main application router."""
    if get_setting("privacy_consent", "pending") != "accepted":
        _render_privacy_gate()
        return

    language = get_setting("language", "English")

    with st.sidebar:
        logo_path = ASSETS_DIR / "kaval_logo.svg"
        if logo_path.exists():
            st.markdown(logo_path.read_text(encoding="utf-8"), unsafe_allow_html=True)
        st.markdown(f"### {APP_NAME}")
        st.caption(APP_SUBTITLE)

        if is_degraded_mode():
            st.markdown(
                '<span class="kaval-status-pill kaval-status-degraded">⚠ Degraded mode (local rules)</span>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<span class="kaval-status-pill kaval-status-protected">🛡️ Protected mode</span>',
                unsafe_allow_html=True,
            )

        page = st.radio(
            "Navigation",
            [
                "Dashboard",
                "Voice Assistant",
                "Scam Detector",
                "URL Checker",
                "AutoPay Protection",
                "App Permissions",
                "Settings and Privacy",
            ],
            label_visibility="collapsed",
        )
        st.markdown("---")
        st.caption(f"Language: {language} | Advisory security checks")

    if page == "Dashboard":
        render_dashboard(language=language)
    elif page == "Voice Assistant":
        render_voice_assistant(default_language=language)
    elif page == "Scam Detector":
        render_scam_detector()
    elif page == "URL Checker":
        render_url_checker()
    elif page == "AutoPay Protection":
        render_autopay_protection()
    elif page == "App Permissions":
        render_permission_checker()
    elif page == "Settings and Privacy":
        _render_settings(language=language)


if __name__ == "__main__":
    main()
