"""Security Dashboard with metrics, charts, reminders, and daily safety tips."""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone

import streamlit as st

from config import SAFETY_TIPS_PATH
from core.database import get_scans, get_subscriptions
from features.autopay_protection import get_subscription_alerts


def _load_daily_tip(language: str = "English") -> str:
    """Return a daily rotating safety tip from data/safety_tips.json."""
    try:
        tips = json.loads(SAFETY_TIPS_PATH.read_text(encoding="utf-8"))
        if not tips:
            return "Think before you click. Never share your OTP or UPI PIN."
        idx = date.today().toordinal() % len(tips)
        lang_key = "ta" if language == "Tamil" else "en"
        return tips[idx].get(lang_key, tips[idx].get("en", ""))
    except Exception:  # noqa: BLE001
        return "Banks and UPI apps never ask for your OTP or PIN to receive money."


def render_dashboard(language: str = "English") -> None:
    """Render the Security Dashboard Streamlit page."""
    st.markdown("## Security Dashboard")
    st.caption("Overview of your recent checks, upcoming renewals, and daily safety guidance.")

    scans = get_scans(limit=200)
    subs = get_subscriptions()

    total_scans = len(scans)
    high_risk = sum(1 for s in scans if s["risk_level"] == "High")

    week_ago = datetime.now(timezone.utc) - timedelta(days=7)
    scans_this_week = 0
    for s in scans:
        try:
            dt = datetime.fromisoformat(s["created_at"])
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt >= week_ago:
                scans_this_week += 1
        except ValueError:
            pass

    active_alerts = sum(1 for sub in subs if get_subscription_alerts(sub))

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total scans", total_scans)
    c2.metric("High-risk alerts", high_risk)
    c3.metric("Scans this week", scans_this_week)
    c4.metric("Subscription alerts", active_alerts)

    tip = _load_daily_tip(language)
    st.markdown(
        f'<div class="kaval-tip-card">'
        f'<strong>Daily safety tip</strong><br/>{tip}'
        f'</div>',
        unsafe_allow_html=True,
    )

    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        st.markdown("### Risk distribution")
        if scans:
            dist = {
                "Low": sum(1 for s in scans if s["risk_level"] == "Low"),
                "Medium": sum(1 for s in scans if s["risk_level"] == "Medium"),
                "High": sum(1 for s in scans if s["risk_level"] == "High"),
            }
            st.bar_chart(dist)
        else:
            st.info("Run a scam, URL, or permission check to see your risk distribution.")

    with chart_col2:
        st.markdown("### Upcoming reminders")
        reminders_shown = 0
        for sub in subs:
            alerts = get_subscription_alerts(sub)
            if alerts:
                reminders_shown += 1
                st.warning(f"**{sub['service_name']}** — {', '.join(alerts)} ({sub['currency']} {sub['price']})")
        if reminders_shown == 0:
            st.info("No urgent trial or renewal reminders in the next 7 days.")

    st.markdown("### Recent scan history")
    f1, f2 = st.columns(2)
    with f1:
        type_filter = st.selectbox("Filter by type", ["All", "message", "url", "permission"])
    with f2:
        risk_filter = st.selectbox("Filter by risk", ["All", "Low", "Medium", "High"])

    filtered = get_scans(scan_type=type_filter, risk_level=risk_filter, limit=50)
    if not filtered:
        st.info("No scan history matches this filter.")
    else:
        for item in filtered:
            badge_cls = f"kaval-badge-{item['risk_level'].lower()}"
            icon = {"Low": "✔", "Medium": "⚠", "High": "✖"}.get(item["risk_level"], "•")
            st.markdown(
                f'<div class="kaval-card">'
                f'<span class="kaval-badge {badge_cls}">{icon} {item["risk_level"].upper()}</span> '
                f'<strong>[{item["scan_type"].upper()}]</strong> '
                f'<span style="color:#94A3B8;font-size:13px;">{item["created_at"][:10]}</span><br/>'
                f'<span style="font-size:14px;">{item["input_preview"]}</span>'
                f'</div>',
                unsafe_allow_html=True,
            )
