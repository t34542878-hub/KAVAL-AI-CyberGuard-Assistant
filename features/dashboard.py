"""Security Dashboard: metrics, native charts, filterable history, reminders, and tips."""

from __future__ import annotations

import json
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from typing import Any

import streamlit as st

from config import SAFETY_TIPS_PATH
from core.database import get_scan_history, get_subscriptions
from core.risk_scoring import render_risk_badge_html
from features.autopay_protection import get_all_active_alerts


def load_daily_safety_tip(today: date | None = None) -> dict[str, str]:
    """Select a safety tip from data/safety_tips.json rotating by day of year."""
    default_tip = {
        "title": "Think before you click",
        "tip": "Pause before tapping links or sharing codes. Verify through official apps.",
    }
    try:
        tips = json.loads(SAFETY_TIPS_PATH.read_text(encoding="utf-8"))
        if isinstance(tips, list) and tips:
            ref = today or date.today()
            idx = ref.toordinal() % len(tips)
            chosen = tips[idx]
            if isinstance(chosen, dict) and "title" in chosen and "tip" in chosen:
                return {"title": str(chosen["title"]), "tip": str(chosen["tip"])}
    except (OSError, json.JSONDecodeError):
        pass
    return default_tip


def _compute_metrics(
    scans: list[dict[str, Any]], alerts: list[dict[str, str]]
) -> dict[str, int]:
    """Compute top-level dashboard metrics from scan history and subscription alerts."""
    week_ago = datetime.now(timezone.utc) - timedelta(days=7)
    high_risk = 0
    this_week = 0

    for scan in scans:
        if scan.get("risk_level") == "High":
            high_risk += 1
        created = str(scan.get("created_at", ""))
        try:
            dt = datetime.strptime(created, "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=timezone.utc
            )
            if dt >= week_ago:
                this_week += 1
        except ValueError:
            pass

    return {
        "total_scans": len(scans),
        "high_risk": high_risk,
        "this_week": this_week,
        "alerts": len(alerts),
    }


def _render_metric_card(label: str, value: int, accent: str = "#E6EDF7") -> None:
    """Render a styled metric card."""
    st.markdown(
        f'<div class="kaval-metric">'
        f'<div class="kaval-metric-label">{label}</div>'
        f'<div class="kaval-metric-value" style="color:{accent};">{value}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_dashboard() -> None:
    """Render the Streamlit UI for the Security Dashboard page."""
    st.subheader("🛡️ Security Dashboard")
    st.write(
        "Overview of your recent safety checks, risk trends, and upcoming AutoPay reminders."
    )

    all_scans = get_scan_history(limit=500)
    subs = get_subscriptions()
    alerts = get_all_active_alerts(subs)
    metrics = _compute_metrics(all_scans, alerts)

    # Metrics row (stacks cleanly on narrow screens)
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        _render_metric_card("Total Scans", metrics["total_scans"], "#22D3EE")
    with c2:
        _render_metric_card("High-Risk Found", metrics["high_risk"], "#EF4444")
    with c3:
        _render_metric_card("Scans This Week", metrics["this_week"], "#3B82F6")
    with c4:
        _render_metric_card("Active Sub Alerts", metrics["alerts"], "#F59E0B")

    # Daily safety tip
    tip = load_daily_safety_tip()
    st.markdown(
        f'<div class="kaval-card">'
        f'<span class="kaval-pill">💡 DAILY SAFETY TIP</span>'
        f'<h4 style="margin:8px 0 4px 0;">{tip["title"]}</h4>'
        f'<p style="margin:0; color:#94A3B8;">{tip["tip"]}</p>'
        f"</div>",
        unsafe_allow_html=True,
    )

    # Reminders
    if alerts:
        st.markdown("**Upcoming Subscription Reminders**")
        for alert in alerts:
            if alert["severity"] == "High":
                st.error(f"⏰ {alert['message']}")
            else:
                st.warning(f"📅 {alert['message']}")

    # Charts
    if all_scans:
        ch1, ch2 = st.columns(2)
        with ch1:
            st.markdown("**Risk-Level Distribution**")
            counts = Counter(s.get("risk_level", "Low") for s in all_scans)
            dist_data = {
                "Low": counts.get("Low", 0),
                "Medium": counts.get("Medium", 0),
                "High": counts.get("High", 0),
            }
            st.bar_chart(dist_data, color="#22D3EE")

        with ch2:
            st.markdown("**Scans Over Time**")
            by_date: Counter[str] = Counter()
            for scan in all_scans:
                day_str = str(scan.get("created_at", ""))[:10]
                if day_str:
                    by_date[day_str] += 1
            if by_date:
                ordered = dict(sorted(by_date.items()))
                st.line_chart(ordered, color="#3B82F6")
    else:
        st.info(
            "No scans yet. Run a check in **Scam Detector**, **URL Checker**, or **App Permissions** to see trends."
        )

    # Filterable Security History
    st.markdown("**Security History**")
    f1, f2 = st.columns(2)
    with f1:
        filter_type = st.selectbox(
            "Filter by type", ["All", "Message", "URL", "Permission"]
        )
    with f2:
        filter_risk = st.selectbox(
            "Filter by risk level", ["All", "Low", "Medium", "High"]
        )

    filtered = get_scan_history(
        scan_type=filter_type if filter_type != "All" else None,
        risk_level=filter_risk if filter_risk != "All" else None,
        limit=100,
    )

    if not filtered:
        st.caption("No scan records match the selected filters.")
    else:
        for row in filtered[:25]:
            badge = render_risk_badge_html(row["risk_level"], row["score"])
            st.markdown(
                f'<div class="kaval-card" style="padding:12px 16px; margin-bottom:10px;">'
                f'<div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px;">'
                f'<span>{badge} &nbsp; <span class="kaval-pill">{row["scan_type"].upper()}</span></span>'
                f'<span style="color:#94A3B8; font-size:0.82rem;">{row["created_at"]} UTC</span>'
                f"</div>"
                f'<div style="margin-top:8px; font-size:0.94rem;">{row["input_preview"]}</div>'
                f"</div>",
                unsafe_allow_html=True,
            )
