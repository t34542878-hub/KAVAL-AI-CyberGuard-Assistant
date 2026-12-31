"""AutoPay and subscription reminder manager."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

import streamlit as st

from config import RENEWAL_ALERT_DAYS, TRIAL_ALERT_DAYS, is_degraded_mode
from core.database import add_subscription, delete_subscription, get_subscriptions
from core.gemini_client import generate_text
from core.privacy_guard import scan_and_redact


def calculate_yearly_cost(price: float, billing_cycle: str) -> float:
    """Calculate annualized subscription cost."""
    cycle = billing_cycle.strip().lower()
    if cycle == "weekly":
        return round(price * 52, 2)
    if cycle == "monthly":
        return round(price * 12, 2)
    return round(price, 2)


def get_subscription_alerts(
    sub: dict[str, Any],
    today: date | None = None,
) -> list[str]:
    """Return alert strings for trials ending within 3 days or renewals within 7 days."""
    ref_date = today or date.today()
    alerts: list[str] = []

    trial_raw = sub.get("trial_end_date")
    if trial_raw:
        try:
            trial_dt = datetime.strptime(trial_raw, "%Y-%m-%d").date()
            days_left = (trial_dt - ref_date).days
            if 0 <= days_left <= TRIAL_ALERT_DAYS:
                alerts.append(f"Trial ends in {days_left} day(s)")
        except ValueError:
            pass

    renewal_raw = sub.get("renewal_date")
    if renewal_raw:
        try:
            ren_dt = datetime.strptime(renewal_raw, "%Y-%m-%d").date()
            days_left = (ren_dt - ref_date).days
            if 0 <= days_left <= RENEWAL_ALERT_DAYS:
                alerts.append(f"Renews in {days_left} day(s)")
        except ValueError:
            pass

    return alerts


def render_autopay_protection() -> None:
    """Render the AutoPay Protection Streamlit page."""
    st.markdown("## AutoPay Protection")
    st.caption("Track free trials and recurring mandates before they charge.")

    subs = get_subscriptions()
    yearly_totals: dict[str, float] = {}
    for s in subs:
        curr = s.get("currency", "INR")
        yearly_totals[curr] = yearly_totals.get(curr, 0.0) + calculate_yearly_cost(
            float(s["price"]), s["billing_cycle"]
        )

    col_left, col_right = st.columns([1.2, 1])

    with col_left:
        total_str = (
            ", ".join(f"{curr} {amt:,.2f}" for curr, amt in yearly_totals.items())
            if yearly_totals
            else "INR 0.00"
        )
        st.markdown(
            f'<div class="kaval-card">'
            f'<div style="color:#94A3B8;font-size:13px;">Estimated yearly total</div>'
            f'<div style="font-size:28px;font-weight:700;color:#22D3EE;">{total_str}</div>'
            f'<div style="color:#94A3B8;font-size:13px;">Across {len(subs)} active subscription(s)</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

        st.markdown("### Your subscriptions")
        if not subs:
            st.info("No subscriptions tracked yet. Add one using the form.")
        for s in subs:
            alerts = get_subscription_alerts(s)
            alert_html = " ".join(
                f'<span class="kaval-badge kaval-badge-high">{a}</span>'
                for a in alerts
            )
            yearly = calculate_yearly_cost(float(s["price"]), s["billing_cycle"])
            st.markdown(
                f'<div class="kaval-card">'
                f'<strong>{s["service_name"]}</strong> {alert_html}<br/>'
                f'<span style="color:#22D3EE;font-weight:600;">{s["currency"]} {yearly:,.2f} / yr</span><br/>'
                f'<span style="color:#94A3B8;font-size:13px;">'
                f'{s["currency"]} {s["price"]} {s["billing_cycle"]} · {s.get("payment_method", "UPI")} · Renews {s["renewal_date"]}'
                f'</span></div>',
                unsafe_allow_html=True,
            )
            if st.button(f"Remove {s['service_name']}", key=f"del_sub_{s['id']}"):
                delete_subscription(int(s["id"]))
                st.rerun()

    with col_right:
        st.markdown(
            '<div class="kaval-tip-card">'
            '<strong>How to cancel AutoPay</strong><br/>'
            'Open the app\'s subscription settings or your UPI app\'s AutoPay mandate list at least 24 hours before renewal. '
            'KAVAL does not cancel subscriptions directly.'
            '</div>',
            unsafe_allow_html=True,
        )

        with st.form("add_sub_form"):
            st.markdown("### Add reminder")
            service_name = st.text_input("Service name", max_chars=80, placeholder="e.g., CloudVault Pro")
            price = st.number_input("Price", min_value=0.0, step=10.0, value=199.0)
            currency = st.selectbox("Currency", ["INR", "USD", "EUR"])
            billing_cycle = st.selectbox("Billing cycle", ["Monthly", "Yearly", "Weekly"])
            payment_method = st.selectbox("Payment method type (no card numbers)", ["UPI", "Card", "Net banking", "Wallet"])
            has_trial = st.checkbox("Has free trial")
            trial_end = st.date_input("Trial end date", value=date.today()) if has_trial else None
            renewal_date = st.date_input("Next renewal date", value=date.today())
            submitted = st.form_submit_button("Save reminder", type="primary")

            if submitted:
                if not service_name.strip():
                    st.warning("Please enter a service name.")
                else:
                    add_subscription(
                        service_name=service_name,
                        price=price,
                        currency=currency,
                        billing_cycle=billing_cycle,
                        trial_end_date=trial_end.isoformat() if trial_end else None,
                        renewal_date=renewal_date.isoformat(),
                        payment_method=payment_method,
                    )
                    st.success("Subscription reminder saved.")
                    st.rerun()

    with st.expander("Explain billing terms from an email (optional)"):
        billing_text = st.text_area("Paste billing or trial terms", height=100)
        if st.button("Explain terms"):
            if not billing_text.strip():
                st.warning("Paste some billing text first.")
            else:
                privacy = scan_and_redact(billing_text)
                if privacy.has_sensitive_data:
                    st.warning("Sensitive numbers were redacted before analysis.")
                if is_degraded_mode():
                    st.info("AI key not set. Check for words like 'auto-renew', 'trial ends', and 'cancellation window' in the text.")
                else:
                    reply = generate_text(
                        f"Explain these subscription billing terms in simple, short bullet points:\n{privacy.redacted_text}",
                        fallback_text="Review the renewal date, price after trial, and cancellation steps.",
                    )
                    st.write(reply)
