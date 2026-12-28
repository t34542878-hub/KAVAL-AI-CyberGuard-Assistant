"""AutoPay Protection: subscription tracker, yearly cost calculator, and trial alerts."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

import streamlit as st

from config import (
    BILLING_CYCLE_MULTIPLIERS,
    RENEWAL_ALERT_DAYS,
    SUPPORTED_CURRENCIES,
    TRIAL_ALERT_DAYS,
    VOICE_SYSTEM_PROMPT,
)
from core.database import add_subscription, delete_subscription, get_subscriptions
from core.gemini_client import generate_json, generate_text, is_gemini_available
from core.privacy_guard import scan_sensitive_data


def calculate_yearly_cost(price: float, billing_cycle: str) -> float:
    """Calculate annualized cost for a subscription price and billing cycle."""
    multiplier = BILLING_CYCLE_MULTIPLIERS.get(billing_cycle, 1.0)
    return round(max(0.0, float(price)) * multiplier, 2)


def _parse_iso_date(date_str: str | None) -> date | None:
    """Parse YYYY-MM-DD string into a date object, or None if invalid."""
    if not date_str:
        return None
    try:
        return datetime.strptime(date_str, "%Y-%m-%d").date()
    except ValueError:
        return None


def evaluate_subscription_alerts(
    subscription: dict[str, Any],
    today: date | None = None,
) -> list[dict[str, str]]:
    """Flag trials ending within 3 days and renewals within 7 days."""
    ref = today or date.today()
    alerts: list[dict[str, str]] = []

    trial_dt = _parse_iso_date(subscription.get("trial_end_date"))
    if trial_dt is not None:
        days_left = (trial_dt - ref).days
        if 0 <= days_left <= TRIAL_ALERT_DAYS:
            alerts.append(
                {
                    "type": "trial",
                    "severity": "High",
                    "days_left": str(days_left),
                    "message": (
                        f"Free trial for {subscription['service_name']} ends in "
                        f"{days_left} day(s) ({trial_dt.isoformat()})."
                    ),
                }
            )

    renewal_dt = _parse_iso_date(subscription.get("renewal_date"))
    if renewal_dt is not None:
        days_left = (renewal_dt - ref).days
        if 0 <= days_left <= RENEWAL_ALERT_DAYS:
            alerts.append(
                {
                    "type": "renewal",
                    "severity": "Medium",
                    "days_left": str(days_left),
                    "message": (
                        f"Renewal for {subscription['service_name']} is due in "
                        f"{days_left} day(s) ({renewal_dt.isoformat()})."
                    ),
                }
            )
    return alerts


def get_all_active_alerts(
    subscriptions: list[dict[str, Any]],
    today: date | None = None,
) -> list[dict[str, str]]:
    """Collect alerts across all saved subscriptions."""
    all_alerts: list[dict[str, str]] = []
    for sub in subscriptions:
        all_alerts.extend(evaluate_subscription_alerts(sub, today=today))
    return all_alerts


def explain_billing_terms(text: str) -> str:
    """Explain pasted billing terms in plain language (Gemini or local summary)."""
    if is_gemini_available():
        prompt = (
            "Explain these subscription/billing terms in very simple, calm language. "
            "Highlight hidden auto-renewal traps, trial deadlines, and general cancellation steps. "
            "Do not claim you can cancel anything.\n\n"
            f"Text:\n{text}"
        )
        reply, err = generate_text(prompt, system_instruction=VOICE_SYSTEM_PROMPT)
        if reply and not err:
            return reply

    # Local fallback summary when Gemini is unavailable
    lower = text.lower()
    points: list[str] = []
    if "trial" in lower:
        points.append(
            "Mentions a free trial — check the exact date it converts into a paid plan."
        )
    if "auto" in lower or "renew" in lower or "recurring" in lower:
        points.append(
            "Mentions automatic renewal — charges may continue until you cancel."
        )
    if "cancel" in lower:
        points.append(
            "Includes cancellation wording — look for how many days before renewal you must cancel."
        )
    if "refund" in lower:
        points.append(
            "Mentions refunds — verify whether partial refunds are allowed or marked non-refundable."
        )
    if not points:
        points.append(
            "No obvious trap phrases detected locally. Always review renewal frequency and total yearly cost."
        )
    points.append(
        "To cancel a subscription, check the app's Subscription Settings, your app store, or your UPI AutoPay mandates."
    )
    return "\n".join(f"- {p}" for p in points)


def extract_billing_fields(text: str) -> dict[str, Any] | None:
    """Optionally extract subscription fields from a billing email via Gemini."""
    if not is_gemini_available():
        return None
    prompt = (
        "Extract subscription billing fields from the text below into JSON with keys:\n"
        "service_name (string), price (number), currency (INR/USD/EUR/GBP), "
        "billing_cycle (Weekly/Monthly/Quarterly/Half-Yearly/Yearly), "
        "trial_end_date (YYYY-MM-DD or null), renewal_date (YYYY-MM-DD or null).\n\n"
        f"Text:\n{text}"
    )
    data, _err = generate_json(
        prompt, required_keys=("service_name", "price", "billing_cycle")
    )
    return data


def render_autopay_protection() -> None:
    """Render the Streamlit UI for AutoPay Protection."""
    st.subheader("💳 AutoPay Protection")
    st.write(
        "Track subscriptions, spot free-trial traps ending within 3 days, and calculate "
        "the true yearly cost. Do **not** enter card numbers, CVVs, or UPI PINs."
    )

    with st.form("add_subscription_form", clear_on_submit=True):
        st.markdown("**Add a Subscription**")
        c1, c2 = st.columns(2)
        with c1:
            service_name = st.text_input(
                "Service name", placeholder="e.g., StreamBox Plus"
            )
            price = st.number_input(
                "Price per cycle", min_value=0.0, value=199.0, step=10.0
            )
            currency = st.selectbox("Currency", list(SUPPORTED_CURRENCIES))
        with c2:
            billing_cycle = st.selectbox(
                "Billing cycle", list(BILLING_CYCLE_MULTIPLIERS.keys()), index=1
            )
            payment_method = st.selectbox(
                "Payment method type (no numbers)",
                [
                    "UPI AutoPay",
                    "Google Play / App Store",
                    "Debit/Credit Mandate",
                    "Net Banking",
                    "Other",
                ],
            )
            notes = st.text_input(
                "Notes (optional)", placeholder="e.g., Cancel if unused"
            )

        d1, d2 = st.columns(2)
        with d1:
            has_trial = st.checkbox("Has a free-trial end date?")
            trial_end = (
                st.date_input("Free-trial end date", value=date.today())
                if has_trial
                else None
            )
        with d2:
            has_renewal = st.checkbox("Has a next renewal date?")
            renewal_dt = (
                st.date_input("Next renewal date", value=date.today())
                if has_renewal
                else None
            )

        submitted = st.form_submit_button(
            "Save subscription", type="primary", use_container_width=True
        )
        if submitted:
            if not service_name.strip():
                st.warning("Please enter a service name.")
            else:
                privacy = scan_sensitive_data(f"{service_name} {notes}")
                if privacy.has_sensitive_data:
                    st.error(privacy.warning_message)
                else:
                    add_subscription(
                        service_name=service_name,
                        price=price,
                        currency=currency,
                        billing_cycle=billing_cycle,
                        trial_end_date=trial_end.isoformat() if trial_end else None,
                        renewal_date=renewal_dt.isoformat() if renewal_dt else None,
                        payment_method=payment_method,
                        notes=notes,
                    )
                    st.success(f"Saved **{service_name}** to your AutoPay tracker.")

    # Saved subscriptions and alerts
    subs = get_subscriptions()
    alerts = get_all_active_alerts(subs)
    if alerts:
        st.markdown("**Upcoming Alerts**")
        for alert in alerts:
            if alert["severity"] == "High":
                st.error(f"⏰ {alert['message']}")
            else:
                st.warning(f"📅 {alert['message']}")

    st.markdown("**Your Tracked Subscriptions**")
    if not subs:
        st.caption(
            "No subscriptions tracked yet. Add one above to calculate yearly cost and get alerts."
        )
    else:
        for sub in subs:
            yearly = calculate_yearly_cost(sub["price"], sub["billing_cycle"])
            with st.container():
                col_a, col_b, col_c = st.columns([3, 2, 1])
                with col_a:
                    st.markdown(f"**{sub['service_name']}** · {sub['billing_cycle']}")
                    meta = []
                    if sub.get("payment_method"):
                        meta.append(sub["payment_method"])
                    if sub.get("trial_end_date"):
                        meta.append(f"Trial ends: {sub['trial_end_date']}")
                    if sub.get("renewal_date"):
                        meta.append(f"Renews: {sub['renewal_date']}")
                    if meta:
                        st.caption(" | ".join(meta))
                with col_b:
                    st.markdown(f"{sub['currency']} {sub['price']:.2f} / cycle")
                    st.caption(f"Est. **{sub['currency']} {yearly:.2f} / year**")
                with col_c:
                    if st.button("Delete", key=f"del_sub_{sub['id']}"):
                        delete_subscription(sub["id"])
                        st.rerun()

    st.divider()
    st.markdown("**Billing Email / Terms Explainer**")
    billing_text = st.text_area(
        "Paste billing terms or renewal notice",
        height=110,
        placeholder="Example: Your 7-day free trial automatically converts to ₹999/year unless cancelled 24 hours before renewal.",
    )
    if st.button("Explain terms", use_container_width=True):
        if not billing_text.strip():
            st.warning("Please paste billing terms to explain.")
        else:
            privacy = scan_sensitive_data(billing_text)
            if privacy.has_sensitive_data:
                st.error(privacy.warning_message)
            else:
                with st.spinner("Simplifying billing terms..."):
                    explanation = explain_billing_terms(billing_text)
                st.markdown(
                    f'<div class="kaval-card">{explanation}</div>',
                    unsafe_allow_html=True,
                )
                extracted = extract_billing_fields(billing_text)
                if extracted:
                    st.caption(f"Extracted details preview: {extracted}")

    st.caption(
        "Cancellation guidance: KAVAL AI cannot cancel subscriptions for you. "
        "Always check the app's Subscription Settings, Google Play/App Store subscriptions, "
        "or your bank/UPI AutoPay mandate manager."
    )
