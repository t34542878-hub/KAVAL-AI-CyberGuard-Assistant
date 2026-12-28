"""Seed sample data into data/kaval.db for classroom demos and screenshots."""

from __future__ import annotations

from datetime import date, timedelta

from core.database import (
    add_chat_message,
    add_permission_check,
    add_scan_history,
    add_subscription,
    init_db,
    set_setting,
)


def seed() -> None:
    """Populate SQLite tables with realistic, non-sensitive demo records."""
    init_db()
    set_setting("privacy_consent_accepted", "true")

    # Sample scans
    add_scan_history(
        scan_type="message",
        input_preview="URGENT: Your bank account will be blocked in 24 hrs. Verify KYC immediately.",
        risk_level="High",
        score=82,
        reasons=[
            "Creates urgency or threatens account suspension.",
            "Mentions or asks for OTP, PIN, CVV, password, or KYC verification.",
        ],
    )
    add_scan_history(
        scan_type="url",
        input_preview="https://paypal-secure-login.xyz",
        risk_level="High",
        score=85,
        reasons=[
            "Uses a high-risk top-level domain (.xyz).",
            "Contains brand name 'paypal' inside an unexpected domain.",
        ],
    )
    add_scan_history(
        scan_type="url",
        input_preview="https://bit.ly/demo-offer",
        risk_level="Medium",
        score=38,
        reasons=["Uses a URL shortener that hides the true destination."],
    )
    add_scan_history(
        scan_type="message",
        input_preview="Your parcel is out for delivery today.",
        risk_level="Low",
        score=0,
        reasons=["No obvious scam indicators detected locally."],
    )
    add_scan_history(
        scan_type="permission",
        input_preview="Bright Flashlight: Contacts, Microphone",
        risk_level="High",
        score=86,
        reasons=[
            "Mismatch: A simple utility usually does not need Contacts or Microphone."
        ],
    )

    # Sample subscriptions (with 1 trial ending in 2 days and 1 renewal in 5 days)
    today = date.today()
    add_subscription(
        service_name="StreamBox Plus",
        price=999.0,
        currency="INR",
        billing_cycle="Yearly",
        trial_end_date=(today + timedelta(days=2)).isoformat(),
        renewal_date=(today + timedelta(days=2)).isoformat(),
        payment_method="UPI AutoPay",
        notes="Cancel before trial ends if unused.",
    )
    add_subscription(
        service_name="CloudNotes Pro",
        price=199.0,
        currency="INR",
        billing_cycle="Monthly",
        trial_end_date=None,
        renewal_date=(today + timedelta(days=5)).isoformat(),
        payment_method="Google Play / App Store",
        notes="Review storage usage.",
    )

    # Sample permission check
    add_permission_check(
        app_name="Bright Flashlight",
        permissions=["Contacts", "Microphone"],
        overall_risk="High",
        notes="Mismatch for a utility app.",
    )

    # Sample bilingual chat history
    add_chat_message(
        role="user",
        language="English",
        message="Someone called asking for my OTP to cancel a fake charge. What should I do?",
    )
    add_chat_message(
        role="assistant",
        language="English",
        message=(
            "Hang up calmly and never share your OTP. Real banks never ask for an OTP "
            "or UPI PIN over a call."
        ),
    )

    print("Demo data seeded successfully into data/kaval.db.")


if __name__ == "__main__":
    seed()
