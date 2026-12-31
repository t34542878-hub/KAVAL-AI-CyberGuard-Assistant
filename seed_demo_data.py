"""Seed script to populate sample scans and subscriptions for demo purposes."""

from __future__ import annotations

from datetime import date, timedelta

from core.database import add_permission_check, add_scan, add_subscription, init_db


def seed() -> None:
    """Insert sample records into data/kaval.db."""
    init_db()
    today = date.today()

    add_scan(
        scan_type="message",
        input_preview="Your KYC is suspended. Tap http://kyc-bank-verify.in to update.",
        risk_level="High",
        score=86,
        reasons=["Creates false urgency", "Contains a suspicious link"],
    )
    add_scan(
        scan_type="url",
        input_preview="https://paypal-secure-login.com/verify",
        risk_level="Medium",
        score=45,
        reasons=["Imitates a well-known brand ('paypal') instead of paypal.com."],
    )
    add_scan(
        scan_type="permission",
        input_preview="BrightTorch Flashlight (Camera, Notifications)",
        risk_level="Low",
        score=10,
        reasons=["Camera: Limit to while using", "Notifications: Keep"],
    )

    add_subscription(
        service_name="CloudVault Pro",
        price=499.0,
        currency="INR",
        billing_cycle="Monthly",
        trial_end_date=(today + timedelta(days=2)).isoformat(),
        renewal_date=(today + timedelta(days=2)).isoformat(),
        payment_method="UPI",
    )
    add_subscription(
        service_name="StreamPlus Family",
        price=649.0,
        currency="INR",
        billing_cycle="Monthly",
        trial_end_date=None,
        renewal_date=(today + timedelta(days=5)).isoformat(),
        payment_method="Card",
    )

    add_permission_check(
        app_name="BrightTorch Flashlight",
        permissions=["Camera", "Notifications"],
        overall_risk="Low",
        notes="This assessment describes general app behavior and has not inspected your device.",
    )
    print("Demo data seeded successfully.")


if __name__ == "__main__":
    seed()
