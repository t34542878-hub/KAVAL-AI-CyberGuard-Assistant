"""Tests for features.url_checker."""

from features.url_checker import analyze_url


def test_flags_ip_address_url():
    res = analyze_url("http://192.168.1.5/login", check_reputation=False)
    assert res.risk_level in {"Medium", "High"}
    assert any("IP address" in r for r in res.reasons)


def test_flags_shortener_and_brand_typo():
    short = analyze_url("https://bit.ly/3xyz", check_reputation=False)
    assert short.risk_level in {"Medium", "High"}

    typo = analyze_url("https://paypal-secure-login.xyz", check_reputation=False)
    assert typo.risk_level == "High"


def test_google_is_low_risk():
    res = analyze_url("https://www.google.com", check_reputation=False)
    assert res.risk_level == "Low"
