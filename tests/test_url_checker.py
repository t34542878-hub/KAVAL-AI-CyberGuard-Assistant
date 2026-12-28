"""Tests for features.url_checker local heuristic engine."""

from features.url_checker import analyze_url_heuristics


def test_flags_ip_address_url():
    res = analyze_url_heuristics("http://192.168.1.5/login")
    assert res["risk_level"] in ("Medium", "High")
    assert any("IP address" in r for r in res["reasons"])


def test_flags_url_shortener():
    res = analyze_url_heuristics("https://bit.ly/free-gift-now")
    assert any("shortener" in r.lower() for r in res["reasons"])


def test_flags_brand_lookalike_and_suspicious_tld():
    res = analyze_url_heuristics("https://paypal-secure-login.xyz")
    assert res["risk_level"] == "High"
    reasons_text = " ".join(res["reasons"]).lower()
    assert "paypal" in reasons_text
    assert ".xyz" in reasons_text


def test_google_is_low_risk():
    res = analyze_url_heuristics("https://www.google.com")
    assert res["risk_level"] == "Low"
    assert res["score"] <= 34


def test_flags_at_symbol():
    res = analyze_url_heuristics("https://google.com@evil.xyz/login")
    assert any("@" in r for r in res["reasons"])
    assert res["risk_level"] == "High"


def test_flags_paypal_secure_login_com():
    res = analyze_url_heuristics("https://paypal-secure-login.com")
    assert res["risk_level"] in ("Medium", "High")
    assert any("paypal" in r.lower() for r in res["reasons"])


def test_url_checker_never_opens_url(monkeypatch):
    from features.url_checker import analyze_url

    def fail_if_called(*args, **kwargs):
        raise AssertionError("URL checker must not fetch or open URLs")

    monkeypatch.setattr("requests.get", fail_if_called)
    monkeypatch.setattr("requests.post", fail_if_called)
    res = analyze_url("https://example.com", use_apis=False)
    assert res["risk_level"] == "Low"
