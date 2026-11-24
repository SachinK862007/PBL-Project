"""Heuristic rules fire on the right evidence and stay quiet otherwise."""

from __future__ import annotations

from python_engine.detector.feature_extractor import extract_features
from python_engine.detector.heuristic_engine import RULES, evaluate
from python_engine.detector.url_validator import validate_url


def run(url: str):
    result = validate_url(url)
    assert result.ok and result.parsed is not None
    features = extract_features(result.parsed, url)
    return evaluate(result.parsed, features)


def ids(result) -> set[str]:
    return {finding.id for finding in result.findings}


def test_clean_site_has_no_penalties():
    result = run("https://wikipedia.org/wiki/Phishing")
    assert result.penalty_total == 0
    assert result.score == 100
    assert "H001a" in ids(result)


def test_http_flags_missing_encryption():
    result = run("http://example.com/")
    assert "H001" in ids(result)
    finding = next(f for f in result.findings if f.id == "H001")
    assert finding.tone == "warning"
    assert finding.evidence["scheme"] == "http"


def test_ip_host_flagged_destructively():
    result = run("http://192.0.2.7/login")
    finding = next(f for f in result.findings if f.id == "H002")
    assert finding.tone == "destructive"
    assert finding.evidence["host"] == "192.0.2.7"


def test_at_symbol_is_destructive():
    result = run("https://user@evil-lookalike.xyz/")
    finding = next(f for f in result.findings if f.id == "H005")
    assert finding.tone == "destructive"


def test_punycode_reports_decoded_value():
    result = run("https://xn--pypal-4ve.com/")
    finding = next(f for f in result.findings if f.id == "H003")
    assert "decoded" in finding.evidence
    assert finding.penalty >= 20


def test_brand_lookalike_and_official_domain():
    lookalike = run("https://amaz0n-shop.com/")
    assert "H009" in ids(lookalike)
    finding = next(f for f in lookalike.findings if f.id == "H009")
    assert finding.evidence["official_domain"] == "amazon.com"

    official = run("https://www.amazon.com/gp/cart")
    assert "H009" not in ids(official)
    assert "H010" not in ids(official)


def test_brand_token_in_subdomain():
    result = run("https://paypal.com.secure-billing.xyz/login")
    assert "H010" in ids(result)


def test_suspicious_tld_and_keywords():
    result = run("https://verify-account-update.top/")
    found = ids(result)
    assert "H008" in found
    assert "H015" in found


def test_dangerous_download_extension():
    result = run("https://files.example.com/setup/invoice.pdf.exe")
    assert "H020" in ids(result)


def test_stacking_rule_needs_three_indicators():
    single = run("http://wikipedia.org/")
    assert "H023" not in ids(single)
    stacked = run("http://free-gift-cards.xyz/login?verify=1")
    assert "H023" in ids(stacked)


def test_every_rule_is_callable_and_namespaced():
    assert len(RULES) >= 20
    for rule in RULES:
        assert callable(rule)
        assert rule.__name__.startswith("rule_")


def test_scores_never_leave_range():
    for url in (
        "https://a.b.c.d.e.f.example.xyz/" + "x" * 300,
        "http://1.2.3.4:8080/@login",
        "https://wikipedia.org/",
    ):
        result = run(url)
        assert 0 <= result.score <= 100
