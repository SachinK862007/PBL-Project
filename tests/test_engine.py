"""End-to-end engine behaviour: levels, explanations, batching, sorting."""

from __future__ import annotations

import pytest

from python_engine.detector.engine import analyze_batch, analyze_url, engine_info, sort_results


def test_engine_info_reports_local_only():
    info = engine_info()
    assert info["network_access"] is False
    assert info["engine_version"]
    assert info["feature_count"] >= 20
    assert "model" in info
    assert "lists" in info


@pytest.mark.parametrize(
    "url",
    ["https://wikipedia.org/", "https://github.com/torvalds/linux", "https://vtu.ac.in/results"],
)
def test_benign_sites_are_low_risk(url):
    result = analyze_url(url)
    assert result["level"] == "low"
    assert result["score"] >= 70
    assert result["analysis_complete"] is True


@pytest.mark.parametrize(
    "url",
    [
        "https://paypa1-verify.test/login",
        "https://xn--pypal-4ve.com/login",
        "https://accounts.google.com.secure-login-verify.tk/signin",
        "https://amaz0n-account-update.top/verify?step=1",
    ],
)
def test_lookalike_and_blocklist_urls_are_high_risk(url):
    result = analyze_url(url)
    assert result["level"] == "high"
    assert result["explanation"]["reasons"]
    assert result["explanation"]["summary"]


def test_structured_suspicious_url_is_at_least_caution():
    result = analyze_url("http://free-gift-cards.xyz/login?verify=1")
    assert result["level"] in {"caution", "high"}
    labels = [reason["label"] for reason in result["explanation"]["reasons"]]
    assert "No HTTPS" in labels


def test_raw_ip_is_flagged():
    result = analyze_url("http://192.0.2.55/webscr")
    assert result["level"] in {"caution", "high"}
    labels = [reason["label"] for reason in result["explanation"]["reasons"]]
    assert "Raw IP address" in labels


@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "data:text/html,<b>x</b>", "file:///etc/passwd", "", "nonsense"]
)
def test_invalid_input_is_unavailable_never_safe(url):
    result = analyze_url(url)
    assert result["level"] == "unavailable"
    assert result["analysis_complete"] is False
    assert result["score"] == 0
    assert "never treated as safe" in " ".join(result["risk"]["notes"]).lower()


def test_blocklist_match_is_reported_with_entry():
    result = analyze_url("https://free-gift-cards.test/claim")
    assert result["blocklist"]["matched"] is True
    assert result["blocklist"]["kind"] == "block"
    assert result["blocklist"]["entry"] == "free-gift-cards.test"
    assert result["level"] == "high"


def test_allowlisted_domain_is_not_high():
    result = analyze_url("https://vtu.ac.in/results")
    assert result["level"] == "low"
    assert result["blocklist"]["kind"] in {"allow", "none"}


def test_every_result_has_explainable_reasons_and_evidence():
    result = analyze_url("https://amaz0n-account-update.top/verify?step=1")
    assert result["explanation"]["reasons"]
    for reason in result["explanation"]["reasons"]:
        assert reason["label"]
        assert reason["detail"]
        assert isinstance(reason["evidence"], dict)
    assert result["explanation"]["limitations"]


def test_signals_never_claim_unverified_facts():
    """SecureBrowse cannot see certificates or reputation, so it must not report them."""
    result = analyze_url("https://example.com/")
    joined = " ".join(signal["detail"] for signal in result["explanation"]["signals"]).lower()
    assert "certificate not verified" in joined or "not verified" in joined
    assert "domain age" not in joined
    assert "reputation:" not in joined


def test_score_is_declared_as_indicator_index():
    result = analyze_url("https://example.com/")
    assert result["risk"]["score_kind"] == "indicator_index"
    assert result["risk"]["calibrated_probability"] is False


def test_page_signals_change_the_result():
    base = analyze_url("https://example.com/login")
    with_form = analyze_url(
        "https://example.com/login",
        {"observed": True, "has_password_field": True, "external_form_action": True,
         "external_form_host": "collector.example"},
    )
    assert with_form["risk"]["page_penalty"] > 0
    assert with_form["score"] <= base["score"]


def test_batch_limits_and_ordering():
    results = analyze_batch(
        ["https://paypa1-verify.test/login", "https://wikipedia.org/", "http://192.0.2.9/x"]
    )
    assert len(results) == 3
    ordered = sort_results(results)
    assert ordered[0]["level"] == "low"
    assert ordered[-1]["level"] in {"high", "unavailable"}
    with pytest.raises(ValueError):
        analyze_batch(["https://a.test/"] * 51)
    with pytest.raises(ValueError):
        analyze_batch("not-a-list")


def test_results_do_not_echo_query_strings():
    result = analyze_url("https://example.com/path?session=TOP_SECRET#frag")
    assert "TOP_SECRET" not in str(result)
