"""Feature extraction is deterministic and bounded."""

from __future__ import annotations

import math

from python_engine.detector.feature_extractor import (
    FEATURE_NAMES,
    extract_features,
    shannon_entropy,
)
from python_engine.detector.url_validator import validate_url


def features_for(url: str):
    result = validate_url(url)
    assert result.ok and result.parsed is not None
    return extract_features(result.parsed, url)


def test_feature_vector_matches_declared_order():
    features = features_for("https://example.com/a?b=1")
    vector = features.as_vector()
    assert len(vector) == len(FEATURE_NAMES)
    assert all(isinstance(value, float) for value in vector)
    assert list(features.as_dict().keys()) == list(FEATURE_NAMES)


def test_extraction_is_deterministic():
    first = features_for("https://sub.example.co.uk/login?x=1").as_dict()
    second = features_for("https://sub.example.co.uk/login?x=1").as_dict()
    assert first == second


def test_detects_ip_punycode_and_https_flags():
    ip = features_for("http://192.0.2.9/login").as_dict()
    assert ip["has_ip_host"] == 1.0
    assert ip["is_https"] == 0.0

    puny = features_for("https://xn--pypal-4ve.com/").as_dict()
    assert puny["has_punycode"] == 1.0
    assert puny["is_https"] == 1.0


def test_suspicious_tld_and_keyword_flags():
    flagged = features_for("https://secure-account-verify.xyz/").as_dict()
    assert flagged["suspicious_tld"] == 1.0
    assert flagged["suspicious_keyword_host"] == 1.0

    clean = features_for("https://wikipedia.org/wiki/Article").as_dict()
    assert clean["suspicious_tld"] == 0.0
    assert clean["suspicious_keyword_host"] == 0.0


def test_brand_lookalike_feature_and_partial_domain():
    lookalike = features_for("https://paypa1.com/login")
    assert lookalike.brand_match is not None
    assert lookalike.values["brand_lookalike"] == 1.0

    official = features_for("https://www.paypal.com/signin")
    assert official.brand_match is not None
    assert official.brand_match.kind == "official"
    assert official.values["brand_lookalike"] == 0.0


def test_subdomain_depth_counts_levels():
    deep = features_for("https://a.b.c.example.com/").as_dict()
    assert deep["subdomain_depth"] >= 3
    shallow = features_for("https://example.com/").as_dict()
    assert shallow["subdomain_depth"] == 0


def test_entropy_is_bounded():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    value = shannon_entropy("example.com")
    assert 0.0 < value <= math.log2(len("example.com")) + 1e-9


def test_observations_are_human_readable():
    features = features_for("https://xn--pypal-4ve.com/")
    assert any("decodes to" in note for note in features.observations)
