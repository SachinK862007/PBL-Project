"""Validation and normalisation behaviour."""

from __future__ import annotations

import pytest

from python_engine.detector.url_normalizer import (
    normalize_url,
    redact_for_storage,
    registrable_domain,
    subdomain_part,
)
from python_engine.detector.url_validator import validate_url


@pytest.mark.parametrize(
    "value,host,scheme",
    [
        ("https://example.com", "example.com", "https"),
        ("http://example.com/path?x=1", "example.com", "http"),
        ("example.com", "example.com", "https"),
        ("EXAMPLE.COM.", "example.com", "https"),
        ("https://sub.example.co.in/a/b", "sub.example.co.in", "https"),
    ],
)
def test_accepts_normal_websites(value, host, scheme):
    result = validate_url(value)
    assert result.ok, result.message
    assert result.parsed is not None
    assert result.parsed.host == host
    assert result.parsed.scheme == scheme


@pytest.mark.parametrize(
    "value,code",
    [
        ("", "empty"),
        (None, "empty"),
        (12345, "not_string"),
        ("has space.com", "whitespace"),
        ("ftp://example.com", "bad_scheme"),
        ("javascript:alert(1)", "blocked_scheme"),
        ("data:text/html;base64,PHNjcmlwdD4=", "blocked_scheme"),
        ("file:///etc/passwd", "blocked_scheme"),
        ("localhost", "single_label"),
        ("999.1.1.1", "bad_ip"),
        ("https://", "no_host"),
        ("https://exa_mple.com", "bad_host"),
        ("https://example.com:99999", "bad_port"),
    ],
)
def test_rejects_invalid_input(value, code):
    result = validate_url(value)
    assert not result.ok
    assert result.reason_code == code
    assert result.message


def test_rejects_overlong_input():
    result = validate_url("https://example.com/" + "a" * 2100)
    assert not result.ok
    assert result.reason_code == "too_long"


@pytest.mark.parametrize("value", ["192.0.2.10", "http://192.0.2.10/x", "https://10.0.0.1:8443/"])
def test_accepts_ip_hosts_but_flags_them(value):
    result = validate_url(value)
    assert result.ok
    assert result.parsed is not None
    assert result.parsed.is_ip is True


def test_detects_punycode_and_explicit_port():
    result = validate_url("https://xn--pypal-4ve.com:8443/login")
    assert result.ok and result.parsed is not None
    assert result.parsed.is_punycode is True
    assert result.parsed.has_explicit_port is True
    assert result.parsed.port == 8443


@pytest.mark.parametrize(
    "host,expected",
    [
        ("example.com", "example.com"),
        ("a.b.example.com", "example.com"),
        ("shop.example.co.uk", "example.co.uk"),
        ("a.b.shop.example.co.uk", "example.co.uk"),
        ("192.0.2.5", "192.0.2.5"),
        ("vtu.ac.in", "vtu.ac.in"),
    ],
)
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


def test_subdomain_part():
    assert subdomain_part("a.b.example.com") == "a.b"
    assert subdomain_part("example.com") == ""


def test_normalize_url_lowercases_and_drops_default_port():
    assert normalize_url("HTTPS://Example.COM:443/Path") == "https://example.com/Path"
    assert normalize_url("example.com") == "https://example.com/"


def test_redaction_removes_query_and_fragment():
    redacted = redact_for_storage("https://example.com/login?token=SECRET&user=a#frag")
    assert "SECRET" not in redacted
    assert "token" not in redacted
    assert "#" not in redacted
    assert redacted.startswith("https://example.com/")


def test_redaction_strips_embedded_credentials():
    redacted = redact_for_storage("https://user:password@example.com/x?y=1")
    assert "password" not in redacted
    assert "user" not in redacted.replace("https://", "").split("/")[0]
