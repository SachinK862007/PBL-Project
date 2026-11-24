"""Deterministic URL feature extraction.

Every feature here is derived only from the URL string the user supplied plus
the bundled brand list. Nothing is fetched, resolved or guessed, so the same
input always produces the same vector (important for testing and for a
reproducible training set).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

from .brand_detector import BrandMatch, find_brand_match, load_brand_reference
from .url_normalizer import (
    count_encoded_chars,
    is_shortener,
    punycode_to_unicode,
    registrable_domain,
    subdomain_part,
)
from .url_validator import ParsedURL

# Feature order is part of the trained model's contract: never reorder.
FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "num_dots_host",
    "subdomain_depth",
    "num_hyphens_host",
    "num_digits_host",
    "digit_ratio_host",
    "host_entropy",
    "path_entropy",
    "has_ip_host",
    "has_at_symbol",
    "has_explicit_port",
    "is_https",
    "has_punycode",
    "has_non_ascii",
    "suspicious_tld",
    "suspicious_keyword_host",
    "num_query_params",
    "encoded_char_count",
    "brand_lookalike",
    "brand_token_outside_domain",
    "is_url_shortener",
    "tld_length",
    "host_label_count",
)

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work", "gdn",
    "loan", "review", "country", "stream", "download", "racing", "win", "bid",
    "accountant", "science", "party", "faith", "date", "zip", "mov", "rest",
    "buzz", "icu", "cam", "sbs", "cyou", "monster", "quest", "autos", "boats",
}

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "password", "banking", "wallet", "billing",
    "invoice", "recover", "unlock", "support", "alert", "webscr", "auth",
    "session", "payment", "pay", "gift", "prize", "reward", "claim", "free",
    "bonus", "reset", "validate", "authenticate", "office365", "onedrive",
}


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character (0 for empty/degenerate input)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = float(len(text))
    return -sum((count / length) * math.log(count / length, 2) for count in counts.values())


@dataclass
class FeatureSet:
    """Numeric feature vector plus the human-readable observations behind it."""

    values: dict[str, float]
    observations: list[str] = field(default_factory=list)
    brand_match: BrandMatch | None = None
    registrable: str = ""
    tld: str = ""
    keywords_found: Sequence[str] = ()

    def as_vector(self) -> list[float]:
        return [float(self.values[name]) for name in FEATURE_NAMES]

    def as_dict(self) -> dict[str, float]:
        return {name: float(self.values[name]) for name in FEATURE_NAMES}


def _tld_of(host: str) -> str:
    labels = [label for label in host.split(".") if label]
    return labels[-1] if len(labels) >= 2 else ""


def extract_features(parsed: ParsedURL, url: str | None = None) -> FeatureSet:
    """Build the full feature set for a validated URL."""
    target = url or parsed.original
    host = parsed.host
    registrable = registrable_domain(host)
    subdomain = subdomain_part(host)
    tld = _tld_of(host)
    brands = load_brand_reference()
    brand_match = find_brand_match(host, brands)

    host_letters = [ch for ch in host if ch.isalnum()]
    digits = sum(ch.isdigit() for ch in host)
    digit_ratio = (digits / len(host_letters)) if host_letters else 0.0

    host_words = re.split(r"[.\-_0-9]+", host)
    keywords = sorted({word for word in host_words if word in SUSPICIOUS_KEYWORDS})
    keyword_in_path = sorted(
        {word for word in re.split(r"[^a-z]+", parsed.path.lower()) if word in SUSPICIOUS_KEYWORDS}
    )

    values: dict[str, float] = {
        "url_length": len(target),
        "host_length": len(host),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "num_dots_host": host.count("."),
        "subdomain_depth": max(0, len(subdomain.split("."))) if subdomain else 0,
        "num_hyphens_host": host.count("-"),
        "num_digits_host": digits,
        "digit_ratio_host": round(digit_ratio, 4),
        "host_entropy": round(shannon_entropy(host), 4),
        "path_entropy": round(shannon_entropy(parsed.path), 4),
        "has_ip_host": 1.0 if parsed.is_ip else 0.0,
        "has_at_symbol": 1.0 if "@" in parsed.original.split("://")[-1].split("/")[0] else 0.0,
        "has_explicit_port": 1.0 if parsed.has_explicit_port else 0.0,
        "is_https": 1.0 if parsed.scheme == "https" else 0.0,
        "has_punycode": 1.0 if parsed.is_punycode else 0.0,
        "has_non_ascii": 1.0 if any(ord(ch) > 127 for ch in host) else 0.0,
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "suspicious_keyword_host": 1.0 if keywords else 0.0,
        "num_query_params": float(len([p for p in parsed.query.split("&") if p])) if parsed.query else 0.0,
        "encoded_char_count": float(count_encoded_chars(target)),
        "brand_lookalike": 1.0 if brand_match and brand_match.kind == "lookalike" else 0.0,
        "brand_token_outside_domain": 1.0 if brand_match and brand_match.kind == "token_outside_domain" else 0.0,
        "is_url_shortener": 1.0 if is_shortener(host) else 0.0,
        "tld_length": float(len(tld)),
        "host_label_count": float(len([label for label in host.split(".") if label])),
    }

    observations: list[str] = []
    if keywords:
        observations.append("Domain words of interest: " + ", ".join(keywords))
    if keyword_in_path:
        observations.append("Path words of interest: " + ", ".join(keyword_in_path))
    if parsed.is_punycode:
        decoded = punycode_to_unicode(host)
        observations.append(f"Punycode host decodes to: {decoded}")
    if brand_match:
        observations.append(brand_match.reason)

    return FeatureSet(
        values=values,
        observations=observations,
        brand_match=brand_match,
        registrable=registrable,
        tld=tld,
        keywords_found=tuple(keywords),
    )
