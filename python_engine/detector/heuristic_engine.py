"""Heuristic URL rules.

Each rule is a small, individually testable function over a validated URL and
its extracted features. A rule returns a :class:`Finding` when it fires.

Design notes
------------
* Rules produce *observations*, not verdicts. The risk scorer decides how much
  each observation is worth.
* Every finding carries the concrete value that triggered it, so the UI can show
  real evidence rather than a generic warning.
* Penalties are relative weights, not probabilities.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from .feature_extractor import SUSPICIOUS_TLDS, FeatureSet
from .url_normalizer import punycode_to_unicode, subdomain_part
from .url_validator import ParsedURL

Tone = str  # "success" | "warning" | "info" | "destructive"

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".msi", ".bat", ".cmd", ".apk", ".jar", ".vbs", ".ps1",
    ".hta", ".iso", ".img", ".dmg", ".pif", ".com", ".cpl", ".dll", ".js",
}


@dataclass(frozen=True)
class Finding:
    id: str
    label: str
    detail: str
    tone: Tone
    penalty: int = 0
    bonus: int = 0
    evidence: dict[str, object] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "label": self.label,
            "detail": self.detail,
            "tone": self.tone,
            "penalty": self.penalty,
            "bonus": self.bonus,
            "evidence": self.evidence,
        }


Rule = Callable[[ParsedURL, FeatureSet], Finding | None]


def _has_credentials_in_url(parsed: ParsedURL) -> bool:
    authority = parsed.original.split("://")[-1].split("/")[0]
    return "@" in authority


def rule_insecure_scheme(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    if parsed.scheme == "https":
        return Finding(
            id="H001a",
            label="HTTPS in address",
            detail="The URL uses https. TLS is not independently verified by SecureBrowse.",
            tone="info",
            bonus=4,
            evidence={"scheme": parsed.scheme},
        )
    return Finding(
        id="H001",
        label="No HTTPS",
        detail="The link uses plain http, so traffic to it is not encrypted in transit.",
        tone="warning",
        penalty=10,
        evidence={"scheme": parsed.scheme},
    )


def rule_ip_host(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    if not parsed.is_ip:
        return None
    return Finding(
        id="H002",
        label="Raw IP address",
        detail=f"The link points at the IP address {parsed.host} instead of a named domain.",
        tone="destructive",
        penalty=25,
        evidence={"host": parsed.host, "ip_version": parsed.ip_version},
    )


def rule_punycode(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    if not parsed.is_punycode:
        return None
    decoded = punycode_to_unicode(parsed.host)
    return Finding(
        id="H003",
        label="Punycode domain",
        detail=f"The domain uses punycode encoding and decodes to “{decoded}”. Lookalike characters are a common impersonation trick.",
        tone="destructive",
        penalty=20,
        evidence={"host": parsed.host, "decoded": decoded},
    )


def rule_non_ascii_host(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    if parsed.is_punycode or not any(ord(ch) > 127 for ch in parsed.host):
        return None
    return Finding(
        id="H004",
        label="Non-ASCII characters",
        detail=f"The domain contains non-ASCII characters (“{parsed.host}”), which can be used to imitate a familiar name.",
        tone="warning",
        penalty=10,
        evidence={"host": parsed.host},
    )


def rule_at_symbol(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    if not features.values.get("has_at_symbol"):
        return None
    return Finding(
        id="H005",
        label="@ symbol in link",
        detail="The link contains an “@” before the path, which is often used to hide the real destination.",
        tone="destructive",
        penalty=25,
        evidence={"authority": parsed.original.split("://")[-1].split("/")[0]},
    )


def rule_explicit_port(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    if not parsed.has_explicit_port or parsed.port in (80, 443):
        return None
    return Finding(
        id="H006",
        label="Unusual port",
        detail=f"The link specifies port {parsed.port}, which is not the default for {parsed.scheme}.",
        tone="warning",
        penalty=6,
        evidence={"port": parsed.port},
    )


def rule_subdomain_depth(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    depth = int(features.values.get("subdomain_depth", 0))
    if depth < 2:
        return None
    sub = subdomain_part(parsed.host)
    return Finding(
        id="H007",
        label="Deep subdomain nesting",
        detail=f"The host has {depth} subdomain level(s) (“{sub}”), a pattern used to bury the real domain.",
        tone="warning",
        penalty=8 if depth >= 3 else 5,
        evidence={"subdomain": sub, "depth": depth},
    )


def rule_suspicious_tld(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    tld = features.tld
    if not tld or tld not in SUSPICIOUS_TLDS:
        return None
    return Finding(
        id="H008",
        label="High-abuse TLD",
        detail=f"The domain ends in “.{tld}”, a TLD that appears disproportionately often in phishing campaigns.",
        tone="warning",
        penalty=10,
        evidence={"tld": tld},
    )


def rule_brand_lookalike(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    match = features.brand_match
    if not match or match.kind != "lookalike":
        return None
    return Finding(
        id="H009",
        label="Brand lookalike",
        detail=match.reason,
        tone="destructive",
        penalty=35,
        evidence={"brand": match.brand.name, "official_domain": match.brand.domain},
    )


def rule_brand_token(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    match = features.brand_match
    if not match or match.kind != "token_outside_domain":
        return None
    return Finding(
        id="H010",
        label="Brand name outside the real domain",
        detail=match.reason,
        tone="destructive",
        penalty=25,
        evidence={"brand": match.brand.name, "official_domain": match.brand.domain},
    )


def rule_shortener(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    if not features.values.get("is_url_shortener"):
        return None
    return Finding(
        id="H011",
        label="URL shortener",
        detail="The link is a URL shortener, so the final destination is not visible before it is opened.",
        tone="warning",
        penalty=6,
        evidence={"host": parsed.host},
    )


def rule_url_length(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    length = int(features.values.get("url_length", 0))
    if length <= 120:
        return None
    penalty = 4 if length <= 200 else 8
    return Finding(
        id="H012",
        label="Long URL",
        detail=f"The link is {length} characters long, which is often used to push the real domain out of view.",
        tone="warning",
        penalty=penalty,
        evidence={"url_length": length},
    )


def rule_many_hyphens(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    hyphens = int(features.values.get("num_hyphens_host", 0))
    if hyphens < 2:
        return None
    return Finding(
        id="H013",
        label="Hyphen-heavy domain",
        detail=f"The domain contains {hyphens} hyphens (“{parsed.host}”), a common typo-squatting pattern.",
        tone="warning",
        penalty=7 if hyphens >= 4 else 4,
        evidence={"host": parsed.host, "hyphens": hyphens},
    )


def rule_digit_heavy(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    digits = int(features.values.get("num_digits_host", 0))
    ratio = float(features.values.get("digit_ratio_host", 0.0))
    if digits < 4 and ratio <= 0.30:
        return None
    return Finding(
        id="H014",
        label="Digit-heavy domain",
        detail=f"The domain contains {digits} digits ({ratio:.0%} of its name), which is unusual for a legitimate brand site.",
        tone="warning",
        penalty=5,
        evidence={"digits": digits, "digit_ratio": round(ratio, 3)},
    )


def rule_suspicious_keyword(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    keywords = list(features.keywords_found)
    if not keywords:
        return None
    return Finding(
        id="H015",
        label="Security keywords in domain",
        detail="The domain contains words commonly used to pressure users: " + ", ".join(keywords),
        tone="warning",
        penalty=7 if len(keywords) == 1 else 12,
        evidence={"keywords": keywords},
    )


def rule_query_parameters(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    params = int(features.values.get("num_query_params", 0))
    query_length = int(features.values.get("query_length", 0))
    if params < 4 and query_length < 120:
        return None
    return Finding(
        id="H016",
        label="Parameter-heavy link",
        detail=f"The link carries {params} query parameter(s) over {query_length} characters, which can hide tracking or redirect targets.",
        tone="info",
        penalty=3,
        evidence={"params": params, "query_length": query_length},
    )


def rule_excessive_encoding(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    encoded = int(features.values.get("encoded_char_count", 0))
    if encoded < 5:
        return None
    return Finding(
        id="H017",
        label="Heavily encoded URL",
        detail=f"The link contains {encoded} percent-encoded characters, which can disguise its real structure.",
        tone="warning",
        penalty=4,
        evidence={"encoded_char_count": encoded},
    )


def rule_long_host(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    host_length = int(features.values.get("host_length", 0))
    if host_length <= 40:
        return None
    return Finding(
        id="H018",
        label="Long domain name",
        detail=f"The host is {host_length} characters long.",
        tone="warning",
        penalty=4,
        evidence={"host_length": host_length},
    )


def rule_dangerous_extension(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    path = parsed.path.lower()
    for ext in DANGEROUS_EXTENSIONS:
        if path.endswith(ext):
            return Finding(
                id="H020",
                label="Direct download of an executable",
                detail=f"The link points straight at a “{ext}” file, which is a common malware delivery pattern.",
                tone="destructive",
                penalty=14,
                evidence={"extension": ext, "path": path},
            )
    return None


def rule_high_entropy_label(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    entropy = float(features.values.get("host_entropy", 0.0))
    host_length = int(features.values.get("host_length", 0))
    if host_length < 12 or entropy < 3.7:
        return None
    if features.brand_match:
        return None
    return Finding(
        id="H021",
        label="Random-looking domain",
        detail=f"The domain has high character entropy ({entropy:.2f} bits/char), which is typical of automatically generated hostnames.",
        tone="warning",
        penalty=5,
        evidence={"entropy": round(entropy, 3)},
    )


def rule_crypto_drainer_words(parsed: ParsedURL, features: FeatureSet) -> Finding | None:
    hits = sorted(
        {word for word in re.split(r"[^a-z]+", (parsed.host + parsed.path).lower())
         if word in {"airdrop", "connectwallet", "wallet-connect", "claim", "mint", "presale", "seed", "metamask", "trustwallet", "phantom"}}
    )
    if not hits:
        return None
    return Finding(
        id="H022",
        label="Cryptocurrency wallet language",
        detail="The link uses wallet/airdrop wording that is frequently used to drain crypto assets: " + ", ".join(hits),
        tone="warning",
        penalty=8,
        evidence={"words": hits},
    )


RULES: tuple[Rule, ...] = (
    rule_insecure_scheme,
    rule_ip_host,
    rule_punycode,
    rule_non_ascii_host,
    rule_at_symbol,
    rule_explicit_port,
    rule_subdomain_depth,
    rule_suspicious_tld,
    rule_brand_lookalike,
    rule_brand_token,
    rule_shortener,
    rule_url_length,
    rule_many_hyphens,
    rule_digit_heavy,
    rule_suspicious_keyword,
    rule_query_parameters,
    rule_excessive_encoding,
    rule_long_host,
    rule_dangerous_extension,
    rule_high_entropy_label,
    rule_crypto_drainer_words,
)


@dataclass
class HeuristicResult:
    findings: list[Finding]
    penalty_total: int
    bonus_total: int
    score: int

    def as_dict(self) -> dict:
        return {
            "score": self.score,
            "penalty_total": self.penalty_total,
            "bonus_total": self.bonus_total,
            "findings": [finding.as_dict() for finding in self.findings],
        }


def evaluate(parsed: ParsedURL, features: FeatureSet) -> HeuristicResult:
    """Run every rule and total the weighted observations."""
    findings: list[Finding] = []
    for rule in RULES:
        try:
            finding = rule(parsed, features)
        except Exception:  # a broken rule must never take down the engine
            continue
        if finding is not None:
            findings.append(finding)

    negative = [f for f in findings if f.penalty > 0]
    # Individually mild observations become meaningful when several stack up.
    if len(negative) >= 3:
        findings.append(
            Finding(
                id="H023",
                label="Several indicators in one address",
                detail=(
                    f"{len(negative)} independent indicators fired together, which is more "
                    "characteristic of a crafted phishing address than of a real site."
                ),
                tone="warning",
                penalty=8,
                evidence={"indicator_count": len(negative)},
            )
        )

    penalty = sum(f.penalty for f in findings)
    bonus = sum(f.bonus for f in findings)
    score = max(0, min(100, 100 - penalty + bonus))
    return HeuristicResult(
        findings=findings,
        penalty_total=penalty,
        bonus_total=bonus,
        score=score,
    )
