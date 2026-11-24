"""Offline brand / official-domain reference and lookalike detection.

The brand list is a locally bundled, hand-written reference of well-known
consumer brands and their canonical domains. It is *not* a reputation service,
it performs no lookups, and a match is presented to the user as a candidate
"possible official website", never as verified authenticity.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .url_normalizer import punycode_to_unicode, registrable_domain, subdomain_part

RESOURCE_PATH = Path(__file__).resolve().parent.parent / "resources" / "brands.json"

# Minimal homoglyph folding so Cyrillic/Greek lookalikes collapse to ASCII.
HOMOGLYPHS = {
    "а": "a", "в": "b", "с": "c", "е": "e", "о": "o", "р": "p", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    "н": "h", "к": "k", "м": "m", "т": "t", "α": "a", "β": "b", "ε": "e",
    "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "8": "b",
    "$": "s",
}


@dataclass(frozen=True)
class Brand:
    name: str
    domain: str
    category: str


@dataclass(frozen=True)
class BrandMatch:
    kind: str  # "official" | "lookalike" | "token_outside_domain"
    brand: Brand
    distance: int
    label: str
    reason: str

    @property
    def candidate_domain(self) -> str:
        return self.brand.domain

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "brand": self.brand.name,
            "brand_domain": self.brand.domain,
            "category": self.brand.category,
            "distance": self.distance,
            "label": self.label,
            "reason": self.reason,
        }


@lru_cache(maxsize=1)
def load_brand_reference() -> list[Brand]:
    """Load the bundled brand reference (cached for the process lifetime)."""
    try:
        raw = json.loads(RESOURCE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    brands: list[Brand] = []
    for entry in raw.get("brands", []):
        name = str(entry.get("name", "")).strip()
        domain = str(entry.get("domain", "")).strip().lower()
        if not name or not domain:
            continue
        brands.append(Brand(name=name, domain=domain, category=str(entry.get("category", "other"))))
    return brands


def _brand_domains() -> set[str]:
    return {brand.domain for brand in load_brand_reference()}


def fold_homoglyphs(text: str) -> str:
    """Fold confusable characters and strip separators for comparison."""
    lowered = (text or "").lower()
    folded = "".join(HOMOGLYPHS.get(ch, ch) for ch in lowered)
    return re.sub(r"[^a-z0-9]", "", folded)


def levenshtein(a: str, b: str) -> int:
    """Iterative Levenshtein distance (no external dependency)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        current = [i]
        for j, ch_b in enumerate(b, start=1):
            insert = previous[j] + 1
            delete = current[j - 1] + 1
            substitute = previous[j - 1] + (ch_a != ch_b)
            current.append(min(insert, delete, substitute))
        previous = current
    return previous[-1]


def _main_label(host: str) -> str:
    registrable = registrable_domain(host)
    labels = [label for label in registrable.split(".") if label]
    return labels[0] if labels else ""


def _squatting_kind(host: str) -> str | None:
    """Classify obvious lookalike constructions that are not edit-distance based."""
    registrable = registrable_domain(host)
    main = _main_label(host)
    if not main:
        return None
    if re.search(r"(paypal|google|microsoft|apple|amazon|facebook|netflix|bank)\w*\d{2,}", main):
        return "digit-stuffed brand name"
    if re.search(r"^(www)?[-_]?[a-z]+-(login|verify|secure|account|update|support|auth)", registrable):
        return "brand-prefix with security keyword"
    if re.search(r"(login|verify|secure|account|update|support|auth)[-_]?[a-z]*\.(?!com$|org$)", registrable):
        return "security keyword used as host label"
    return None


def find_brand_match(host: str, brands: list[Brand] | None = None) -> BrandMatch | None:
    """Return the strongest brand relationship for a host, or ``None``.

    Order of precedence: exact official domain, then a small edit distance on
    the registrable label, then a brand token hidden in a subdomain or path.
    """
    reference = brands if brands is not None else load_brand_reference()
    if not reference or not host:
        return None

    host = host.lower().rstrip(".")
    registrable = registrable_domain(host)
    unicode_host = punycode_to_unicode(host)
    unicode_registrable = registrable_domain(unicode_host)

    # 1. Exact official domain (or a subdomain of it) -> not suspicious.
    if registrable in _brand_domains():
        brand = next(b for b in reference if b.domain == registrable)
        return BrandMatch(
            kind="official",
            brand=brand,
            distance=0,
            label="Official domain",
            reason=f"{registrable} is the bundled reference domain for {brand.name}.",
        )

    folded_registrable = fold_homoglyphs(unicode_registrable)
    main = _main_label(unicode_host)
    # Strip a common "www" and any security words before comparing.
    main_folded = fold_homoglyphs(main)

    best: BrandMatch | None = None
    for brand in reference:
        brand_key = fold_homoglyphs(brand.name)
        brand_main = fold_homoglyphs(_main_label(brand.domain))
        candidates = {key for key in (brand_key, brand_main) if len(key) >= 4}
        for key in candidates:
            distance = levenshtein(main_folded, key)
            max_tolerated = 2 if len(key) >= 8 else 1
            if 0 < distance <= max_tolerated:
                reason = (
                    f"Registrable label “{main}” is {distance} character"
                    f"{'s' if distance != 1 else ''} away from {brand.name} ({brand.domain})."
                )
                match = BrandMatch(
                    kind="lookalike",
                    brand=brand,
                    distance=distance,
                    label="Lookalike domain",
                    reason=reason,
                )
                if best is None or match.distance < best.distance:
                    best = match
            # Brand name embedded inside a longer registrable label
            if (
                len(key) >= 5
                and key in folded_registrable
                and folded_registrable != key
                and "official" not in folded_registrable
            ):
                match = BrandMatch(
                    kind="lookalike",
                    brand=brand,
                    distance=0,
                    label="Brand name embedded in domain",
                    reason=(
                        f"{brand.name}'s name appears inside “{registrable}”, "
                        f"which is not the bundled {brand.name} domain ({brand.domain})."
                    ),
                )
                if best is None:
                    best = match
    if best is not None:
        return best

    # 3. Brand token in a subdomain, e.g. paypal.com.secure-login.test
    subdomain = subdomain_part(unicode_host)
    if subdomain:
        folded_sub = fold_homoglyphs(subdomain)
        for brand in reference:
            for key in {fold_homoglyphs(brand.name), fold_homoglyphs(_main_label(brand.domain))}:
                if len(key) >= 4 and key in folded_sub:
                    return BrandMatch(
                        kind="token_outside_domain",
                        brand=brand,
                        distance=0,
                        label="Brand name used as a subdomain",
                        reason=(
                            f"The subdomain mentions {brand.name} while the real domain is "
                            f"“{registrable}”."
                        ),
                    )

    squat = _squatting_kind(host)
    if squat:
        closest = reference[0]
        return BrandMatch(
            kind="lookalike",
            brand=closest,
            distance=0,
            label="Typo-squatting pattern",
            reason=f"Host matches a known {squat} construction.",
        )
    return None


def official_candidates(host: str, limit: int = 3) -> list[dict]:
    """Candidate official sites for a suspicious host, for user-mediated advice.

    Returns an empty list when nothing plausible is found. Results are labelled
    as candidates: SecureBrowse does not verify authenticity from here.
    """
    match = find_brand_match(host)
    if not match or match.kind == "official":
        return []
    brand = match.brand
    return [
        {
            "brand": brand.name,
            "domain": brand.domain,
            "url": f"https://{brand.domain}/",
            "reason": match.reason,
            "label": "Possible official website",
            "verified": False,
            "note": (
                "This is a local, unverified suggestion based on the bundled brand "
                "reference list. SecureBrowse cannot confirm the destination."
            ),
        }
    ][:limit]
