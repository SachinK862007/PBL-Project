"""SecureBrowse analysis orchestrator.

One deterministic entry point — :func:`analyze_url` — used by the native host,
the batch endpoint and the tests. It never performs network I/O: the only inputs
are the URL string, optional DOM booleans and bundled local data.
"""

from __future__ import annotations

import time
from typing import Any

from . import blocklist, ml_detector, threat_intel
from .explanation_engine import build_explanation
from .feature_extractor import FEATURE_NAMES, extract_features
from .heuristic_engine import RULES, evaluate
from .page_signals import sanitize
from .risk_scorer import (
    BADGE_COLOR,
    BADGE_TEXT,
    ENGINE_VERSION,
    LEVEL_UNAVAILABLE,
    SCORER_VERSION,
    level_from_score,
    unavailable,
)
from .risk_scorer import (
    score as score_result,
)
from .url_normalizer import (
    redact_for_storage,
    subdomain_part,
)
from .url_validator import validate_url

MAX_URL_LENGTH = 2048
MAX_BATCH = 50


def engine_info() -> dict:
    """Static information about the detection engine and its model."""
    model = ml_detector.status()
    lists = blocklist.summary()
    return {
        "engine_version": ENGINE_VERSION,
        "scorer_version": SCORER_VERSION,
        "feature_count": len(FEATURE_NAMES),
        "feature_names": list(FEATURE_NAMES),
        "model": model,
        "heuristics": {
            "status": "active",
            "rules": len(RULES),
            "mode": "model-assisted" if model.get("available") else "heuristic-only",
        },
        "lists": {
            "blocklist_entries": lists["blocklist_entries"],
            "allowlist_entries": lists["allowlist_entries"],
        },
        "threat_intel": threat_intel.summary(),
        "network_access": False,
        "network_note": (
            "Threat-intelligence downloads fetch public feed files only. The URL being "
            "analysed, page contents, browsing history and search queries are never sent "
            "to any service, and no page is fetched during an analysis."
        ),
    }


def _analyze_validated(parsed, page_signals: dict | None, url: str) -> dict:
    started = time.perf_counter()
    features = extract_features(parsed, url)
    heuristics = evaluate(parsed, features)
    prediction = ml_detector.predict(features.as_vector())
    list_match = blocklist.check(parsed.host)
    # The threat dataset is a local file lookup: no network access happens here.
    threat_match = threat_intel.check(parsed.host)

    score = score_result(
        heuristic_score=heuristics.score,
        findings=heuristics.findings,
        ml=prediction,
        blocklist=list_match,
        page_signals=page_signals,
        threat=threat_match,
    )

    explanation = build_explanation(
        domain=parsed.host,
        score=score,
        findings=heuristics.findings,
        page_signals=page_signals,
        scheme=parsed.scheme,
        host=parsed.host,
        registrable=features.registrable,
        ml_available=prediction.available,
        blocklist_reason=(
            f"This host matches your local blocklist entry “{list_match.entry}” "
            f"({list_match.reason}). Confirmed blocklist entries cannot be overridden."
            if score.blocklisted
            else None
        ),
        threat_reason=(
            f"This host matches the confirmed threat indicator “{threat_match.get('indicator')}” "
            f"in the local threat-intelligence dataset (source: "
            f"{threat_match.get('source_name') or 'public feed'}, downloaded "
            f"{(threat_match.get('updated_at') or '')[:10] or 'previously'}). "
            "Confirmed threats are blocked before the page loads and cannot be overridden."
            if score.confirmed_threat
            else None
        ),
        # What the lookup could actually cover. A clean result and a lookup that
        # never happened must not read the same in the UI.
        threat_coverage=threat_match.get("coverage") if isinstance(threat_match, dict) else None,
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    # The raw URL (with its query string) is deliberately not echoed back: the
    # analysis has already consumed it, and query strings frequently carry
    # tokens or personal data that must not reach the UI, logs or exports.
    return {
        "url": redact_for_storage(url),
        "redacted_url": redact_for_storage(url),
        "domain": parsed.host,
        "display_host": explanation["display_host"],
        "registrable_domain": features.registrable,
        "subdomain": subdomain_part(parsed.host),
        "scheme": parsed.scheme,
        "is_ip": parsed.is_ip,
        "is_punycode": parsed.is_punycode,
        "tld": features.tld,
        "risk": score.as_dict(),
        "level": score.level,
        "label": score.label,
        "score": score.score,
        "badge": {
            "text": BADGE_TEXT[score.level],
            "color": BADGE_COLOR[score.level],
            "level": score.level,
        },
        "heuristics": {
            "score": heuristics.score,
            "penalty_total": heuristics.penalty_total,
            "bonus_total": heuristics.bonus_total,
            "findings": [finding.as_dict() for finding in heuristics.findings],
        },
        "ml": prediction.as_dict(),
        "blocklist": list_match.as_dict(),
        "threat_intel": threat_match,
        "blocked": score.blocked,
        "explanation": explanation,
        "features": features.as_dict(),
        "observations": features.observations,
        "page_notes": explanation["signals"],
        "engine": {
            "version": ENGINE_VERSION,
            "scorer_version": SCORER_VERSION,
            "timing_ms": elapsed_ms,
            "model_version": prediction.model_version,
        },
        "analysis_complete": True,
    }


def analyze_url(url: Any, page_signals: dict | None = None) -> dict:
    """Analyse one URL and always return a fully-populated result object."""
    signals = sanitize(page_signals)

    if isinstance(url, str) and len(url) > MAX_URL_LENGTH:
        result = unavailable("The URL is longer than the supported limit.")
        return {
            "url": "",
            "domain": None,
            "level": LEVEL_UNAVAILABLE,
            "label": result.label,
            "score": 0,
            "risk": result.as_dict(),
            "validation": {
                "ok": False,
                "reason_code": "too_long",
                "message": "The URL is longer than the supported limit.",
            },
            "heuristics": {"findings": [], "score": 0},
            "ml": {"available": False, "label": "unavailable"},
            "blocklist": {"matched": False, "kind": "none"},
            "threat_intel": threat_intel.no_match("Analysis was not performed."),
            "blocked": False,
            "explanation": {
                "summary": "The supplied value could not be analysed.",
                "reasons": [],
                "signals": [],
                "recommendation": (
                    "SecureBrowse could not evaluate this input. No safety claim is made."
                ),
                "limitations": ["Analysis was not performed."],
            },
            "engine": {"version": ENGINE_VERSION, "timing_ms": 0.0, "model_version": None},
            "analysis_complete": False,
        }

    validation = validate_url(url)
    if not validation.ok or validation.parsed is None:
        result = unavailable(validation.message or "The URL could not be validated.")
        return {
            "url": redact_for_storage(url) if isinstance(url, str) else "",
            "domain": None,
            "level": LEVEL_UNAVAILABLE,
            "label": result.label,
            "score": 0,
            "risk": result.as_dict(),
            "validation": validation.as_dict(),
            "heuristics": {"findings": [], "score": 0},
            "ml": {"available": False, "label": "unavailable"},
            "blocklist": {"matched": False, "kind": "none"},
            "threat_intel": threat_intel.no_match("The input was not a valid web address."),
            "blocked": False,
            "explanation": {
                "summary": "This input is not a website address SecureBrowse can evaluate.",
                "reasons": [],
                "signals": [],
                "recommendation": (
                    "Check the address and try again. Only http and https links can be analysed."
                ),
                "limitations": ["No analysis was performed, so no verdict is implied."],
            },
            "engine": {"version": ENGINE_VERSION, "timing_ms": 0.0, "model_version": None},
            "analysis_complete": False,
        }

    parsed = validation.parsed
    result = _analyze_validated(parsed, signals, url if isinstance(url, str) else parsed.original)
    result["validation"] = validation.as_dict()
    return result


def analyze_batch(urls: list[Any], page_signals: dict | None = None) -> list[dict]:
    """Analyse up to :data:`MAX_BATCH` URLs, preserving input order."""
    if not isinstance(urls, list):
        raise ValueError("urls must be a list")
    if len(urls) > MAX_BATCH:
        raise ValueError(f"at most {MAX_BATCH} URLs may be analysed at once")
    return [analyze_url(url, page_signals) for url in urls]


def sort_results(results: list[dict]) -> list[dict]:
    """Sort by level (low → caution → high → unavailable), then score desc."""
    order = {"low": 0, "caution": 1, "high": 2, "blocked": 3, "unavailable": 4}
    return sorted(
        results,
        key=lambda item: (order.get(item.get("level", "unavailable"), 3), -int(item.get("score") or 0)),
    )


__all__ = [
    "MAX_BATCH",
    "analyze_batch",
    "analyze_url",
    "engine_info",
    "level_from_score",
    "sort_results",
]
