"""Turns findings into human explanations, evidence and advice.

Only observed data goes into the output. There is no certificate lookup, no
reputation service and no screenshot — so none of those can appear as evidence.
"""

from __future__ import annotations

from .brand_detector import official_candidates
from .heuristic_engine import Finding
from .risk_scorer import (
    LEVEL_BLOCKED,
    LEVEL_CAUTION,
    LEVEL_HIGH,
    LEVEL_LOW,
    LEVEL_UNAVAILABLE,
    ScoreResult,
)
from .url_normalizer import punycode_to_unicode, redact_for_storage

RECOMMENDATIONS = {
    LEVEL_LOW: (
        "No strong risk indicators were found in this address. That is not a guarantee of "
        "safety — stay alert for requests for passwords, payment details or one-time codes."
    ),
    LEVEL_CAUTION: (
        "Treat this link with caution. Do not enter passwords, payment details or verification "
        "codes until you can confirm the site is genuine, and prefer typing the address yourself."
    ),
    LEVEL_HIGH: (
        "Do not enter any personal, financial or login information on this site. Close the tab "
        "and reach the organisation through an address you already trust."
    ),
    LEVEL_BLOCKED: (
        "This address is a confirmed threat. SecureBrowse blocks it and does not offer an "
        "override. Close the tab and reach the organisation through an address you trust."
    ),
    LEVEL_UNAVAILABLE: (
        "SecureBrowse could not complete an analysis, so no safety claim is made. Treat the "
        "address as unverified and avoid entering sensitive information."
    ),
}

TONE_ORDER = {"destructive": 0, "warning": 1, "info": 2, "success": 3}


def build_summary(domain: str, score: ScoreResult, findings: list[Finding]) -> str:
    """One-sentence explanation of the classification."""
    negatives = [f for f in findings if f.penalty > 0]
    severe = [f for f in negatives if f.penalty >= 12]

    if score.level == LEVEL_UNAVAILABLE:
        return "Analysis did not complete, so no risk level is reported for this address."
    if score.confirmed_threat and score.threat:
        indicator = score.threat.get("indicator") or domain
        source_name = score.threat.get("source_name") or score.threat.get("source") or "a public feed"
        return (
            f"{domain} matches “{indicator}”, a confirmed phishing indicator in the local "
            f"threat-intelligence dataset downloaded from {source_name}."
        )
    if score.blocklisted:
        return f"{domain} matches an entry in your local blocklist and is treated as a known threat."
    if score.level == LEVEL_HIGH:
        if severe:
            return (
                f"{domain} shows {len(negatives)} risk indicator(s), including "
                f"{severe[0].label.lower()}, which points to a likely phishing attempt."
            )
        return f"{domain} shows {len(negatives)} risk indicator(s) that together suggest a high risk."
    if score.level == LEVEL_CAUTION:
        if negatives:
            return (
                f"{domain} is not clearly malicious, but {len(negatives)} indicator(s) — "
                f"starting with {negatives[0].label.lower()} — warrant caution."
            )
        return f"{domain} is on your local allowlist, so the level is held at Caution."
    if negatives:
        return (
            f"{domain} looks low risk: only minor observations were recorded "
            f"({negatives[0].label.lower()}) and none are strong phishing signals."
        )
    return (
        f"{domain} shows no structural phishing indicators in the address itself. "
        "This is not a verdict that the site is safe."
    )


def build_reasons(findings: list[Finding], limit: int = 12) -> list[dict]:
    """Ranked detection reasons with the evidence that triggered each one."""
    ranked = sorted(
        findings,
        key=lambda f: (TONE_ORDER.get(f.tone, 4), -f.penalty, f.label),
    )
    reasons: list[dict] = []
    for finding in ranked[:limit]:
        reasons.append(
            {
                "id": finding.id,
                "label": finding.label,
                "detail": finding.detail,
                "tone": finding.tone,
                "weight": finding.penalty or finding.bonus,
                "evidence": finding.evidence,
            }
        )
    return reasons


def _tone_for(penalty: int) -> str:
    if penalty >= 12:
        return "destructive"
    if penalty > 0:
        return "warning"
    return "success"


def build_signals(
    *,
    scheme: str,
    host: str,
    registrable: str,
    findings: list[Finding],
    page_signals: dict | None,
    ml_available: bool,
    threat: dict | None = None,
    threat_coverage: dict | None = None,
) -> list[dict]:
    """UI signal cards, each built from actual observations."""
    by_id = {finding.id: finding for finding in findings}

    # --- Transport ---------------------------------------------------------
    if scheme == "https":
        transport = {
            "id": "transport",
            "label": "Connection",
            "detail": "Address uses https. Certificate not verified by SecureBrowse.",
            "tone": "info",
        }
    elif scheme == "http":
        transport = {
            "id": "transport",
            "label": "Connection",
            "detail": "Address uses plain http — no transport encryption.",
            "tone": "warning",
        }
    else:
        transport = {
            "id": "transport",
            "label": "Connection",
            "detail": f"Scheme “{scheme}” — not a normal website address.",
            "tone": "warning",
        }

    # --- Domain identity ---------------------------------------------------
    identity_penalty = sum(
        by_id[key].penalty
        for key in ("H002", "H003", "H004", "H009", "H010", "H014", "H008")
        if key in by_id
    )
    identity_detail_parts: list[str] = []
    for key in ("H003", "H009", "H010", "H002", "H008"):
        if key in by_id:
            identity_detail_parts.append(by_id[key].label)
    identity = {
        "id": "identity",
        "label": "Domain identity",
        "detail": (
            "Indicators: " + ", ".join(identity_detail_parts)
            if identity_detail_parts
            else f"No impersonation indicators in “{registrable or host}”."
        ),
        "tone": _tone_for(identity_penalty),
    }

    # --- URL structure -----------------------------------------------------
    structure_penalty = sum(
        by_id[key].penalty
        for key in ("H005", "H006", "H007", "H012", "H013", "H015", "H016", "H017", "H018", "H020", "H021", "H022")
        if key in by_id
    )
    structure_labels = [
        by_id[key].label
        for key in ("H005", "H006", "H007", "H013", "H015", "H017", "H012", "H020", "H021", "H022")
        if key in by_id
    ]
    structure = {
        "id": "structure",
        "label": "URL structure",
        "detail": (
            "Indicators: " + ", ".join(structure_labels)
            if structure_labels
            else "No structural red flags (length, encoding, keywords, port)."
        ),
        "tone": _tone_for(structure_penalty),
    }

    # --- Page signals ------------------------------------------------------
    if page_signals and page_signals.get("observed"):
        page_bits: list[str] = []
        if page_signals.get("has_password_field"):
            page_bits.append("password field")
        if page_signals.get("external_form_action"):
            page_bits.append("form posts to another domain")
        if page_signals.get("cross_host_iframes"):
            page_bits.append("cross-host frames")
        page_signal = {
            "id": "page",
            "label": "Page signals",
            "detail": "Observed: " + ", ".join(page_bits) if page_bits else "No notable page signals.",
            "tone": "warning" if page_bits else "success",
        }
    else:
        page_signal = {
            "id": "page",
            "label": "Page signals",
            "detail": "Not collected for this address (no page was loaded).",
            "tone": "info",
        }

    ml_signal = {
        "id": "model",
        "label": "Local model",
        "detail": (
            "Model prediction applied." if ml_available else "Model unavailable — heuristics only."
        ),
        "tone": "info" if ml_available else "warning",
    }

    signals = [transport, identity, structure, page_signal, ml_signal]

    if isinstance(threat, dict) and threat.get("matched"):
        source_name = threat.get("source_name") or threat.get("source") or "public feed"
        updated = threat.get("updated_at")
        detail = f"Confirmed indicator “{threat.get('indicator')}” from {source_name}."
        if updated:
            detail += f" Dataset updated {updated[:10]}"
            detail += " (stale)." if threat.get("stale") else "."
        signals.insert(
            0,
            {
                "id": "threat_intel",
                "label": "Threat intelligence",
                "detail": detail,
                "tone": "destructive",
            },
        )
    else:
        # No match is not the same as "no feed": state which one actually
        # happened, and never let a missing dataset read as a clean result.
        coverage = threat_coverage or {}
        count = int(coverage.get("dataset_indicators") or 0)
        updated = str(coverage.get("dataset_updated_at") or "")[:10]
        if coverage.get("checked"):
            detail = f"Not found in {count:,} local feed indicator(s)"
            detail += f" (dataset updated {updated})." if updated else "."
            if coverage.get("dataset_stale"):
                detail += " The dataset is stale, so newer phishing sites may not be listed."
            tone = "warning" if coverage.get("dataset_stale") else "success"
        elif coverage.get("reason") == "no_dataset":
            detail = (
                "Not checked: no threat-intelligence dataset is stored on this device. "
                "Nothing is known about this address from the public feeds."
            )
            tone = "warning"
        else:
            detail = "The threat-intelligence lookup did not run for this address."
            tone = "info"
        signals.insert(
            0,
            {
                "id": "threat_intel",
                "label": "Threat intelligence",
                "detail": detail,
                "tone": tone,
            },
        )

    return signals


def _limitations(threat_coverage: dict | None) -> list[str]:
    """Static limitations plus what the feed lookup could really cover."""
    limitations = [
        "The score is a weighted indicator index, not a calibrated probability.",
        "TLS certificates and domain age are not checked, and the visited URL is never sent to any service.",
        "A low score does not prove a website is safe.",
        "Threat-intelligence coverage is limited to the public feeds currently stored on this device.",
    ]
    coverage = threat_coverage or {}
    if coverage.get("checked"):
        count = int(coverage.get("dataset_indicators") or 0)
        updated = str(coverage.get("dataset_updated_at") or "")[:10]
        limitations.append(
            f"This address was checked against {count:,} local feed indicator(s)"
            + (f" last updated {updated}" if updated else "")
            + "; not being listed does not mean the site is safe."
        )
        if coverage.get("dataset_stale"):
            limitations.append(
                "The local threat-feed dataset is stale, so recently created phishing sites "
                "may not be listed."
            )
    elif coverage.get("reason") == "no_dataset":
        limitations.append(
            "No threat-intelligence dataset is stored on this device, so this address was "
            "not checked against any phishing feed."
        )
    return limitations


def build_explanation(
    *,
    domain: str,
    score: ScoreResult,
    findings: list[Finding],
    page_signals: dict | None,
    scheme: str,
    host: str,
    registrable: str,
    ml_available: bool,
    blocklist_reason: str | None = None,
    threat_reason: str | None = None,
    threat_coverage: dict | None = None,
) -> dict:
    """Full explanation payload consumed by the popup, warning page and logs."""
    blockers = [f for f in findings if f.penalty >= 12]
    if threat_reason:
        why_blocked = threat_reason
    elif blocklist_reason:
        why_blocked = blocklist_reason
    elif score.level == LEVEL_HIGH:
        why_blocked = (
            "SecureBrowse stopped this navigation because the local analysis weighted "
            "several high-severity indicators as a likely phishing attempt."
        )
    else:
        why_blocked = None
    return {
        "summary": build_summary(domain, score, findings),
        "reasons": build_reasons(findings),
        "signals": build_signals(
            scheme=scheme,
            host=host,
            registrable=registrable,
            findings=findings,
            page_signals=page_signals,
            ml_available=ml_available,
            threat=score.threat,
            threat_coverage=threat_coverage,
        ),
        "recommendation": RECOMMENDATIONS.get(score.level, RECOMMENDATIONS[LEVEL_CAUTION]),
        "why_blocked": why_blocked,
        "critical_reasons": [f.label for f in blockers],
        "limitations": _limitations(threat_coverage),
        "redacted_url": redact_for_storage(host),
        "official_candidates": official_candidates(host),
        "display_host": punycode_to_unicode(host),
    }
