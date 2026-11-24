"""Risk scoring.

The score is a 0–100 indicator index, **not** a calibrated probability:

* 100 means "no risk indicators observed in the data SecureBrowse has".
* 0 means "as many indicators as this engine can detect are present".

Because the score is a weighted total of observable indicators, it is fully
explainable; every point deducted comes from a named finding that the UI shows.
"""

from __future__ import annotations

from dataclasses import dataclass

from .blocklist import ListMatch
from .heuristic_engine import Finding
from .ml_detector import Prediction

ENGINE_VERSION = "1.0.0"
SCORER_VERSION = "1.0.0"

LEVEL_LOW = "low"
LEVEL_CAUTION = "caution"
LEVEL_HIGH = "high"
LEVEL_UNAVAILABLE = "unavailable"

LEVEL_LABELS = {
    LEVEL_LOW: "Low Risk",
    LEVEL_CAUTION: "Caution",
    LEVEL_HIGH: "High Risk",
    LEVEL_UNAVAILABLE: "Analysis Unavailable",
}

BADGE_TEXT = {
    LEVEL_LOW: "OK",
    LEVEL_CAUTION: "!",
    LEVEL_HIGH: "!!",
    LEVEL_UNAVAILABLE: "?",
}

BADGE_COLOR = {
    LEVEL_LOW: "#1f9d63",
    LEVEL_CAUTION: "#c98a12",
    LEVEL_HIGH: "#c8382b",
    LEVEL_UNAVAILABLE: "#6b7280",
}

LOW_THRESHOLD = 70
CAUTION_THRESHOLD = 40

# The model assists ambiguous cases only.
#
# Outside the decisive band the heuristic total already speaks for itself, so a
# single model probability is not allowed to overrule explainable evidence. Inside
# the band the model may shift the score by at most ML_MAX_SHIFT points, which
# keeps results stable while still using the trained classifier.
DECISIVE_LOW = 35
DECISIVE_HIGH = 75
ML_MAX_SHIFT = 15.0

# Indicators that are, on their own, strong enough to justify a High Risk result.
# Each is a concrete observation (never a guess): a lookalike brand label, a brand
# name pushed into a subdomain of an unrelated domain, or an "@" that hides the
# real destination. Everything else accumulates normally.
CRITICAL_FINDING_IDS = frozenset({"H005", "H009", "H010"})
CRITICAL_SCORE_CAP = 30

# Page-signal penalties are small: DOM observations are supportive evidence,
# never the primary basis for a verdict.
PAGE_SIGNAL_PENALTY = {
    "password_field": 6,
    "login_form": 4,
    "external_form_action": 12,
    "cross_host_iframes": 6,
    "hidden_iframes": 6,
    "right_click_blocked": 3,
    "countdown_timer": 4,
}


@dataclass
class ScoreResult:
    score: int
    level: str
    label: str
    heuristic_score: int
    ml_safety: float | None
    ml_applied: bool
    page_penalty: int
    blocklisted: bool
    allowlisted: bool
    downgraded_by_allowlist: bool
    notes: list[str]

    def as_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "label": self.label,
            "heuristic_score": self.heuristic_score,
            "ml_safety": round(self.ml_safety, 2) if self.ml_safety is not None else None,
            "ml_applied": self.ml_applied,
            "page_penalty": self.page_penalty,
            "blocklisted": self.blocklisted,
            "allowlisted": self.allowlisted,
            "downgraded_by_allowlist": self.downgraded_by_allowlist,
            "notes": self.notes,
            "weights": {
                "mode": "model-assisted" if self.ml_applied else "heuristic-only",
                "max_model_shift": ML_MAX_SHIFT,
            },
            "thresholds": {"low": LOW_THRESHOLD, "caution": CAUTION_THRESHOLD},
            "score_kind": "indicator_index",
            "calibrated_probability": False,
        }


def level_from_score(score: float) -> str:
    if score >= LOW_THRESHOLD:
        return LEVEL_LOW
    if score >= CAUTION_THRESHOLD:
        return LEVEL_CAUTION
    return LEVEL_HIGH


def page_penalty(page_signals: dict | None) -> tuple[int, list[str]]:
    """Convert sanitised DOM observations into a bounded penalty."""
    if not page_signals:
        return 0, []
    penalty = 0
    notes: list[str] = []
    if page_signals.get("has_password_field"):
        penalty += PAGE_SIGNAL_PENALTY["password_field"]
        notes.append("The page contains a password field.")
    if page_signals.get("has_login_form"):
        penalty += PAGE_SIGNAL_PENALTY["login_form"]
        notes.append("The page contains a login form.")
    if page_signals.get("external_form_action"):
        penalty += PAGE_SIGNAL_PENALTY["external_form_action"]
        notes.append(
            "A form on the page submits to a different domain "
            f"(“{page_signals.get('external_form_host') or 'unrelated host'}”)."
        )
    if int(page_signals.get("cross_host_iframes", 0)) > 0:
        penalty += PAGE_SIGNAL_PENALTY["cross_host_iframes"]
        notes.append("The page embeds frames from other hosts.")
    if int(page_signals.get("hidden_iframes", 0)) > 0:
        penalty += PAGE_SIGNAL_PENALTY["hidden_iframes"]
        notes.append("The page contains hidden frames.")
    if page_signals.get("right_click_blocked"):
        penalty += PAGE_SIGNAL_PENALTY["right_click_blocked"]
        notes.append("The page blocks the right-click menu.")
    if page_signals.get("countdown_timer"):
        penalty += PAGE_SIGNAL_PENALTY["countdown_timer"]
        notes.append("The page shows an urgency countdown.")
    return min(penalty, 30), notes


def score(
    *,
    heuristic_score: int,
    findings: list[Finding],
    ml: Prediction,
    blocklist: ListMatch,
    page_signals: dict | None = None,
) -> ScoreResult:
    """Combine all signals into the final explainable score and level."""
    notes: list[str] = []
    dom_penalty, dom_notes = page_penalty(page_signals)
    notes.extend(dom_notes)

    heuristic_only = float(heuristic_score) - dom_penalty
    ml_available = bool(ml.available and ml.safety_score is not None)
    ml_applied = False
    basic = float(heuristic_score)

    if not ml_available:
        notes.append(
            "Heuristic-only score: no local model prediction was applied, so the ML "
            "component is excluded rather than assumed safe."
        )
    elif heuristic_only < DECISIVE_LOW or heuristic_only > DECISIVE_HIGH:
        notes.append(
            "The heuristic result was decisive, so the model's opinion was recorded but not "
            "allowed to change the score."
        )
    else:
        ml_applied = True
        # Map 0–100 safety to −ML_MAX_SHIFT … +ML_MAX_SHIFT.
        shift = ((float(ml.safety_score) - 50.0) / 50.0) * ML_MAX_SHIFT
        basic = float(heuristic_score) + shift
        notes.append(
            f"Model assistance applied: the local model reported a phishing probability of "
            f"{ml.probability_phishing:.3f}, shifting the indicator score by "
            f"{shift:+.1f} points (capped at ±{ML_MAX_SHIFT:.0f})."
        )

    raw = basic - dom_penalty

    blocklisted = blocklist.matched and blocklist.kind == "block"
    allowlisted = blocklist.matched and blocklist.kind == "allow"

    score_value = max(0, min(100, round(raw)))
    if blocklisted:
        # A confirmed local blocklist entry always wins over every other signal.
        score_value = min(score_value, 8)
        notes.append(
            f"This host is on your local blocklist entry “{blocklist.entry}”. "
            "Confirmed blocklist threats cannot be overridden."
        )
    if allowlisted:
        notes.append(
            f"“{blocklist.entry}” is on your local allowlist. Allowlisting lowers the "
            "level to Caution at most and never enables an automatic block."
        )

    level = level_from_score(score_value)
    downgraded = False
    if blocklisted:
        level = LEVEL_HIGH
    elif allowlisted and level == LEVEL_HIGH:
        level = LEVEL_CAUTION
        downgraded = True

    heavy = [f for f in findings if f.penalty >= 12]
    if level == LEVEL_LOW and heavy:
        # A handful of individually severe indicators should never present as low risk.
        level = LEVEL_CAUTION
        notes.append(
            "Level raised to Caution because at least one high-severity indicator fired "
            "even though the weighted total stayed in the low band."
        )

    critical = [f for f in findings if f.id in CRITICAL_FINDING_IDS]
    if critical and not allowlisted:
        if level != LEVEL_HIGH:
            level = LEVEL_HIGH
        score_value = min(score_value, CRITICAL_SCORE_CAP)
        notes.append(
            "Level set to High Risk because a decisive impersonation indicator fired: "
            + ", ".join(sorted({f.label for f in critical}))
            + "."
        )

    return ScoreResult(
        score=score_value,
        level=level,
        label=LEVEL_LABELS[level],
        heuristic_score=heuristic_score,
        ml_safety=ml.safety_score if ml_applied else None,
        ml_applied=ml_applied,
        page_penalty=dom_penalty,
        blocklisted=blocklisted,
        allowlisted=allowlisted,
        downgraded_by_allowlist=downgraded,
        notes=notes,
    )


def unavailable(reason: str) -> ScoreResult:
    """Score object used when validation failed or analysis could not run."""
    return ScoreResult(
        score=0,
        level=LEVEL_UNAVAILABLE,
        label=LEVEL_LABELS[LEVEL_UNAVAILABLE],
        heuristic_score=0,
        ml_safety=None,
        ml_applied=False,
        page_penalty=0,
        blocklisted=False,
        allowlisted=False,
        downgraded_by_allowlist=False,
        notes=[reason, "No verdict is implied. A failed analysis is never treated as safe."],
    )
