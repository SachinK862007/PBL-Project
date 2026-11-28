"""Scoring thresholds, blocklist precedence and critical indicators."""

from __future__ import annotations

import pytest

from python_engine.detector.blocklist import ListMatch
from python_engine.detector.heuristic_engine import Finding
from python_engine.detector.ml_detector import Prediction
from python_engine.detector.risk_scorer import (
    LEVEL_CAUTION,
    LEVEL_HIGH,
    LEVEL_LOW,
    LEVEL_UNAVAILABLE,
    level_from_score,
    page_penalty,
    score,
    unavailable,
)

NO_ML = Prediction(
    available=False,
    label="unavailable",
    probability_phishing=None,
    safety_score=None,
    model_version=None,
)
STRONG_ML = Prediction(
    available=True,
    label="phishing",
    probability_phishing=0.97,
    safety_score=3.0,
    model_version="test",
)
NO_MATCH = ListMatch(matched=False, kind="none")
BLOCKED = ListMatch(matched=True, kind="block", entry="bad.test", reason="sample", match_type="host")
ALLOWED = ListMatch(matched=True, kind="allow", entry="good.test", reason="trusted", match_type="host")


def finding(rule_id: str, penalty: int, label: str = "x", tone: str = "warning") -> Finding:
    return Finding(id=rule_id, label=label, detail="d", tone=tone, penalty=penalty)


@pytest.mark.parametrize(
    "value,level",
    [
        (100, LEVEL_LOW),
        (70, LEVEL_LOW),
        (69, LEVEL_CAUTION),
        (40, LEVEL_CAUTION),
        (39, LEVEL_HIGH),
        (0, LEVEL_HIGH),
    ],
)
def test_level_thresholds(value, level):
    assert level_from_score(value) == level


def test_clean_heuristics_without_model_is_low():
    result = score(heuristic_score=100, findings=[], ml=NO_ML, blocklist=NO_MATCH)
    assert result.level == LEVEL_LOW
    assert result.ml_applied is False
    assert result.score == 100


def test_blocklist_entry_forces_high_and_caps_score():
    result = score(heuristic_score=95, findings=[], ml=NO_ML, blocklist=BLOCKED)
    assert result.level == LEVEL_HIGH
    assert result.blocklisted is True
    assert result.score <= 8


def test_allowlist_prevents_high_classification():
    result = score(
        heuristic_score=10, findings=[finding("H002", 25)], ml=NO_ML, blocklist=ALLOWED
    )
    assert result.level == LEVEL_CAUTION
    assert result.downgraded_by_allowlist is True


def test_critical_indicator_forces_high_and_caps_score():
    result = score(
        heuristic_score=90,
        findings=[Finding(id="H009", label="Brand lookalike", detail="d", tone="destructive", penalty=35)],
        ml=NO_ML,
        blocklist=NO_MATCH,
    )
    assert result.level == LEVEL_HIGH
    assert result.score <= 30


def test_heavy_finding_prevents_low_band():
    result = score(
        heuristic_score=85,
        findings=[finding("H003", 20, "Punycode domain", "destructive")],
        ml=NO_ML,
        blocklist=NO_MATCH,
    )
    assert result.level == LEVEL_CAUTION


def test_model_cannot_overrule_decisive_heuristics():
    result = score(heuristic_score=100, findings=[], ml=STRONG_ML, blocklist=NO_MATCH)
    assert result.ml_applied is False
    assert result.score == 100
    assert result.level == LEVEL_LOW


def test_model_assists_ambiguous_band_but_is_capped():
    result = score(
        heuristic_score=55,
        findings=[finding("H008", 10)],
        ml=STRONG_ML,
        blocklist=NO_MATCH,
    )
    assert result.ml_applied is True
    # Base 55 with a near-zero model safety score: shift is capped at -15.
    assert 40 <= result.score <= 55
    assert result.level in (LEVEL_CAUTION, LEVEL_HIGH)


def test_page_signals_are_bounded():
    penalty, notes = page_penalty(
        {
            "has_password_field": True,
            "has_login_form": True,
            "external_form_action": True,
            "cross_host_iframes": 3,
            "hidden_iframes": 2,
            "right_click_blocked": True,
            "countdown_timer": True,
        }
    )
    assert penalty <= 30
    assert len(notes) >= 5


def test_unavailable_never_scores_as_safe():
    result = unavailable("Validation failed.")
    assert result.level == LEVEL_UNAVAILABLE
    assert result.score == 0
    assert any("never treated as safe" in note for note in result.notes)
