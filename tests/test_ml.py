"""Local model integration.

These tests never require a specific accuracy. They assert the *contract*:
an absent or unverified model is reported as unavailable rather than faking a
prediction, and a genuine prediction is bounded and explainable.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from python_engine.detector.feature_extractor import FEATURE_NAMES
from python_engine.detector.url_validator import validate_url


def _detector():
    from python_engine.detector import ml_detector

    return ml_detector


def _features(url: str):
    from python_engine.detector.feature_extractor import extract_features

    result = validate_url(url)
    assert result.ok and result.parsed is not None
    return extract_features(result.parsed, url).as_vector()


def test_status_reports_availability_without_crashing():
    status = _detector().status()
    assert isinstance(status["available"], bool)
    if not status["available"]:
        assert status["note"]


def test_unavailable_model_returns_unavailable_not_benign():
    detector = _detector()
    if detector.status()["available"]:
        pytest.skip("model is installed; unavailable path not exercised")
    prediction = detector.predict(_features("https://example.com/"))
    assert prediction.available is False
    assert prediction.label == "unavailable"
    assert prediction.probability_phishing is None


def test_prediction_is_bounded_when_model_present():
    detector = _detector()
    if not detector.status()["available"]:
        pytest.skip("no verified model artifact installed")
    for url in ("https://wikipedia.org/", "http://192.0.2.4/login"):
        prediction = detector.predict(_features(url))
        assert prediction.available is True
        assert 0.0 <= prediction.probability_phishing <= 1.0
        assert 0.0 <= prediction.safety_score <= 100.0
        assert prediction.model_version


def test_integrity_failure_refuses_to_load(project_root: Path, monkeypatch, tmp_path):
    """A tampered artifact must never be unpickled."""
    detector = _detector()
    model_file = tmp_path / "phish_rf.joblib"
    meta_file = tmp_path / "model_meta.json"
    model_file.write_bytes(b"not a real model")
    meta_file.write_text(
        json.dumps({"version": "tampered", "sha256": "0" * 64, "features": list(FEATURE_NAMES)}),
        encoding="utf-8",
    )
    monkeypatch.setattr(detector, "MODEL_FILE", model_file)
    monkeypatch.setattr(detector, "META_FILE", meta_file)
    assert detector.load_predictor(force_reload=True) is None


def test_feature_order_is_part_of_the_contract(project_root: Path):
    meta_path = project_root / "python_engine" / "models" / "model_meta.json"
    if not meta_path.exists():
        pytest.skip("no model metadata present")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert tuple(meta["features"]) == FEATURE_NAMES
