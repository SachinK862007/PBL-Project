"""Local machine-learning detector.

The model is a scikit-learn Random Forest trained by ``ml_training/train_model.py``
on an openly generated synthetic dataset. This module refuses to load an
artifact whose SHA-256 does not match the recorded metadata, because a joblib
file is a pickle and a tampered pickle can execute code.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from pathlib import Path

from .feature_extractor import FEATURE_NAMES

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_FILE = MODELS_DIR / "phish_rf.joblib"
META_FILE = MODELS_DIR / "model_meta.json"

_lock = threading.Lock()
_cache: MLPredictor | None = None


@dataclass
class Prediction:
    available: bool
    label: str  # "phishing" | "benign" | "unavailable"
    probability_phishing: float | None
    safety_score: float | None
    model_version: str | None
    reason: str | None = None

    def as_dict(self) -> dict:
        return {
            "available": self.available,
            "label": self.label,
            "probability_phishing": (
                round(self.probability_phishing, 4)
                if self.probability_phishing is not None
                else None
            ),
            "safety_score": (
                round(self.safety_score, 2) if self.safety_score is not None else None
            ),
            "model_version": self.model_version,
            "reason": self.reason,
            "feature_count": len(FEATURE_NAMES),
        }


UNAVAILABLE = Prediction(
    available=False,
    label="unavailable",
    probability_phishing=None,
    safety_score=None,
    model_version=None,
    reason="No local model artifact is installed.",
)


class MLPredictor:
    """Loaded Random Forest plus its metadata."""

    def __init__(self, model, meta: dict):
        self._model = model
        self.meta = meta

    @property
    def version(self) -> str:
        return str(self.meta.get("version", "unknown"))

    def predict_vector(self, vector: list[float]) -> Prediction:
        try:
            probabilities = self._model.predict_proba([vector])[0]
            classes = list(self._model.classes_)
        except Exception as exc:  # pragma: no cover - defensive
            return Prediction(
                available=False,
                label="unavailable",
                probability_phishing=None,
                safety_score=None,
                model_version=self.version,
                reason=f"Model inference failed: {type(exc).__name__}",
            )
        # class 1 == phishing (training convention)
        phish = float(probabilities[classes.index(1)]) if 1 in classes else 0.0
        return Prediction(
            available=True,
            label="phishing" if phish >= 0.5 else "benign",
            probability_phishing=phish,
            safety_score=(1.0 - phish) * 100.0,
            model_version=self.version,
            reason=None,
        )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_predictor(force_reload: bool = False) -> MLPredictor | None:
    """Load and verify the local model. Returns ``None`` when unavailable."""
    global _cache
    with _lock:
        if _cache is not None and not force_reload:
            return _cache
        if not MODEL_FILE.exists() or not META_FILE.exists():
            _cache = None
            return None
        try:
            meta = json.loads(META_FILE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            _cache = None
            return None
        expected = str(meta.get("sha256", "")).lower()
        if len(expected) != 64:
            _cache = None
            return None
        if _sha256(MODEL_FILE) != expected:
            # Integrity failure: never unpickle an unexpected artifact.
            _cache = None
            return None
        try:
            import joblib  # imported lazily so tests can run without it

            model = joblib.load(MODEL_FILE)
        except Exception:
            _cache = None
            return None
        features = meta.get("features")
        if isinstance(features, list) and tuple(features) != FEATURE_NAMES:
            # Feature order changed since training: refuse to guess.
            _cache = None
            return None
        _cache = MLPredictor(model=model, meta=meta)
        return _cache


def status() -> dict:
    """Model status for the popup and health check (no paths exposed)."""
    predictor = load_predictor()
    if predictor is None:
        return {
            "available": False,
            "version": None,
            "trained_at": None,
            "dataset": None,
            "note": "Model artifact missing, unreadable or failed its integrity check.",
        }
    meta = predictor.meta
    return {
        "available": True,
        "version": predictor.version,
        "trained_at": meta.get("trained_at"),
        "dataset": meta.get("dataset"),
        "algorithm": meta.get("algorithm"),
        "n_estimators": meta.get("n_estimators"),
        "note": meta.get("caveat"),
    }


def predict(feature_vector: list[float]) -> Prediction:
    predictor = load_predictor()
    if predictor is None:
        return UNAVAILABLE
    return predictor.predict_vector(feature_vector)
