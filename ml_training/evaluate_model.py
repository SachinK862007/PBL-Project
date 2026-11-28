"""Re-evaluate the installed SecureBrowse model on the held-out grouped split.

    .venv\\Scripts\\python.exe ml_training\\evaluate_model.py

Reads the artifact in ``python_engine/models`` (after verifying its SHA-256 via
the detector), regenerates the deterministic dataset, rebuilds the identical
split and prints a full report. Nothing is trained here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit

from ml_training.dataset import SEED, generate_dataset
from python_engine.detector.feature_extractor import extract_features
from python_engine.detector.ml_detector import load_predictor, status
from python_engine.detector.url_validator import validate_url

REPORT_DIR = ROOT / "ml_training" / "reports"


def main() -> int:
    print("SecureBrowse model evaluation")
    info = status()
    print(f"  model available: {info['available']}")
    if not info["available"]:
        print("  No verified model artifact is installed — nothing to evaluate.")
        print("  Train one with: .venv\\Scripts\\python.exe ml_training\\train_model.py")
        return 1

    predictor = load_predictor()
    assert predictor is not None
    print(f"  model version:   {predictor.version}")
    print(f"  trained at:      {predictor.meta.get('trained_at')}")

    urls, labels, groups = generate_dataset(size=6000, seed=SEED)
    rows, kept = [], []
    for index, url in enumerate(urls):
        validation = validate_url(url)
        if not validation.ok or validation.parsed is None:
            continue
        rows.append(extract_features(validation.parsed, url).as_vector())
        kept.append(index)

    features = np.asarray(rows, dtype=float)
    y = np.asarray([labels[i] for i in kept], dtype=int)
    g = np.asarray([groups[i] for i in kept], dtype=object)

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED)
    _, test_idx = next(splitter.split(features, y, groups=g))

    x_test, y_test = features[test_idx], y[test_idx]
    predictions = predictor._model.predict(x_test)

    cm = confusion_matrix(y_test, predictions, labels=[0, 1])
    tn, fp, fn, tp = (int(v) for v in cm.ravel())
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, predictions)), 4),
        "precision": round(float(precision_score(y_test, predictions, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, predictions, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, predictions, zero_division=0)), 4),
        "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
        "false_negative_rate": round(fn / (fn + tp), 4) if (fn + tp) else 0.0,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "n_test": len(y_test),
    }

    print(f"\n  Held-out set: {metrics['n_test']} samples (grouped by domain)")
    for key in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate"):
        print(f"    {key:<20} {metrics[key]}")
    print(f"    confusion matrix   TN={tn} FP={fp} FN={fn} TP={tp}")
    print("\n  Reminder: synthetic data. These figures are not real-world accuracy.")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "evaluation.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"\n  report -> {(REPORT_DIR / 'evaluation.json').relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
