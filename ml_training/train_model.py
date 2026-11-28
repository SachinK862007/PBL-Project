"""Train SecureBrowse's local Random Forest URL classifier.

Run with the project virtual environment only::

    .venv\\Scripts\\python.exe ml_training\\train_model.py

Outputs
-------
``python_engine/models/phish_rf.joblib``   the trained model
``python_engine/models/model_meta.json``   version, metrics, feature order, SHA-256
``ml_training/reports/metrics.json``       full evaluation report

Splitting is **grouped by registrable domain** so the same host can never appear
in both the training and test sets — without that, a model can memorise a domain
and report a falsely optimistic score.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit

from ml_training.dataset import SEED, generate_dataset
from python_engine.detector.feature_extractor import FEATURE_NAMES, extract_features
from python_engine.detector.url_validator import validate_url

MODEL_DIR = ROOT / "python_engine" / "models"
REPORT_DIR = ROOT / "ml_training" / "reports"
MODEL_PATH = MODEL_DIR / "phish_rf.joblib"
META_PATH = MODEL_DIR / "model_meta.json"
MODEL_VERSION = "synthetic-rf-v1"

N_ESTIMATORS = 220
MAX_DEPTH = 14
MIN_SAMPLES_LEAF = 2


def featurise(urls):
    """Extract feature vectors, skipping anything the validator rejects."""
    rows, indices = [], []
    for index, url in enumerate(urls):
        validation = validate_url(url)
        if not validation.ok or validation.parsed is None:
            continue
        features = extract_features(validation.parsed, url)
        rows.append(features.as_vector())
        indices.append(index)
    return np.asarray(rows, dtype=float), indices


def metrics_block(y_true, y_pred) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(v) for v in cm.ravel())
    total = tn + fp + fn + tp
    fpr = (fp / (fp + tn)) if (fp + tn) else 0.0
    fnr = (fn / (fn + tp)) if (fn + tp) else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": {
            "labels": ["benign(0)", "phishing(1)"],
            "matrix": [[tn, fp], [fn, tp]],
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "true_positive": tp,
            "n": total,
        },
    }


def main() -> int:
    started = datetime.now(timezone.utc)
    print("SecureBrowse model training")
    print(f"  scikit-learn {__import__('sklearn').__version__} / numpy {np.__version__}")

    urls, labels, groups = generate_dataset(size=6000, seed=SEED)
    features, kept = featurise(urls)
    y = np.asarray([labels[i] for i in kept], dtype=int)
    g = np.asarray([groups[i] for i in kept], dtype=object)
    print(f"  samples: {len(urls)} generated, {len(kept)} analysable, {len(FEATURE_NAMES)} features")

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED)
    train_idx, test_idx = next(splitter.split(features, y, groups=g))
    if set(g[train_idx]) & set(g[test_idx]):
        raise SystemExit("Domain leakage detected between train and test splits; aborting.")

    model = RandomForestClassifier(
        n_estimators=N_ESTIMATORS,
        max_depth=MAX_DEPTH,
        min_samples_leaf=MIN_SAMPLES_LEAF,
        class_weight="balanced_subsample",
        random_state=SEED,
        n_jobs=-1,
    )
    model.fit(features[train_idx], y[train_idx])

    train_pred = model.predict(features[train_idx])
    test_pred = model.predict(features[test_idx])

    train_metrics = metrics_block(y[train_idx], train_pred)
    test_metrics = metrics_block(y[test_idx], test_pred)

    importances = sorted(
        (
            {"feature": name, "importance": round(float(value), 5)}
            for name, value in zip(FEATURE_NAMES, model.feature_importances_, strict=True)
        ),
        key=lambda item: item["importance"],
        reverse=True,
    )

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    import joblib

    joblib.dump(model, MODEL_PATH, compress=3)
    digest = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()

    report = {
        "model_version": MODEL_VERSION,
        "algorithm": "RandomForestClassifier",
        "hyperparameters": {
            "n_estimators": N_ESTIMATORS,
            "max_depth": MAX_DEPTH,
            "min_samples_leaf": MIN_SAMPLES_LEAF,
            "class_weight": "balanced_subsample",
            "random_state": SEED,
        },
        "dataset": {
            "kind": "synthetic-template-generated",
            "samples_generated": len(urls),
            "samples_analysable": len(kept),
            "train": len(train_idx),
            "test": len(test_idx),
            "split": "GroupShuffleSplit by registrable domain (leak-free)",
            "generator_seed": SEED,
        },
        "train_metrics": train_metrics,
        "test_metrics": test_metrics,
        "feature_importance": importances,
        "caveat": (
            "Trained on synthetic URLs generated from templates. These metrics describe "
            "separation of the generated patterns only and must not be reported as "
            "real-world phishing detection accuracy."
        ),
        "generated_at": started.isoformat(),
    }
    (REPORT_DIR / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    meta = {
        "version": MODEL_VERSION,
        "algorithm": "RandomForestClassifier",
        "n_estimators": N_ESTIMATORS,
        "features": list(FEATURE_NAMES),
        "dataset": "synthetic-template-generated (ml_training/dataset.py)",
        "trained_at": started.isoformat(),
        "sha256": digest,
        "metrics": test_metrics,
        "caveat": report["caveat"],
    }
    META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print("\n  Test metrics (grouped split, synthetic data):")
    for key in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate"):
        print(f"    {key:<20} {test_metrics[key]}")
    cm = test_metrics["confusion_matrix"]
    print(f"    confusion matrix   TN={cm['true_negative']} FP={cm['false_positive']} "
          f"FN={cm['false_negative']} TP={cm['true_positive']}")
    print(f"\n  model  -> {MODEL_PATH.relative_to(ROOT)}")
    print(f"  meta   -> {META_PATH.relative_to(ROOT)}")
    print(f"  sha256 -> {digest}")
    print(f"  elapsed: {(datetime.now(timezone.utc) - started).total_seconds():.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
