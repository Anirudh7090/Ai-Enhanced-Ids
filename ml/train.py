"""
Train the AI-IDS models.

Trains three classifiers (Random Forest, Decision Tree, KNN) on the synthetic
NSL-KDD-style dataset, evaluates them, selects the best by macro-F1, and saves
every artifact into ml/models/:

    random_forest.pkl   decision_tree.pkl   knn.pkl
    preprocessor.pkl    label_classes.json  metrics.json

Run standalone with:  python ml/train.py
(or via the seed script, which generates data first).
"""
from __future__ import annotations

import json
import logging
import os
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.tree import DecisionTreeClassifier

# Allow `python ml/train.py` to find sibling modules.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from ml.evaluate import comparison_table, evaluate_model  # noqa: E402
from ml.preprocess import (  # noqa: E402
    ATTACK_CLASSES,
    FEATURE_COLUMNS,
    build_preprocessor,
    split_features_labels,
)

log = logging.getLogger("ai-ids.train")

MODELS_DIR = os.path.join(os.path.dirname(__file__), "models")
DATASET_PATH = os.path.join(
    os.path.dirname(__file__), "..", "instance", "synthetic_traffic.csv"
)

MODEL_FILES = {
    "RandomForest": "random_forest.pkl",
    "DecisionTree": "decision_tree.pkl",
    "KNN": "knn.pkl",
}


def _build_models() -> dict:
    """Instantiate the three classifiers with tuned hyperparameters."""
    return {
        "RandomForest": RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            min_samples_leaf=1,
            class_weight="balanced",
            n_jobs=-1,
            random_state=42,
        ),
        "DecisionTree": DecisionTreeClassifier(
            max_depth=16,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
        ),
        "KNN": KNeighborsClassifier(
            n_neighbors=7,
            weights="distance",
            n_jobs=-1,
        ),
    }


def _aggregate_importances(preprocessor, rf_model) -> list:
    """Map one-hot/scaled feature importances back to the original columns."""
    try:
        transformed_names = preprocessor.get_feature_names_out()
    except Exception:
        return []
    importances = rf_model.feature_importances_
    agg = {col: 0.0 for col in FEATURE_COLUMNS}
    for tname, imp in zip(transformed_names, importances):
        base = tname.split("__", 1)[-1]
        match = None
        for col in FEATURE_COLUMNS:
            if base == col or base.startswith(col + "_"):
                if match is None or len(col) > len(match):
                    match = col
        if match:
            agg[match] += float(imp)
    ranked = sorted(agg.items(), key=lambda kv: kv[1], reverse=True)
    return [{"feature": k, "importance": round(v, 4)} for k, v in ranked]


def load_dataset(path: str = DATASET_PATH) -> pd.DataFrame:
    """Load the dataset CSV, generating it via seed.py if absent."""
    if os.path.exists(path):
        log.info("Loading dataset from %s", path)
        return pd.read_csv(path)
    log.info("Dataset not found; generating synthetic data…")
    from seed import generate_synthetic_data  # local import avoids a cycle

    df = generate_synthetic_data()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    df.to_csv(path, index=False)
    return df


def train_and_save(df: pd.DataFrame | None = None) -> dict:
    """Train all models on *df* (or the default dataset) and save artifacts."""
    os.makedirs(MODELS_DIR, exist_ok=True)
    if df is None:
        df = load_dataset()

    X, y = split_features_labels(df)
    labels = [c for c in ATTACK_CLASSES if c in set(y.unique())]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    preprocessor = build_preprocessor()
    X_train_t = preprocessor.fit_transform(X_train)
    X_test_t = preprocessor.transform(X_test)

    models = _build_models()
    all_metrics = {}
    print("\nTraining models…\n")
    for name, model in models.items():
        model.fit(X_train_t, y_train)
        m = evaluate_model(name, model, X_test_t, y_test, labels)
        all_metrics[name] = m
        joblib.dump(model, os.path.join(MODELS_DIR, MODEL_FILES[name]))
        print(
            f"  {name:<14} acc={m['accuracy']*100:5.2f}%  "
            f"f1(macro)={m['f1_macro']*100:5.2f}%"
        )

    # Persist the shared preprocessor and label set.
    joblib.dump(preprocessor, os.path.join(MODELS_DIR, "preprocessor.pkl"))
    with open(os.path.join(MODELS_DIR, "label_classes.json"), "w") as fh:
        json.dump(labels, fh, indent=2)

    # Pick the best model by macro-F1 (tie-break on accuracy).
    best = max(
        all_metrics.values(), key=lambda m: (m["f1_macro"], m["accuracy"])
    )["model"]

    feature_importance = _aggregate_importances(
        preprocessor, models["RandomForest"]
    )

    summary = {
        "best_model": best,
        "trained_on": len(df),
        "train_size": len(X_train),
        "test_size": len(X_test),
        "classes": labels,
        "class_distribution": {
            k: int(v) for k, v in y.value_counts().to_dict().items()
        },
        "feature_importance": feature_importance,
        "models": all_metrics,
    }
    with open(os.path.join(MODELS_DIR, "metrics.json"), "w") as fh:
        json.dump(summary, fh, indent=2)

    print("\n" + comparison_table(all_metrics))
    print(f"\nBest model: {best}")
    print(f"Artifacts saved to {MODELS_DIR}")
    return summary


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    train_and_save()
