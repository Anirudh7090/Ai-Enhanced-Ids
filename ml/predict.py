"""
Inference engine for AI-IDS.

Loads the trained models and the shared preprocessor once and keeps them in
memory (the app calls ``predictor.load()`` on startup). Also holds the security
rule layer that turns a raw model prediction into a severity and a recommended
response action.
"""
from __future__ import annotations

import json
import logging
import os

import joblib
import numpy as np
import pandas as pd

from ml.preprocess import coerce_schema

log = logging.getLogger("ai-ids.predict")

MODELS_DIR = os.path.join(os.path.dirname(__file__), "models")

# Friendly name -> artifact file.
MODEL_FILES = {
    "random_forest": "random_forest.pkl",
    "decision_tree": "decision_tree.pkl",
    "knn": "knn.pkl",
}
MODEL_DISPLAY = {
    "random_forest": "RandomForest",
    "decision_tree": "DecisionTree",
    "knn": "KNN",
}

# Severity ladder (low -> high) used when escalating.
SEVERITY_LADDER = ["Low", "Medium", "High", "Critical"]

# Baseline severity per attack class.
BASE_SEVERITY = {
    "dos": "High",
    "probe": "Medium",
    "r2l": "High",
    "u2r": "Critical",
}


def _bump(severity: str, steps: int = 1) -> str:
    """Raise a severity by *steps* rungs, capped at Critical."""
    try:
        idx = SEVERITY_LADDER.index(severity)
    except ValueError:
        idx = 1
    return SEVERITY_LADDER[min(idx + steps, len(SEVERITY_LADDER) - 1)]


def assess_threat(attack_type: str, confidence: float, repeat_count: int = 0):
    """Apply the rule layer on top of the ML output.

    Returns ``(severity, response_action)``. ``attack_type == 'normal'`` yields
    ``(None, 'Monitor')`` — no alert is warranted.
    """
    attack_type = (attack_type or "").lower()
    if attack_type == "normal":
        return None, "Monitor"

    severity = BASE_SEVERITY.get(attack_type, "Medium")

    # High-confidence detections are treated more seriously.
    if confidence >= 0.90:
        severity = _bump(severity, 1)

    # Repeated alerts from the same source escalate further.
    if repeat_count >= 3:
        severity = _bump(severity, 1)

    # Map class + severity to a concrete response.
    if attack_type == "dos":
        action = "Block IP" if confidence >= 0.85 else "Throttle Traffic"
    elif attack_type == "probe":
        action = "Escalate to SOC" if repeat_count >= 3 else "Monitor"
    elif attack_type == "u2r":
        action = "Block IP"
    elif attack_type == "r2l":
        action = "Escalate to SOC"
    else:
        action = "Monitor"

    if severity == "Critical":
        action = "Escalate to SOC"
    return severity, action


class Predictor:
    """Holds the preprocessor + models in memory for fast repeated inference."""

    def __init__(self):
        self.preprocessor = None
        self.models = {}
        self.labels = []
        self._loaded = False

    @property
    def is_ready(self) -> bool:
        return self._loaded

    def load(self) -> bool:
        """Load artifacts from disk. Returns True on success, False if missing."""
        pre_path = os.path.join(MODELS_DIR, "preprocessor.pkl")
        labels_path = os.path.join(MODELS_DIR, "label_classes.json")
        if not (os.path.exists(pre_path) and os.path.exists(labels_path)):
            log.warning(
                "Model artifacts not found in %s — run `python seed.py` first.",
                MODELS_DIR,
            )
            self._loaded = False
            return False
        try:
            self.preprocessor = joblib.load(pre_path)
            with open(labels_path) as fh:
                self.labels = json.load(fh)
            self.models = {}
            for key, fname in MODEL_FILES.items():
                fpath = os.path.join(MODELS_DIR, fname)
                if os.path.exists(fpath):
                    self.models[key] = joblib.load(fpath)
            self._loaded = bool(self.models)
            if self._loaded:
                log.info("Loaded %d models into memory.", len(self.models))
            return self._loaded
        except Exception as exc:  # pragma: no cover - defensive
            log.exception("Failed to load models: %s", exc)
            self._loaded = False
            return False

    def _resolve(self, model_name: str | None) -> str:
        if model_name and model_name in self.models:
            return model_name
        if "random_forest" in self.models:
            return "random_forest"
        return next(iter(self.models))

    def predict_frame(self, df: pd.DataFrame, model_name: str | None = None) -> list:
        """Predict on a dataframe of raw records.

        Returns a list of dicts: ``{predicted_label, confidence, probabilities,
        model}`` — one per input row.
        """
        if not self._loaded:
            raise RuntimeError("Models are not loaded. Run training (python seed.py).")

        key = self._resolve(model_name)
        model = self.models[key]
        X = coerce_schema(df)
        Xt = self.preprocessor.transform(X)

        preds = model.predict(Xt)
        results = []
        if hasattr(model, "predict_proba"):
            proba = model.predict_proba(Xt)
            classes = list(model.classes_)
            for i, pred in enumerate(preds):
                row_proba = {
                    cls: float(proba[i][j]) for j, cls in enumerate(classes)
                }
                results.append(
                    {
                        "predicted_label": str(pred),
                        "confidence": float(max(proba[i])),
                        "probabilities": row_proba,
                        "model": MODEL_DISPLAY.get(key, key),
                    }
                )
        else:  # pragma: no cover - all our models support proba
            for pred in preds:
                results.append(
                    {
                        "predicted_label": str(pred),
                        "confidence": 1.0,
                        "probabilities": {str(pred): 1.0},
                        "model": MODEL_DISPLAY.get(key, key),
                    }
                )
        return results

    def predict_one(self, record: dict, model_name: str | None = None) -> dict:
        """Convenience wrapper for a single feature dict."""
        df = pd.DataFrame([record])
        return self.predict_frame(df, model_name)[0]


# Module-level singleton shared across the app.
predictor = Predictor()
