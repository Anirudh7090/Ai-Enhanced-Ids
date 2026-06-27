"""Model evaluation helpers — security-relevant classification metrics."""
from __future__ import annotations

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def evaluate_model(name: str, model, X_test, y_test, labels) -> dict:
    """Compute a compact metrics dict for a fitted classifier."""
    y_pred = model.predict(X_test)

    metrics = {
        "model": name,
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision_macro": float(
            precision_score(y_test, y_pred, average="macro", zero_division=0)
        ),
        "recall_macro": float(
            recall_score(y_test, y_pred, average="macro", zero_division=0)
        ),
        "f1_macro": float(
            f1_score(y_test, y_pred, average="macro", zero_division=0)
        ),
        "confusion_matrix": confusion_matrix(y_test, y_pred, labels=labels).tolist(),
        "labels": list(labels),
        "report": classification_report(
            y_test, y_pred, labels=labels, zero_division=0, output_dict=True
        ),
    }
    return metrics


def comparison_table(all_metrics: dict) -> str:
    """Render a plain-text comparison table across models."""
    header = f"{'Model':<18}{'Accuracy':>10}{'Precision':>11}{'Recall':>9}{'F1':>8}"
    lines = [header, "-" * len(header)]
    for name, m in all_metrics.items():
        lines.append(
            f"{m['model']:<18}"
            f"{m['accuracy']*100:>9.2f}%"
            f"{m['precision_macro']*100:>10.2f}%"
            f"{m['recall_macro']*100:>8.2f}%"
            f"{m['f1_macro']*100:>7.2f}%"
        )
    return "\n".join(lines)
