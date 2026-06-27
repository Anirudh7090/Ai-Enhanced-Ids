"""Routes package: shared helpers used across the blueprints."""
from __future__ import annotations

import logging
import random
from datetime import datetime

from extensions import db
from ml.predict import assess_threat, predictor
from models.alert import Alert
from models.traffic_log import TrafficLog

log = logging.getLogger("ai-ids.routes")


def random_ip() -> str:
    """A plausible-looking source IP for synthetic/manual records."""
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def record_prediction(
    record: dict,
    result: dict,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    persist_traffic: bool = True,
):
    """Persist a prediction as a TrafficLog and, if malicious, an Alert.

    *record* is the raw feature dict, *result* is the predictor output. Returns
    ``(traffic_log, alert_or_none)``. Caller is responsible for committing.
    """
    src_ip = src_ip or record.get("src_ip") or random_ip()
    dst_ip = dst_ip or record.get("dst_ip") or random_ip()
    predicted = result["predicted_label"]
    confidence = result["confidence"]

    traffic = None
    if persist_traffic:
        traffic = TrafficLog(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=str(record.get("protocol_type", "tcp")),
            service=str(record.get("service", "other")),
            duration=_safe_float(record.get("duration")),
            src_bytes=_safe_int(record.get("src_bytes")),
            dst_bytes=_safe_int(record.get("dst_bytes")),
            label=str(record["label"]).lower() if record.get("label") else None,
            predicted_label=predicted,
        )
        db.session.add(traffic)

    alert = None
    if predicted != "normal":
        # Count recent alerts from this source to drive escalation.
        repeat_count = Alert.query.filter_by(src_ip=src_ip).count()
        severity, action = assess_threat(predicted, confidence, repeat_count)
        alert = Alert(
            src_ip=src_ip,
            dst_ip=dst_ip,
            attack_type=predicted,
            severity=severity or "Medium",
            confidence_score=confidence,
            model_used=result.get("model", "RandomForest"),
            response_action=action,
            status="Open",
        )
        alert.set_features({**record, "probabilities": result.get("probabilities", {})})
        db.session.add(alert)

    return traffic, alert


def _safe_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _safe_int(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None
