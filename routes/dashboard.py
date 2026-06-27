"""Dashboard routes — analytics, charts, and the live prediction feature."""
import io
import json
import logging
import os
from collections import Counter, OrderedDict
from datetime import datetime, timedelta

import pandas as pd
from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import login_required
from sqlalchemy import func

from config import ML_MODELS_DIR
from extensions import db
from ml.predict import predictor
from ml.preprocess import (
    CATEGORICAL_DEFAULTS,
    CATEGORICAL_FEATURES,
    FLAGS,
    NUMERIC_FEATURES,
    PROTOCOLS,
    SERVICES,
)
from models.alert import Alert
from models.traffic_log import TrafficLog
from routes import record_prediction

log = logging.getLogger("ai-ids.dashboard")

dashboard_bp = Blueprint("dashboard", __name__)


def load_metrics() -> dict:
    """Read the saved training metrics, or return an empty structure."""
    path = os.path.join(ML_MODELS_DIR, "metrics.json")
    if not os.path.exists(path):
        return {}
    try:
        with open(path) as fh:
            return json.load(fh)
    except (ValueError, OSError):
        return {}


def _example_record() -> dict:
    """A benign-looking default record to pre-fill the manual form."""
    return {
        "duration": 0, "src_bytes": 491, "dst_bytes": 2032, "land": 0,
        "wrong_fragment": 0, "urgent": 0, "hot": 0, "num_failed_logins": 0,
        "logged_in": 1, "num_compromised": 0, "count": 8, "srv_count": 8,
        "serror_rate": 0.0, "rerror_rate": 0.0,
        "protocol_type": "tcp", "service": "http", "flag": "SF",
    }


def _chart_data() -> dict:
    """Assemble the JSON payloads for the dashboard charts."""
    # Attack-type distribution (from alerts).
    attack_rows = (
        db.session.query(Alert.attack_type, func.count(Alert.id))
        .group_by(Alert.attack_type)
        .all()
    )
    attack_dist = {k: int(v) for k, v in attack_rows}

    # Protocol breakdown (from traffic logs).
    proto_rows = (
        db.session.query(TrafficLog.protocol, func.count(TrafficLog.id))
        .group_by(TrafficLog.protocol)
        .all()
    )
    proto_dist = {(k or "other"): int(v) for k, v in proto_rows}

    # Alerts over the last 7 days.
    today = datetime.utcnow().date()
    days = OrderedDict()
    for i in range(6, -1, -1):
        d = today - timedelta(days=i)
        days[d.isoformat()] = 0
    recent_alerts = Alert.query.filter(
        Alert.timestamp >= datetime.combine(today - timedelta(days=6), datetime.min.time())
    ).all()
    for a in recent_alerts:
        key = a.timestamp.date().isoformat()
        if key in days:
            days[key] += 1

    return {
        "attack_dist": attack_dist,
        "proto_dist": proto_dist,
        "alerts_over_time": {"labels": list(days.keys()), "data": list(days.values())},
    }


@dashboard_bp.route("/")
@dashboard_bp.route("/dashboard")
@login_required
def index():
    try:
        total_traffic = TrafficLog.query.count()
        total_alerts = Alert.query.count()
        open_alerts = Alert.query.filter_by(status="Open").count()
        detection_rate = (total_alerts / total_traffic * 100) if total_traffic else 0.0
        recent = Alert.query.order_by(Alert.timestamp.desc()).limit(5).all()
        charts = _chart_data()
    except Exception as exc:
        log.exception("Dashboard load error: %s", exc)
        flash("Could not load dashboard data.", "error")
        total_traffic = total_alerts = open_alerts = 0
        detection_rate = 0.0
        recent = []
        charts = {"attack_dist": {}, "proto_dist": {}, "alerts_over_time": {"labels": [], "data": []}}

    metrics = load_metrics()
    return render_template(
        "dashboard/index.html",
        stats={
            "total_traffic": total_traffic,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "detection_rate": round(detection_rate, 1),
        },
        recent=recent,
        charts=charts,
        metrics=metrics,
        models_ready=predictor.is_ready,
        numeric_features=NUMERIC_FEATURES,
        protocols=PROTOCOLS,
        services=SERVICES,
        flags=FLAGS,
        example=_example_record(),
        prediction=None,
    )


@dashboard_bp.route("/predict", methods=["POST"])
@login_required
def predict():
    """Handle a single manual prediction from the dashboard form."""
    if not predictor.is_ready:
        flash("Models are not trained yet. Run `python seed.py` first.", "error")
        return redirect(url_for("dashboard.index"))

    record = {}
    for feat in NUMERIC_FEATURES:
        record[feat] = request.form.get(feat, 0)
    for feat in CATEGORICAL_FEATURES:
        record[feat] = request.form.get(feat, CATEGORICAL_DEFAULTS[feat])
    model_name = request.form.get("model", "random_forest")
    src_ip = request.form.get("src_ip") or None
    dst_ip = request.form.get("dst_ip") or None

    try:
        result = predictor.predict_one(record, model_name)
        _, alert = record_prediction(record, result, src_ip, dst_ip)
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        log.exception("Prediction error: %s", exc)
        flash("Prediction failed. Check the input values.", "error")
        return redirect(url_for("dashboard.index"))

    # Re-render the dashboard with the prediction result attached.
    total_traffic = TrafficLog.query.count()
    total_alerts = Alert.query.count()
    open_alerts = Alert.query.filter_by(status="Open").count()
    detection_rate = (total_alerts / total_traffic * 100) if total_traffic else 0.0
    return render_template(
        "dashboard/index.html",
        stats={
            "total_traffic": total_traffic,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "detection_rate": round(detection_rate, 1),
        },
        recent=Alert.query.order_by(Alert.timestamp.desc()).limit(5).all(),
        charts=_chart_data(),
        metrics=load_metrics(),
        models_ready=True,
        numeric_features=NUMERIC_FEATURES,
        protocols=PROTOCOLS,
        services=SERVICES,
        flags=FLAGS,
        example=record,
        prediction={
            "result": result,
            "alert_id": alert.id if alert else None,
            "is_attack": result["predicted_label"] != "normal",
        },
    )


@dashboard_bp.route("/predict-csv", methods=["POST"])
@login_required
def predict_csv():
    """Batch prediction from an uploaded CSV of traffic records."""
    if not predictor.is_ready:
        flash("Models are not trained yet. Run `python seed.py` first.", "error")
        return redirect(url_for("dashboard.index"))

    file = request.files.get("file")
    if not file or file.filename == "":
        flash("Choose a CSV file to analyze.", "error")
        return redirect(url_for("dashboard.index"))
    if not file.filename.lower().endswith(".csv"):
        flash("Please upload a .csv file.", "error")
        return redirect(url_for("dashboard.index"))

    try:
        df = pd.read_csv(io.StringIO(file.stream.read().decode("utf-8", errors="ignore")))
    except Exception as exc:
        log.exception("CSV parse error: %s", exc)
        flash("Could not read that CSV file.", "error")
        return redirect(url_for("dashboard.index"))

    if df.empty:
        flash("That CSV had no rows.", "error")
        return redirect(url_for("dashboard.index"))

    model_name = request.form.get("model", "random_forest")
    try:
        # Batch-process: one transform/predict pass over the whole frame.
        results = predictor.predict_frame(df, model_name)
        alerts_created = 0
        rows = df.to_dict(orient="records")
        for record, result in zip(rows, results):
            _, alert = record_prediction(record, result)
            if alert:
                alerts_created += 1
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        log.exception("Batch prediction error: %s", exc)
        flash("Batch prediction failed. Check the CSV columns.", "error")
        return redirect(url_for("dashboard.index"))

    counts = Counter(r["predicted_label"] for r in results)
    flash(
        f"Analyzed {len(results)} records — {alerts_created} alert(s) raised. "
        f"Breakdown: {dict(counts)}",
        "success",
    )
    return redirect(url_for("alerts.list_alerts"))
