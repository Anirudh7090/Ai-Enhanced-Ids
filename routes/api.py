"""
JSON REST API secured with JWT.

The browser dashboard uses Flask-Login sessions; this API uses bearer tokens so
external tools can request predictions and read alerts programmatically.

    POST /api/auth/login   -> { access_token }
    POST /api/predict      -> classify one or many records   (JWT)
    GET  /api/alerts       -> recent alerts                   (JWT)
    GET  /api/stats        -> model + detection statistics    (JWT)
"""
import logging
import os

from flask import Blueprint, jsonify, request
from flask_jwt_extended import create_access_token, jwt_required

from config import ML_MODELS_DIR
from extensions import db
from ml.predict import predictor
from models.alert import Alert
from models.traffic_log import TrafficLog
from models.user import User
from routes import record_prediction

log = logging.getLogger("ai-ids.api")

api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.route("/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    user = User.query.filter_by(email=email).first()
    if user is None or not user.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401
    token = create_access_token(
        identity=str(user.id), additional_claims={"role": user.role}
    )
    return jsonify({"access_token": token, "user": user.to_dict()})


@api_bp.route("/predict", methods=["POST"])
@jwt_required()
def api_predict():
    if not predictor.is_ready:
        return jsonify({"error": "Models not trained. Run seed.py."}), 503

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "JSON body required"}), 400

    # Accept either a single record object or {"records": [...]}.
    records = data.get("records") if isinstance(data, dict) and "records" in data else [data]
    if not isinstance(records, list) or not records:
        return jsonify({"error": "Provide a feature object or a 'records' list"}), 400

    model_name = (
        request.args.get("model")
        or (data.get("model") if isinstance(data, dict) else None)
        or "random_forest"
    )

    try:
        import pandas as pd

        df = pd.DataFrame(records)
        results = predictor.predict_frame(df, model_name)
        out = []
        for record, result in zip(records, results):
            _, alert = record_prediction(record, result)
            payload = {
                "predicted_label": result["predicted_label"],
                "confidence": round(result["confidence"], 4),
                "probabilities": {
                    k: round(v, 4) for k, v in result["probabilities"].items()
                },
                "model": result["model"],
                "is_attack": result["predicted_label"] != "normal",
            }
            if alert:
                payload["severity"] = alert.severity
                payload["response_action"] = alert.response_action
                payload["alert_id"] = alert.id
            out.append(payload)
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        log.exception("API predict error: %s", exc)
        return jsonify({"error": "Prediction failed"}), 500

    return jsonify({"count": len(out), "predictions": out})


@api_bp.route("/alerts", methods=["GET"])
@jwt_required()
def api_alerts():
    limit = min(request.args.get("limit", 50, type=int), 500)
    rows = Alert.query.order_by(Alert.timestamp.desc()).limit(limit).all()
    return jsonify({"count": len(rows), "alerts": [a.to_dict() for a in rows]})


@api_bp.route("/stats", methods=["GET"])
@jwt_required()
def api_stats():
    import json

    metrics = {}
    path = os.path.join(ML_MODELS_DIR, "metrics.json")
    if os.path.exists(path):
        try:
            with open(path) as fh:
                metrics = json.load(fh)
        except (ValueError, OSError):
            metrics = {}

    model_accuracy = {
        name: round(m["accuracy"], 4) for name, m in metrics.get("models", {}).items()
    }
    attack_rows = (
        db.session.query(Alert.attack_type, db.func.count(Alert.id))
        .group_by(Alert.attack_type)
        .all()
    )
    return jsonify(
        {
            "best_model": metrics.get("best_model"),
            "model_accuracy": model_accuracy,
            "total_traffic": TrafficLog.query.count(),
            "total_alerts": Alert.query.count(),
            "open_alerts": Alert.query.filter_by(status="Open").count(),
            "attack_breakdown": {k: int(v) for k, v in attack_rows},
        }
    )
