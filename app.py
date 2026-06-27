"""
AI-IDS — application entry point.

Local run:       python app.py
Production run:  gunicorn app:app   (see Procfile / README)

On startup the factory loads the three trained models into memory once so every
request reuses them (no per-request disk I/O).
"""
import logging
import os

from flask import Flask, jsonify, render_template, request

from config import BASE_DIR, get_config
from extensions import cors, csrf, db, jwt, login_manager
from ml.predict import predictor

# CSS class lookups used by templates.
SEVERITY_CLASSES = {
    "Low": "sev-low",
    "Medium": "sev-medium",
    "High": "sev-high",
    "Critical": "sev-critical",
}
STATUS_CLASSES = {
    "Open": "status-open",
    "Resolved": "status-resolved",
    "False Positive": "status-fp",
}
ATTACK_LABELS = {
    "normal": "Normal",
    "dos": "DoS / DDoS",
    "probe": "Probe",
    "r2l": "R2L",
    "u2r": "U2R",
}


def configure_logging():
    """Log to both ids.log and the console (requirement: traceability)."""
    log_path = os.path.join(BASE_DIR, "ids.log")
    handlers = [logging.FileHandler(log_path), logging.StreamHandler()]
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        handlers=handlers,
    )
    # Quiet noisy libraries.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


def create_app(config_object=None):
    configure_logging()
    log = logging.getLogger("ai-ids")

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_object or get_config())
    os.makedirs(app.instance_path, exist_ok=True)

    # --- Extensions -------------------------------------------------------
    db.init_app(app)
    login_manager.init_app(app)
    jwt.init_app(app)
    csrf.init_app(app)
    cors.init_app(app, resources={r"/api/*": {"origins": "*"}})

    # Register models + create tables if needed.
    with app.app_context():
        from models import Alert, TrafficLog, User  # noqa: F401

        try:
            db.create_all()
        except Exception as exc:  # pragma: no cover
            log.exception("create_all failed: %s", exc)

    # --- Load models into memory once ------------------------------------
    if predictor.load():
        log.info("AI-IDS models ready (%d loaded).", len(predictor.models))
    else:
        log.warning("AI-IDS models not loaded — run `python seed.py` to train them.")

    register_blueprints(app)
    register_template_helpers(app)
    register_error_handlers(app)
    return app


def register_blueprints(app):
    from routes.alerts import alerts_bp
    from routes.api import api_bp
    from routes.auth import auth_bp
    from routes.dashboard import dashboard_bp
    from routes.traffic import traffic_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(traffic_bp)
    app.register_blueprint(api_bp)
    csrf.exempt(api_bp)  # token-based, not session-CSRF


def register_template_helpers(app):
    @app.context_processor
    def inject_helpers():
        def severity_class(sev):
            return SEVERITY_CLASSES.get(sev, "sev-medium")

        def status_class(status):
            return STATUS_CLASSES.get(status, "status-open")

        def attack_label(code):
            return ATTACK_LABELS.get((code or "").lower(), code)

        from datetime import datetime

        return {
            "severity_class": severity_class,
            "status_class": status_class,
            "attack_label": attack_label,
            "app_name": "AI-IDS",
            "current_year": datetime.utcnow().year,
        }

    @app.template_filter("datetimeformat")
    def datetimeformat(value, fmt="%Y-%m-%d %H:%M"):
        if value is None:
            return "—"
        return value.strftime(fmt)

    @app.template_filter("pct")
    def pct(value):
        try:
            return f"{float(value) * 100:.1f}%"
        except (TypeError, ValueError):
            return "—"


def register_error_handlers(app):
    def wants_json():
        return request.path.startswith("/api/")

    @app.errorhandler(401)
    def unauthorized(e):
        if wants_json():
            return jsonify({"error": "Unauthorized"}), 401
        return render_template("error.html", code=401, title="Sign in required",
                               message="You need to sign in to view this page."), 401

    @app.errorhandler(403)
    def forbidden(e):
        if wants_json():
            return jsonify({"error": "Forbidden"}), 403
        return render_template("error.html", code=403, title="Forbidden",
                               message="You don't have access to this resource."), 403

    @app.errorhandler(404)
    def not_found(e):
        if wants_json():
            return jsonify({"error": "Not found"}), 404
        return render_template("error.html", code=404, title="Page not found",
                               message="We couldn't find that page."), 404

    @app.errorhandler(500)
    def server_error(e):
        db.session.rollback()
        if wants_json():
            return jsonify({"error": "Server error"}), 500
        return render_template("error.html", code=500, title="Server error",
                               message="Something went wrong on our end."), 500


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=app.config.get("DEBUG", False))
