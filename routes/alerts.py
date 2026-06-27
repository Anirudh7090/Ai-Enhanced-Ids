"""Alerts routes — list, filter, inspect, and triage detected intrusions."""
import logging
from datetime import datetime

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import login_required

from extensions import db
from models.alert import SEVERITIES, STATUSES, Alert
from ml.preprocess import ATTACK_CLASSES

log = logging.getLogger("ai-ids.alerts")

alerts_bp = Blueprint("alerts", __name__, url_prefix="/alerts")


@alerts_bp.route("/")
@login_required
def list_alerts():
    attack = request.args.get("attack_type", "")
    severity = request.args.get("severity", "")
    status = request.args.get("status", "")
    date_from = request.args.get("from", "")
    date_to = request.args.get("to", "")
    page = request.args.get("page", 1, type=int)

    query = Alert.query
    if attack:
        query = query.filter_by(attack_type=attack)
    if severity:
        query = query.filter_by(severity=severity)
    if status:
        query = query.filter_by(status=status)
    # Date range (inclusive) on the alert timestamp.
    for raw, op in ((date_from, "from"), (date_to, "to")):
        if raw:
            try:
                dt = datetime.strptime(raw, "%Y-%m-%d")
                if op == "from":
                    query = query.filter(Alert.timestamp >= dt)
                else:
                    query = query.filter(
                        Alert.timestamp < dt.replace(hour=23, minute=59, second=59)
                    )
            except ValueError:
                pass

    pagination = query.order_by(Alert.timestamp.desc()).paginate(
        page=page, per_page=current_app.config["PER_PAGE"], error_out=False
    )

    return render_template(
        "alerts/list.html",
        alerts=pagination.items,
        pagination=pagination,
        attack_classes=[c for c in ATTACK_CLASSES if c != "normal"],
        severities=SEVERITIES,
        statuses=STATUSES,
        filters={
            "attack_type": attack,
            "severity": severity,
            "status": status,
            "from": date_from,
            "to": date_to,
        },
    )


@alerts_bp.route("/<int:alert_id>")
@login_required
def detail(alert_id):
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        abort(404)
    # Sort the per-class probabilities for the breakdown bars.
    probs = alert.features.get("probabilities", {}) if alert.features else {}
    probs_sorted = sorted(probs.items(), key=lambda kv: kv[1], reverse=True)
    # Other alerts from the same source IP for context.
    related = (
        Alert.query.filter(Alert.src_ip == alert.src_ip, Alert.id != alert.id)
        .order_by(Alert.timestamp.desc())
        .limit(5)
        .all()
    )
    return render_template(
        "alerts/detail.html",
        alert=alert,
        probs_sorted=probs_sorted,
        related=related,
    )


@alerts_bp.route("/<int:alert_id>/status", methods=["POST"])
@login_required
def update_status(alert_id):
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        abort(404)
    new_status = request.form.get("status", "")
    if new_status not in STATUSES:
        flash("Unknown status.", "error")
        return redirect(url_for("alerts.detail", alert_id=alert_id))
    try:
        alert.status = new_status
        db.session.commit()
        flash(f"Alert #{alert.id} marked {new_status}.", "success")
    except Exception as exc:
        db.session.rollback()
        log.exception("Status update error: %s", exc)
        flash("Could not update the alert.", "error")
    return redirect(url_for("alerts.detail", alert_id=alert_id))
