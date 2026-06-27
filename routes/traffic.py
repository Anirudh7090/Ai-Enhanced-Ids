"""Traffic routes — browse analysed traffic logs and export to CSV."""
import csv
import io
import logging

from flask import (
    Blueprint,
    Response,
    current_app,
    render_template,
    request,
)
from flask_login import login_required
from sqlalchemy import or_

from models.traffic_log import TrafficLog

log = logging.getLogger("ai-ids.traffic")

traffic_bp = Blueprint("traffic", __name__, url_prefix="/traffic")


def _filtered_query():
    search = (request.args.get("q") or "").strip()
    protocol = request.args.get("protocol", "")
    query = TrafficLog.query
    if protocol:
        query = query.filter_by(protocol=protocol)
    if search:
        like = f"%{search}%"
        query = query.filter(
            or_(
                TrafficLog.src_ip.ilike(like),
                TrafficLog.dst_ip.ilike(like),
                TrafficLog.service.ilike(like),
                TrafficLog.protocol.ilike(like),
            )
        )
    return query.order_by(TrafficLog.timestamp.desc())


@traffic_bp.route("/")
@login_required
def list_traffic():
    page = request.args.get("page", 1, type=int)
    pagination = _filtered_query().paginate(
        page=page, per_page=current_app.config["PER_PAGE"], error_out=False
    )
    return render_template(
        "traffic/list.html",
        logs=pagination.items,
        pagination=pagination,
        filters={
            "q": request.args.get("q", ""),
            "protocol": request.args.get("protocol", ""),
        },
        protocols=["tcp", "udp", "icmp"],
    )


@traffic_bp.route("/export")
@login_required
def export_csv():
    """Stream the current (filtered) traffic logs as a CSV download."""
    rows = _filtered_query().limit(10000).all()

    def generate():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "id", "timestamp", "src_ip", "dst_ip", "protocol", "service",
                "duration", "src_bytes", "dst_bytes", "label", "predicted_label",
            ]
        )
        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)
        for r in rows:
            writer.writerow(
                [
                    r.id, r.timestamp.isoformat(), r.src_ip, r.dst_ip, r.protocol,
                    r.service, r.duration, r.src_bytes, r.dst_bytes, r.label,
                    r.predicted_label,
                ]
            )
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)

    return Response(
        generate(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=traffic_logs.csv"},
    )
