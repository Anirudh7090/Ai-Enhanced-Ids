"""TrafficLog model — one record per analysed network traffic flow."""
from datetime import datetime

from extensions import db


class TrafficLog(db.Model):
    __tablename__ = "traffic_logs"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    src_ip = db.Column(db.String(45), nullable=True, index=True)
    dst_ip = db.Column(db.String(45), nullable=True)
    protocol = db.Column(db.String(10), nullable=True, index=True)
    service = db.Column(db.String(30), nullable=True)
    duration = db.Column(db.Float, nullable=True)
    src_bytes = db.Column(db.Integer, nullable=True)
    dst_bytes = db.Column(db.Integer, nullable=True)
    # Ground-truth label if known (from a labelled dataset), else None.
    label = db.Column(db.String(20), nullable=True)
    # What the model predicted for this record.
    predicted_label = db.Column(db.String(20), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "service": self.service,
            "duration": self.duration,
            "src_bytes": self.src_bytes,
            "dst_bytes": self.dst_bytes,
            "label": self.label,
            "predicted_label": self.predicted_label,
            "created_at": self.created_at.isoformat(),
        }

    def __repr__(self) -> str:
        return f"<TrafficLog {self.id} {self.protocol} {self.predicted_label}>"
