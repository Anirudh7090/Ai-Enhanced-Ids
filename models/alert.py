"""Alert model — one record per detected intrusion."""
import json
from datetime import datetime

from extensions import db

SEVERITIES = ("Low", "Medium", "High", "Critical")
STATUSES = ("Open", "Resolved", "False Positive")


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    src_ip = db.Column(db.String(45), nullable=False, index=True)
    dst_ip = db.Column(db.String(45), nullable=True)
    attack_type = db.Column(db.String(20), nullable=False, index=True)
    severity = db.Column(db.String(20), nullable=False, default="Medium", index=True)
    confidence_score = db.Column(db.Float, nullable=False, default=0.0)
    model_used = db.Column(db.String(40), nullable=False, default="RandomForest")
    response_action = db.Column(db.String(40), nullable=False, default="Monitor")
    status = db.Column(db.String(20), nullable=False, default="Open", index=True)
    # JSON blob of the engineered features that produced this alert.
    features_json = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    # --- Helpers ----------------------------------------------------------
    @property
    def features(self) -> dict:
        if not self.features_json:
            return {}
        try:
            return json.loads(self.features_json)
        except (ValueError, TypeError):
            return {}

    def set_features(self, data: dict) -> None:
        self.features_json = json.dumps(data, default=str)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "confidence_score": round(self.confidence_score, 4),
            "model_used": self.model_used,
            "response_action": self.response_action,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
        }

    def __repr__(self) -> str:
        return f"<Alert {self.id} {self.attack_type} {self.severity}>"
