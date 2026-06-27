"""
SQLAlchemy models package.

Importing the models here means a single ``from models import ...`` pulls in
everything and guarantees every table is registered before ``db.create_all()``.
"""
from extensions import db, login_manager
from models.alert import SEVERITIES, STATUSES, Alert
from models.traffic_log import TrafficLog
from models.user import User

__all__ = ["User", "Alert", "TrafficLog", "SEVERITIES", "STATUSES"]


@login_manager.user_loader
def load_user(user_id: str):
    """Flask-Login callback: turn a stored id back into a User."""
    return db.session.get(User, int(user_id))
