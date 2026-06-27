"""
Shared extension instances.

Created unbound here and initialised against the app in the application factory
(app.py). Keeping them separate avoids circular imports between the app, the
models and the blueprints.
"""
from flask_cors import CORS
from flask_jwt_extended import JWTManager
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect

db = SQLAlchemy()
login_manager = LoginManager()
jwt = JWTManager()
cors = CORS()
csrf = CSRFProtect()

login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in to continue."
login_manager.login_message_category = "warning"
