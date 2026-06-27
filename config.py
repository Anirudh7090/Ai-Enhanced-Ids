"""
Configuration for AI-IDS.

Every environment-specific value is read from environment variables (loaded
from a local .env file in development via python-dotenv). The same code runs on
SQLite locally and on PostgreSQL in production by changing DATABASE_URL only.
"""
import os
from datetime import timedelta

from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

# Where trained model artifacts live (.pkl files + metrics).
ML_MODELS_DIR = os.path.join(BASE_DIR, "ml", "models")


class Config:
    """Base configuration shared across environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-me")
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", SECRET_KEY)
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=12)

    # Database. Default: SQLite file in instance/.
    _default_sqlite = "sqlite:///" + os.path.join(BASE_DIR, "instance", "ids.db")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", _default_sqlite)
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Sessions / cookies
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV", "development") == "production"

    # CSRF token valid for the life of the session.
    WTF_CSRF_TIME_LIMIT = None

    # Uploads (CSV batch prediction)
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB

    # Pagination
    PER_PAGE = 25


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False


def get_config():
    env = os.environ.get("FLASK_ENV", "development").lower()
    return ProductionConfig if env == "production" else DevelopmentConfig
