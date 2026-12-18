"""Application configuration (project guide, Step 11)."""

import os


class Config:
    """Settings for normal use."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-change-before-deploying")

    # A relative SQLite path is resolved against Flask's instance folder,
    # which gives instance/database.db as the guide's structure expects.
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///database.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # The session cookie carries an anonymous id only, never a password.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    #: Number of history rows shown on /history.
    HISTORY_LIMIT = 25


class TestConfig(Config):
    """Settings for the test suite: an in-memory database, nothing on disk."""

    TESTING = True
    SECRET_KEY = "testing-only"
    SQLALCHEMY_DATABASE_URI = "sqlite://"
