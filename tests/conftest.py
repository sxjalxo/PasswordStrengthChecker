import pytest

from app import create_app
from config import TestConfig
from database.models import db


@pytest.fixture
def app():
    application = create_app(TestConfig)
    with application.app_context():
        yield application


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def session_db(app):
    return db
