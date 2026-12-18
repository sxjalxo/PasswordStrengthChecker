"""Tests for the Flask application (project guide, Steps 3, 10 and 11)."""

import pytest
from sqlalchemy import String, inspect

from database.models import AnalysisHistory, ApplicationSettings, db

SECRET = "Marmalade!Vortex42"


def stored_strings(application):
    """Every text value currently stored in the database."""
    values = []
    for table in db.metadata.sorted_tables:
        for row in db.session.execute(table.select()).mappings():
            values.extend(str(value) for value in row.values())
    return values


# --- Step 11: the recommended routes exist ---


def test_index_page_loads(client):
    response = client.get("/")
    assert response.status_code == 200


def test_index_page_has_a_password_field(client):
    assert b'id="password"' in client.get("/").data


def test_index_page_has_a_visibility_toggle(client):
    assert b'id="toggle-visibility"' in client.get("/").data


def test_index_page_ships_the_blocklist_for_in_browser_checking(client):
    assert b'id="blocklist"' in client.get("/").data


def test_about_page_loads(client):
    assert client.get("/about").status_code == 200


def test_history_page_loads(client):
    assert client.get("/history").status_code == 200


def test_settings_page_loads(client):
    assert client.get("/settings").status_code == 200


def test_unknown_page_returns_404(client):
    assert client.get("/nope").status_code == 404


# --- Step 11: optional server-side analysis endpoint ---


def test_analyze_returns_the_strength(client):
    response = client.post("/analyze", json={"password": "123456"})
    assert response.status_code == 200
    assert response.get_json()["strength"] == "Weak"


def test_analyze_scores_a_strong_password(client):
    response = client.post("/analyze", json={"password": "River!Cloud7Garden"})
    assert response.get_json()["strength"] == "Strong"


def test_analyze_returns_suggestions(client):
    body = client.post("/analyze", json={"password": "password"}).get_json()
    assert any("commonly used" in item for item in body["suggestions"])


def test_analyze_rejects_an_empty_password(client):
    response = client.post("/analyze", json={"password": ""})
    assert response.status_code == 400
    assert "error" in response.get_json()


def test_analyze_rejects_a_request_with_no_json(client):
    assert client.post("/analyze").status_code in (400, 415)


def test_analyze_never_echoes_the_password(client):
    response = client.post("/analyze", json={"password": SECRET})
    assert SECRET.encode() not in response.data


# --- Section 6.2 / Step 11: only non-sensitive metadata is stored ---


def test_analyze_records_one_history_row(client, app):
    client.post("/analyze", json={"password": "123456"})
    assert db.session.query(AnalysisHistory).count() == 1


def test_analyze_records_the_right_metadata(client, app):
    client.post("/analyze", json={"password": "123456"})
    row = db.session.query(AnalysisHistory).one()
    assert row.password_length == 6
    assert row.is_common is True
    assert row.strength_level == "Weak"
    assert row.has_number is True
    assert row.has_uppercase is False


def test_analyze_never_stores_the_password(client, app):
    client.post("/analyze", json={"password": SECRET})
    assert all(SECRET not in value for value in stored_strings(app))


def test_no_table_has_a_text_column_wide_enough_to_be_suspicious(app):
    """Section 6.2: no column exists to hold a password or a derived value."""
    forbidden = {"password", "password_plain", "password_value", "secret"}
    for table in db.metadata.sorted_tables:
        assert forbidden.isdisjoint({column.name for column in table.columns})


# --- metadata-only recording from the browser ---


def test_history_accepts_metadata_from_the_browser(client, app):
    response = client.post(
        "/history",
        json={
            "length": 12,
            "has_uppercase": True,
            "has_lowercase": True,
            "has_number": True,
            "has_special_char": False,
            "is_common": False,
            "strength": "Medium",
        },
    )
    assert response.status_code == 201
    assert db.session.query(AnalysisHistory).count() == 1


def test_history_rejects_a_payload_carrying_a_password(client, app):
    response = client.post(
        "/history",
        json={"length": 8, "strength": "Weak", "password": SECRET},
    )
    assert response.status_code == 400
    assert db.session.query(AnalysisHistory).count() == 0


def test_history_rejects_an_unknown_strength(client, app):
    response = client.post("/history", json={"length": 8, "strength": "Excellent"})
    assert response.status_code == 400


def test_history_page_shows_a_recorded_analysis(client):
    client.post("/analyze", json={"password": "123456"})
    page = client.get("/history").data
    assert b"Weak" in page


def test_history_page_shows_only_this_session(client, app):
    client.post("/analyze", json={"password": "River!Cloud7Garden"})
    other = client.application.test_client()
    assert b"Strong" not in other.get("/history").data


# --- Section 6.3: settings ---


def test_settings_default_to_light_theme(client):
    assert b"Light" in client.get("/settings").data


def test_settings_can_be_updated(client, app):
    response = client.post(
        "/settings",
        data={"theme": "Dark", "show_suggestions": "on"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    stored = db.session.query(ApplicationSettings).one()
    assert stored.theme == "Dark"
    assert stored.show_suggestions is True
    assert stored.enable_password_generator is False


def test_settings_survive_a_second_request(client, app):
    client.post("/settings", data={"theme": "Dark"}, follow_redirects=True)
    assert db.session.query(ApplicationSettings).count() == 1
    client.post("/settings", data={"theme": "Light"}, follow_redirects=True)
    assert db.session.query(ApplicationSettings).count() == 1


def test_settings_reject_an_unknown_theme(client):
    response = client.post("/settings", data={"theme": "Rainbow"})
    assert response.status_code == 400
