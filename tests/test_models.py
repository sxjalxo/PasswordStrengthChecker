"""Tests for the SQLite tables (project guide, Section 6)."""

from database.models import AnalysisHistory, ApplicationSettings, CommonPassword, db
from database.seed import blocklist_hash, seed_common_passwords

# --- Section 6.1 / 6.2 / 6.3: the tables have exactly the documented columns ---


def column_names(model):
    return {column.name for column in model.__table__.columns}


def test_common_passwords_columns(app):
    assert column_names(CommonPassword) == {
        "id",
        "password_hash",
        "category",
        "risk_level",
        "source",
        "created_at",
    }


def test_analysis_history_columns(app):
    assert column_names(AnalysisHistory) == {
        "id",
        "session_id",
        "password_length",
        "has_uppercase",
        "has_lowercase",
        "has_number",
        "has_special_char",
        "is_common",
        "strength_level",
        "created_at",
    }


def test_application_settings_columns(app):
    assert column_names(ApplicationSettings) == {
        "id",
        "session_id",
        "theme",
        "show_suggestions",
        "enable_password_generator",
        "created_at",
        "updated_at",
    }


def test_analysis_history_has_no_password_column(app):
    """Section 6.2: never add a password column to this table."""
    assert "password" not in column_names(AnalysisHistory)


# --- Section 6.1: blocklist entries are stored as hashes ---


def test_blocklist_hash_is_a_sha256_hex_digest(app):
    assert len(blocklist_hash("password")) == 64


def test_blocklist_hash_normalises_case_and_spacing(app):
    assert blocklist_hash("  PASSWORD ") == blocklist_hash("password")


def test_seeding_fills_the_common_passwords_table(app):
    inserted = seed_common_passwords()
    assert inserted > 50
    assert db.session.query(CommonPassword).count() == inserted


def test_seeding_twice_does_not_duplicate_entries(app):
    first = seed_common_passwords()
    second = seed_common_passwords()
    assert second == 0
    assert db.session.query(CommonPassword).count() == first


def test_seeded_entry_can_be_looked_up_by_hash(app):
    seed_common_passwords()
    found = db.session.execute(
        db.select(CommonPassword).filter_by(password_hash=blocklist_hash("qwerty"))
    ).scalar_one_or_none()
    assert found is not None
    assert found.risk_level in ("High", "Medium")


def test_seeded_entries_are_categorised(app):
    seed_common_passwords()
    categories = {
        row.category
        for row in db.session.execute(db.select(CommonPassword)).scalars()
    }
    assert categories <= {"Common", "Numeric", "Dictionary", "Pattern"}


# --- defaults ---


def test_settings_default_to_light_theme_with_suggestions_on(app):
    settings = ApplicationSettings(session_id="abc")
    db.session.add(settings)
    db.session.commit()
    assert settings.theme == "Light"
    assert settings.show_suggestions is True
    assert settings.enable_password_generator is True


def test_history_rows_record_a_timestamp(app):
    row = AnalysisHistory(
        session_id="abc",
        password_length=8,
        has_uppercase=False,
        has_lowercase=True,
        has_number=True,
        has_special_char=False,
        is_common=True,
        strength_level="Weak",
    )
    db.session.add(row)
    db.session.commit()
    assert row.created_at is not None


# --- flask CLI command ---


def test_seed_db_command_fills_the_blocklist_table(app):
    result = app.test_cli_runner().invoke(args=["seed-db"])
    assert result.exit_code == 0, result.output
    assert db.session.query(CommonPassword).count() > 50


def test_seed_db_command_reports_what_it_inserted(app):
    result = app.test_cli_runner().invoke(args=["seed-db"])
    assert "inserted" in result.output.lower()
