"""Flask application for the Password Strength Checker (project guide, Step 11).

Architecture note from the guide: password evaluation happens in the browser,
so the password never leaves the user's machine during normal use.  Flask
serves the pages, keeps non-sensitive settings, and offers an optional
``POST /analyze`` endpoint for learning purposes.  Nothing here writes a
password to a log, a response, a cookie or the database.
"""

from __future__ import annotations

import json
import uuid

import click
from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from analyzer.password_checker import (
    analyze,
    as_payload,
    load_common_passwords,
)
from config import Config
from database.models import AnalysisHistory, ApplicationSettings, db
from database.seed import seed_common_passwords

VALID_THEMES = ("Light", "Dark")
VALID_STRENGTHS = ("Weak", "Medium", "Strong")

#: The only keys the browser may send to POST /history. A password is not
#: among them, and anything else is rejected outright.
ALLOWED_HISTORY_KEYS = frozenset(
    {
        "length",
        "has_uppercase",
        "has_lowercase",
        "has_number",
        "has_special_char",
        "is_common",
        "strength",
    }
)

DEFAULT_SETTINGS = {
    "theme": "Light",
    "show_suggestions": True,
    "enable_password_generator": True,
}


def create_app(config_object: type[Config] = Config) -> Flask:
    """Build and configure the application."""
    app = Flask(__name__)
    app.config.from_object(config_object)

    db.init_app(app)
    with app.app_context():
        db.create_all()

    _register_routes(app)
    _register_commands(app)
    return app


def _register_commands(app: Flask) -> None:
    @app.cli.command("seed-db")
    def seed_db() -> None:
        """Load data/common_passwords.txt into the common_passwords table."""
        inserted = seed_common_passwords()
        click.echo(f"Blocklist: inserted {inserted} new entries.")


# --- helpers ---------------------------------------------------------------


def current_session_id() -> str:
    """An anonymous per-browser id. It identifies a session, not a person."""
    if "sid" not in session:
        session["sid"] = uuid.uuid4().hex
    return session["sid"]


def current_settings() -> dict:
    """Stored preferences for this session, or the defaults."""
    stored = db.session.execute(
        db.select(ApplicationSettings).filter_by(session_id=current_session_id())
    ).scalar_one_or_none()
    if stored is None:
        return dict(DEFAULT_SETTINGS)
    return {
        "theme": stored.theme,
        "show_suggestions": stored.show_suggestions,
        "enable_password_generator": stored.enable_password_generator,
    }


def record_analysis(
    *,
    length: int,
    has_uppercase: bool,
    has_lowercase: bool,
    has_number: bool,
    has_special_char: bool,
    is_common: bool,
    strength: str,
) -> AnalysisHistory:
    """Store metadata about one analysis. The password is not a parameter."""
    row = AnalysisHistory(
        session_id=current_session_id(),
        password_length=length,
        has_uppercase=has_uppercase,
        has_lowercase=has_lowercase,
        has_number=has_number,
        has_special_char=has_special_char,
        is_common=is_common,
        strength_level=strength,
    )
    db.session.add(row)
    db.session.commit()
    return row


# --- routes ----------------------------------------------------------------


def _register_routes(app: Flask) -> None:
    @app.get("/")
    def index():
        return render_template(
            "index.html",
            settings=current_settings(),
            blocklist=json.dumps(sorted(load_common_passwords())),
        )

    @app.get("/about")
    def about():
        return render_template("about.html", settings=current_settings())

    @app.post("/analyze")
    def analyze_password():
        """Optional server-side analysis. Prefer the in-browser checker."""
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Send a JSON object with a 'password' field."), 400

        try:
            analysis = analyze(data.get("password") or "")
        except ValueError as error:
            return jsonify(error=str(error)), 400

        record_analysis(
            length=analysis.length,
            has_uppercase=analysis.has_uppercase,
            has_lowercase=analysis.has_lowercase,
            has_number=analysis.has_digit,
            has_special_char=analysis.has_special,
            is_common=analysis.is_common,
            strength=analysis.strength,
        )
        return jsonify(as_payload(analysis))

    @app.get("/history")
    def history():
        rows = (
            db.session.execute(
                db.select(AnalysisHistory)
                .filter_by(session_id=current_session_id())
                .order_by(AnalysisHistory.created_at.desc(), AnalysisHistory.id.desc())
                .limit(app.config["HISTORY_LIMIT"])
            )
            .scalars()
            .all()
        )
        return render_template("history.html", rows=rows, settings=current_settings())

    @app.post("/history")
    def record_history():
        """Record metadata produced by the in-browser checker."""
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Send a JSON object of analysis metadata."), 400

        unexpected = set(data) - ALLOWED_HISTORY_KEYS
        if unexpected:
            return (
                jsonify(
                    error="Unexpected fields: "
                    + ", ".join(sorted(unexpected))
                    + ". Never send the password itself."
                ),
                400,
            )

        strength = data.get("strength")
        if strength not in VALID_STRENGTHS:
            return jsonify(error=f"strength must be one of {VALID_STRENGTHS}."), 400

        length = data.get("length")
        if not isinstance(length, int) or not 0 < length <= 4096:
            return jsonify(error="length must be a sensible positive integer."), 400

        record_analysis(
            length=length,
            has_uppercase=bool(data.get("has_uppercase")),
            has_lowercase=bool(data.get("has_lowercase")),
            has_number=bool(data.get("has_number")),
            has_special_char=bool(data.get("has_special_char")),
            is_common=bool(data.get("is_common")),
            strength=strength,
        )
        return jsonify(recorded=True), 201

    @app.get("/settings")
    def settings_page():
        return render_template("settings.html", settings=current_settings())

    @app.post("/settings")
    def update_settings():
        theme = request.form.get("theme", "Light")
        if theme not in VALID_THEMES:
            return render_template(
                "settings.html",
                settings=current_settings(),
                error=f"Theme must be one of {VALID_THEMES}.",
            ), 400

        stored = db.session.execute(
            db.select(ApplicationSettings).filter_by(session_id=current_session_id())
        ).scalar_one_or_none()
        if stored is None:
            stored = ApplicationSettings(session_id=current_session_id())
            db.session.add(stored)

        stored.theme = theme
        stored.show_suggestions = "show_suggestions" in request.form
        stored.enable_password_generator = "enable_password_generator" in request.form
        db.session.commit()

        return redirect(url_for("settings_page"))


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
