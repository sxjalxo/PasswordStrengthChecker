"""SQLite tables for the Password Strength Checker (project guide, Section 6).

None of these tables stores a password. ``analysis_history`` deliberately has
no password column, no encrypted password column and no password-derived
value: it records only the shape of the password that was analysed.
"""

from __future__ import annotations

from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


db = SQLAlchemy(model_class=Base)


def _now() -> datetime:
    return datetime.now(timezone.utc)


class CommonPassword(db.Model):
    """Section 6.1 - known common or predictable entries, stored as hashes.

    Hashing is only a way to represent blocklist entries here. It does not
    make a small dictionary confidential: anyone can hash the same list.
    """

    __tablename__ = "common_passwords"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    password_hash: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    category: Mapped[str] = mapped_column(String(50), nullable=False, default="Common")
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="High")
    source: Mapped[str] = mapped_column(
        String(255), nullable=False, default="data/common_passwords.txt"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=_now
    )


class AnalysisHistory(db.Model):
    """Section 6.2 - non-sensitive metadata about one analysis."""

    __tablename__ = "analysis_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    password_length: Mapped[int] = mapped_column(Integer, nullable=False)
    has_uppercase: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_lowercase: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_number: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_special_char: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    is_common: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    strength_level: Mapped[str] = mapped_column(String(20), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=_now
    )


class ApplicationSettings(db.Model):
    """Section 6.3 - per-session application preferences."""

    __tablename__ = "application_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[str] = mapped_column(
        String(100), unique=True, index=True, nullable=False
    )
    theme: Mapped[str] = mapped_column(String(20), nullable=False, default="Light")
    show_suggestions: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    enable_password_generator: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=_now, onupdate=_now
    )
