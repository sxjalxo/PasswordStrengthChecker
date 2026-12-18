"""Load the text blocklist into the common_passwords table (Section 6.1)."""

from __future__ import annotations

import hashlib

from analyzer.password_checker import load_common_passwords
from analyzer.pattern_detector import find_patterns
from database.models import CommonPassword, db

#: Entries at or below this length are treated as high risk.
HIGH_RISK_LENGTH = 8

PATTERN_KINDS = {"sequential_digits", "sequential_letters", "keyboard_sequence"}


def blocklist_hash(entry: str) -> str:
    """SHA-256 of a normalised blocklist entry."""
    return hashlib.sha256(entry.strip().casefold().encode("utf-8")).hexdigest()


def categorise(entry: str) -> str:
    """Bucket an entry as Numeric, Pattern, Dictionary or Common."""
    if entry.isdigit():
        return "Numeric"
    if {pattern.kind for pattern in find_patterns(entry)} & PATTERN_KINDS:
        return "Pattern"
    if entry.isalpha():
        return "Dictionary"
    return "Common"


def risk_level(entry: str) -> str:
    """Short entries are the ones an attacker tries first."""
    return "High" if len(entry) <= HIGH_RISK_LENGTH else "Medium"


def seed_common_passwords(source: str = "data/common_passwords.txt") -> int:
    """Insert any blocklist entries the table does not already hold.

    Returns:
        The number of rows inserted.
    """
    existing = {
        row
        for row in db.session.execute(db.select(CommonPassword.password_hash)).scalars()
    }

    inserted = 0
    for entry in sorted(load_common_passwords()):
        digest = blocklist_hash(entry)
        if digest in existing:
            continue
        db.session.add(
            CommonPassword(
                password_hash=digest,
                category=categorise(entry),
                risk_level=risk_level(entry),
                source=source,
            )
        )
        existing.add(digest)
        inserted += 1

    db.session.commit()
    return inserted
