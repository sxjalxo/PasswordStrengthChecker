"""Password strength analysis (project guide, Steps 4-9).

The password is examined in memory and never stored, logged or returned as
part of the result.  Scoring follows current NIST guidance: length and
blocklist matching carry the most weight, character variety is a supporting
signal rather than a requirement.
"""

from __future__ import annotations

import secrets
import string
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from analyzer.pattern_detector import Pattern, coverage_ratio, find_patterns
from analyzer.suggestions import build_suggestions

WEAK = "Weak"
MEDIUM = "Medium"
STRONG = "Strong"

BLOCKLIST_PATH = Path(__file__).resolve().parent.parent / "data" / "common_passwords.txt"

#: Length past which extra characters stop adding to the score.
LENGTH_SCORE_CAP = 24
#: Points per character, up to the cap above.
POINTS_PER_CHARACTER = 3
#: Points for each character class beyond the first.
POINTS_PER_EXTRA_CLASS = 8
#: Points removed when the whole password is made of predictable patterns.
MAX_PATTERN_PENALTY = 40

MEDIUM_SCORE = 45
STRONG_SCORE = 70
STRONG_MIN_LENGTH = 12
STRONG_MAX_COVERAGE = 0.4

SPECIAL_CHARACTERS = "!@#$%^&*()-_=+[]{};:,.?"


@dataclass(frozen=True)
class PasswordAnalysis:
    """The result of analysing one password. It never holds the password."""

    length: int
    has_uppercase: bool
    has_lowercase: bool
    has_digit: bool
    has_special: bool
    is_common: bool
    length_assessment: str
    pattern_coverage: float
    score: int
    strength: str
    patterns: list[Pattern] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)

    @property
    def character_classes(self) -> int:
        return sum(
            (self.has_uppercase, self.has_lowercase, self.has_digit, self.has_special)
        )


@lru_cache(maxsize=1)
def load_common_passwords() -> frozenset[str]:
    """Load the blocklist, skipping comments and blank lines."""
    if not BLOCKLIST_PATH.exists():
        return frozenset()
    entries = set()
    for raw in BLOCKLIST_PATH.read_text(encoding="utf-8").splitlines():
        entry = raw.strip()
        if entry and not entry.startswith("#"):
            entries.add(entry.casefold())
    return frozenset(entries)


def is_common_password(password: str) -> bool:
    """True when the whole password matches a blocklist entry (case-insensitive)."""
    return password.strip().casefold() in load_common_passwords()


def assess_length(length: int) -> str:
    """The guide's educational length bands (Step 4)."""
    if length <= 7:
        return "Weak"
    if length <= 11:
        return "Needs improvement"
    return "Evaluate further"


def _missing_classes(analysis_flags: dict[str, bool]) -> list[str]:
    labels = {
        "has_uppercase": "uppercase letters",
        "has_lowercase": "lowercase letters",
        "has_digit": "numbers",
        "has_special": "special characters",
    }
    return [label for key, label in labels.items() if not analysis_flags[key]]


def _score(length: int, classes: int, coverage: float, is_common: bool) -> int:
    score = min(length, LENGTH_SCORE_CAP) * POINTS_PER_CHARACTER
    score += (classes - 1) * POINTS_PER_EXTRA_CLASS if classes else 0
    score -= round(MAX_PATTERN_PENALTY * coverage)
    score = max(0, min(100, score))
    if is_common:
        score = min(score, 10)
    return score


def _classify(score: int, length: int, coverage: float, is_common: bool) -> str:
    if is_common:
        return WEAK
    if (
        score >= STRONG_SCORE
        and length >= STRONG_MIN_LENGTH
        and coverage < STRONG_MAX_COVERAGE
    ):
        return STRONG
    if score >= MEDIUM_SCORE:
        return MEDIUM
    return WEAK


def analyze(password: str) -> PasswordAnalysis:
    """Analyse ``password`` and return the findings.

    Raises:
        ValueError: if the password is empty.
    """
    if not password:
        raise ValueError("Password is empty - enter a password to analyse.")

    flags = {
        "has_uppercase": any(character.isupper() for character in password),
        "has_lowercase": any(character.islower() for character in password),
        "has_digit": any(character.isdigit() for character in password),
        "has_special": any(not character.isalnum() for character in password),
    }
    classes = sum(flags.values())

    patterns = find_patterns(password)
    coverage = coverage_ratio(password, patterns)
    common = is_common_password(password)

    score = _score(len(password), classes, coverage, common)
    strength = _classify(score, len(password), coverage, common)

    suggestions = build_suggestions(
        password=password,
        length=len(password),
        is_common=common,
        patterns=patterns,
        missing_classes=_missing_classes(flags),
        strength=strength,
    )

    return PasswordAnalysis(
        length=len(password),
        is_common=common,
        length_assessment=assess_length(len(password)),
        pattern_coverage=round(coverage, 3),
        score=score,
        strength=strength,
        patterns=patterns,
        suggestions=suggestions,
        **flags,
    )


def generate_password(length: int = 16) -> str:
    """Generate a random password containing all four character classes."""
    if length < 8:
        raise ValueError("Generated passwords must be at least 8 characters long.")

    pools = (
        string.ascii_uppercase,
        string.ascii_lowercase,
        string.digits,
        SPECIAL_CHARACTERS,
    )
    everything = "".join(pools)

    for _ in range(50):
        characters = [secrets.choice(pool) for pool in pools]
        characters += [
            secrets.choice(everything) for _ in range(length - len(pools))
        ]
        secrets.SystemRandom().shuffle(characters)
        candidate = "".join(characters)
        if not find_patterns(candidate):
            return candidate
    return candidate


def as_payload(analysis: PasswordAnalysis) -> dict:
    """A JSON-safe view of an analysis.

    The matched text of each pattern is deliberately left out, so the payload
    cannot carry fragments of the password into a log or a response body.
    """
    return {
        "length": analysis.length,
        "has_uppercase": analysis.has_uppercase,
        "has_lowercase": analysis.has_lowercase,
        "has_digit": analysis.has_digit,
        "has_special": analysis.has_special,
        "character_classes": analysis.character_classes,
        "is_common": analysis.is_common,
        "length_assessment": analysis.length_assessment,
        "pattern_kinds": sorted({pattern.kind for pattern in analysis.patterns}),
        "pattern_coverage": analysis.pattern_coverage,
        "score": analysis.score,
        "strength": analysis.strength,
        "suggestions": analysis.suggestions,
    }
