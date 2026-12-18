"""Turn analysis findings into plain-language advice (project guide, Step 9)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Iterable, Sequence

if TYPE_CHECKING:  # pragma: no cover - import only for type checkers
    from analyzer.pattern_detector import Pattern

#: Length below which the first piece of advice is always "make it longer".
RECOMMENDED_LENGTH = 12

#: A word (or word plus separator) followed by a short number, e.g. "Rahul@123".
PERSONAL_DETAIL = re.compile(r"^[^\d]{3,}\d{2,4}$")


def looks_like_personal_detail(password: str) -> bool:
    """Heuristic for the name/birthday + number habit the guide warns about."""
    return bool(PERSONAL_DETAIL.match(password))


def build_suggestions(
    *,
    password: str,
    length: int,
    is_common: bool,
    patterns: Sequence["Pattern"],
    missing_classes: Iterable[str],
    strength: str,
) -> list[str]:
    """Return advice for this password, most important first. Empty means 'no notes'."""
    advice: list[str] = []
    kinds = {pattern.kind for pattern in patterns}

    if is_common:
        advice.append(
            "Avoid commonly used passwords - this one appears on public "
            "password lists and would be guessed almost immediately."
        )

    if length < RECOMMENDED_LENGTH:
        advice.append(
            f"Use a longer password or passphrase - at least {RECOMMENDED_LENGTH} "
            "characters, and longer is better."
        )

    if {"sequential_digits", "sequential_letters"} & kinds:
        advice.append("Avoid sequential numbers or letters such as 1234 or abcd.")

    if "keyboard_sequence" in kinds:
        advice.append("Avoid keyboard runs such as qwerty or asdfgh.")

    if {"repeated_characters", "repeated_word"} & kinds:
        advice.append(
            "Avoid predictable repetition of the same character or word."
        )

    if looks_like_personal_detail(password):
        advice.append(
            "Avoid names, birthdays or other personal details followed by a "
            "few digits - this is one of the first combinations attackers try."
        )

    missing = list(missing_classes)
    if missing and strength != "Strong":
        advice.append(
            "Add more character variety - this password has no "
            + ", ".join(missing)
            + "."
        )

    if strength != "Strong" and not advice:
        advice.append(
            "Choose a longer, less predictable password - a passphrase of "
            "several unrelated words works well."
        )

    return advice
