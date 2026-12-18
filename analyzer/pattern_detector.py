"""Detect predictable patterns inside a password (project guide, Step 7).

The detector deliberately ignores very short runs so that a long, otherwise
unpredictable passphrase is not condemned for containing "123" somewhere.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: A run shorter than this is too common to be meaningful on its own.
MIN_SEQUENCE_LENGTH = 4
#: "aaa" is already a repetition worth mentioning.
MIN_REPEAT_LENGTH = 3

KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")


@dataclass(frozen=True)
class Pattern:
    """One predictable stretch found inside a password."""

    kind: str
    description: str
    match: str
    start: int

    @property
    def end(self) -> int:
        return self.start + len(self.match)


def _ordered_runs(password: str, is_member) -> list[tuple[int, str]]:
    """Maximal runs where each character steps +1 or -1 from the previous one."""
    runs: list[tuple[int, str]] = []
    n = len(password)
    i = 0
    while i < n:
        end = i
        direction = 0
        while end + 1 < n:
            current, following = password[end], password[end + 1]
            if not (is_member(current) and is_member(following)):
                break
            step = ord(following.lower()) - ord(current.lower())
            if step not in (1, -1) or (direction and step != direction):
                break
            direction = step
            end += 1
        length = end - i + 1
        if length >= MIN_SEQUENCE_LENGTH and is_member(password[i]):
            runs.append((i, password[i : end + 1]))
            i = end + 1
        else:
            i += 1
    return runs


def _keyboard_runs(password: str) -> list[tuple[int, str]]:
    """Runs that walk along a QWERTY row, such as 'qwer' or 'lkjh'."""
    lowered = password.lower()
    runs: list[tuple[int, str]] = []
    n = len(lowered)
    i = 0
    while i < n:
        longest = 1
        for row in KEYBOARD_ROWS:
            position = row.find(lowered[i])
            if position == -1:
                continue
            for step in (1, -1):
                cursor, length, at = i, 1, position
                while cursor + 1 < n:
                    nxt = at + step
                    if not (0 <= nxt < len(row)) or row[nxt] != lowered[cursor + 1]:
                        break
                    at, cursor, length = nxt, cursor + 1, length + 1
                longest = max(longest, length)
        if longest >= MIN_SEQUENCE_LENGTH:
            runs.append((i, password[i : i + longest]))
            i += longest
        else:
            i += 1
    return runs


def find_patterns(password: str) -> list[Pattern]:
    """Return every predictable pattern found in ``password``, ordered by position."""
    if not password:
        return []

    patterns: list[Pattern] = []

    for start, match in _ordered_runs(password, str.isdigit):
        patterns.append(
            Pattern(
                kind="sequential_digits",
                description=f"Sequential numbers ({match})",
                match=match,
                start=start,
            )
        )

    for start, match in _ordered_runs(password, str.isalpha):
        patterns.append(
            Pattern(
                kind="sequential_letters",
                description=f"Sequential letters ({match})",
                match=match,
                start=start,
            )
        )

    for start, match in _keyboard_runs(password):
        patterns.append(
            Pattern(
                kind="keyboard_sequence",
                description=f"Keyboard sequence ({match})",
                match=match,
                start=start,
            )
        )

    for found in re.finditer(r"(.)\1{%d,}" % (MIN_REPEAT_LENGTH - 1), password):
        patterns.append(
            Pattern(
                kind="repeated_characters",
                description=f"The character {found.group(1)!r} repeats",
                match=found.group(0),
                start=found.start(),
            )
        )

    for found in re.finditer(r"(.{2,}?)\1+", password):
        chunk = found.group(1)
        if len(set(chunk)) == 1:
            continue  # already reported as a repeated character
        patterns.append(
            Pattern(
                kind="repeated_word",
                description=f"{chunk!r} repeats",
                match=found.group(0),
                start=found.start(),
            )
        )

    patterns.sort(key=lambda p: (p.start, p.kind))
    return patterns


def coverage_ratio(password: str, patterns: list[Pattern]) -> float:
    """Fraction of the password taken up by predictable patterns (0.0-1.0)."""
    if not password or not patterns:
        return 0.0
    covered: set[int] = set()
    for pattern in patterns:
        covered.update(range(pattern.start, pattern.end))
    return len(covered) / len(password)
