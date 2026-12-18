"""Tests for predictable-pattern detection (project guide, Step 7)."""

import pytest

from analyzer.pattern_detector import coverage_ratio, find_patterns


def kinds(password):
    return {p.kind for p in find_patterns(password)}


def test_detects_ascending_digit_sequence():
    assert "sequential_digits" in kinds("123456")


def test_detects_descending_digit_sequence():
    assert "sequential_digits" in kinds("98765")


def test_detects_ascending_letter_sequence():
    assert "sequential_letters" in kinds("abcdef")


def test_ignores_three_character_sequence():
    """A run of three is too short to be worth flagging."""
    assert "sequential_letters" not in kinds("abc")


def test_detects_sequence_inside_a_longer_password():
    """Step 7 example: abc12345 -> sequential numerical pattern."""
    assert "sequential_digits" in kinds("abc12345")


def test_detects_repeated_characters():
    assert "repeated_characters" in kinds("aaaaaa")


def test_detects_repeated_digits():
    assert "repeated_characters" in kinds("111111")


def test_detects_keyboard_sequence():
    assert "keyboard_sequence" in kinds("qwerty")


def test_detects_repeated_word():
    assert "repeated_word" in kinds("catcatcat")


def test_unpredictable_passphrase_has_no_patterns():
    assert find_patterns("River!Cloud7Garden") == []


def test_pattern_is_reported_with_the_matched_text():
    patterns = find_patterns("hello12345world")
    matches = [p.match for p in patterns]
    assert "12345" in matches


def test_short_sequence_in_a_long_phrase_has_low_coverage():
    """Step 7: do not treat a long phrase as predictable over one short run."""
    password = "River!Cloud1234Garden"
    assert coverage_ratio(password, find_patterns(password)) < 0.3


def test_fully_sequential_password_has_full_coverage():
    password = "123456"
    assert coverage_ratio(password, find_patterns(password)) == 1.0


def test_coverage_of_no_patterns_is_zero():
    assert coverage_ratio("River!Cloud7Garden", []) == 0.0


def test_empty_password_has_no_patterns():
    assert find_patterns("") == []
