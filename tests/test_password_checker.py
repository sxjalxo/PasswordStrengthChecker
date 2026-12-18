"""Tests for the password analyser (project guide, Steps 4-9 and 12)."""

import pytest

from analyzer.password_checker import (
    MEDIUM,
    STRONG,
    WEAK,
    analyze,
    assess_length,
    generate_password,
    is_common_password,
    load_common_passwords,
)

# --- input validation (Step 12: "Enter empty password -> validation message") ---


def test_empty_password_is_rejected():
    with pytest.raises(ValueError):
        analyze("")


def test_rejection_explains_the_problem():
    with pytest.raises(ValueError, match="empty"):
        analyze("")


# --- Step 4: length checking ---


def test_length_band_for_very_short_password():
    assert assess_length(5) == "Weak"


def test_length_band_for_eight_characters():
    assert assess_length(9) == "Needs improvement"


def test_length_band_for_twelve_characters():
    assert assess_length(13) == "Evaluate further"


def test_length_band_for_fifteen_plus_characters():
    assert assess_length(16) == "Evaluate further"


# --- Step 5: character analysis (worked example from the guide) ---


def test_character_analysis_of_hello_at_123():
    result = analyze("Hello@123")
    assert result.length == 9
    assert result.has_uppercase is True
    assert result.has_lowercase is True
    assert result.has_digit is True
    assert result.has_special is True


def test_reports_absent_character_classes():
    result = analyze("mangosalsa")
    assert result.has_lowercase is True
    assert result.has_uppercase is False
    assert result.has_digit is False
    assert result.has_special is False


# --- Step 6: common password detection ---


def test_blocklist_is_loaded_from_the_data_file():
    assert len(load_common_passwords()) > 50


def test_blocklist_skips_comments():
    assert not any(entry.startswith("#") for entry in load_common_passwords())


def test_common_password_is_detected():
    assert is_common_password("password") is True


def test_common_password_detection_normalises_input():
    assert is_common_password("  PASSWORD  ") is True


def test_unique_password_is_not_common():
    assert is_common_password("River!Cloud7Garden") is False


def test_common_password_is_always_weak():
    result = analyze("password")
    assert result.is_common is True
    assert result.strength == WEAK


# --- Step 8 / Step 12: strength classification ---


@pytest.mark.parametrize("password", ["123456", "password", "admin123", "qwerty"])
def test_known_weak_passwords_are_weak(password):
    assert analyze(password).strength == WEAK


def test_short_random_password_is_weak():
    assert analyze("xK7!q").strength == WEAK


def test_name_with_predictable_suffix_is_not_strong():
    assert analyze("Rahul@123").strength in (WEAK, MEDIUM)


def test_long_unpredictable_password_is_strong():
    assert analyze("River!Cloud7Garden").strength == STRONG


def test_long_passphrase_is_strong():
    assert analyze("correct horse battery staple").strength == STRONG


def test_long_predictable_password_is_not_strong():
    result = analyze("abcdefghijklmnop")
    assert result.patterns != []
    assert result.strength != STRONG


def test_long_repeated_password_is_not_strong():
    assert analyze("aaaaaaaaaaaaaaaaaaaa").strength != STRONG


def test_one_short_sequence_does_not_sink_a_long_passphrase():
    assert analyze("River!Cloud1234Garden").strength == STRONG


@pytest.mark.parametrize(
    "password", ["a", "123456", "Rahul@123", "correct horse battery staple"]
)
def test_score_stays_within_zero_and_one_hundred(password):
    assert 0 <= analyze(password).score <= 100


# --- Step 11: the password itself is never retained ---


def test_analysis_does_not_keep_the_password():
    result = analyze("River!Cloud7Garden")
    assert not hasattr(result, "password")
    assert "River!Cloud7Garden" not in repr(result)


# --- Step 12: edge cases ---


def test_unicode_input_is_handled():
    assert analyze("Pässwörd¡Düna2024").length == 17


def test_spaces_are_part_of_the_password():
    assert analyze("a b c").length == 5


def test_leading_and_trailing_spaces_are_preserved():
    assert analyze(" hunter2 ").length == 9


# --- Step 9: improvement suggestions ---


def test_short_password_is_told_to_grow():
    suggestions = " ".join(analyze("xK7!q").suggestions).lower()
    assert "longer" in suggestions


def test_common_password_is_called_out():
    suggestions = " ".join(analyze("password").suggestions).lower()
    assert "commonly used" in suggestions


def test_sequence_is_called_out():
    suggestions = " ".join(analyze("abc12345").suggestions).lower()
    assert "sequential" in suggestions


def test_repetition_is_called_out():
    suggestions = " ".join(analyze("Treeee!!!!999").suggestions).lower()
    assert "repetition" in suggestions


def test_missing_character_variety_is_called_out():
    suggestions = " ".join(analyze("mangosalsa").suggestions).lower()
    assert "uppercase" in suggestions


def test_strong_password_needs_no_suggestions():
    assert analyze("River!Cloud7Garden").suggestions == []


# --- optional feature: password generator ---


def test_generated_password_has_the_requested_length():
    assert len(generate_password(20)) == 20


def test_generated_password_is_strong():
    assert analyze(generate_password(16)).strength == STRONG


def test_generated_passwords_are_not_identical():
    assert generate_password(16) != generate_password(16)


def test_generator_refuses_an_unusably_short_length():
    with pytest.raises(ValueError):
        generate_password(3)


def test_name_with_digits_is_called_out_as_personal_information():
    suggestions = " ".join(analyze("Rahul@123").suggestions).lower()
    assert "personal details" in suggestions


def test_unrelated_words_are_not_called_out_as_personal_information():
    suggestions = " ".join(analyze("mangosalsa").suggestions).lower()
    assert "personal details" not in suggestions
