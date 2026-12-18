"""Tests for the command-line report (project guide, Step 10 in text form)."""

import json
import subprocess
import sys
from pathlib import Path

from analyzer.password_checker import analyze
from main import format_report, strength_meter

ROOT = Path(__file__).resolve().parent.parent


def test_report_shows_the_strength():
    assert "Weak" in format_report(analyze("123456"))


def test_report_shows_the_score_out_of_one_hundred():
    assert "/100" in format_report(analyze("River!Cloud7Garden"))


def test_report_shows_the_length():
    assert "18" in format_report(analyze("River!Cloud7Garden"))


def test_report_lists_the_three_checks():
    report = format_report(analyze("abc12345"))
    assert "Length requirement" in report
    assert "Common password check" in report
    assert "Predictable patterns" in report


def test_report_marks_a_failed_check():
    assert "Review" in format_report(analyze("abc12345"))


def test_report_marks_a_passed_check():
    assert "Passed" in format_report(analyze("River!Cloud7Garden"))


def test_report_includes_suggestions():
    assert "commonly used" in format_report(analyze("password"))


def test_report_never_contains_the_password():
    password = "Zebra!Mountain9Lamp"
    assert password not in format_report(analyze(password))


def test_meter_is_empty_for_the_lowest_score():
    assert "#" not in strength_meter(0)


def test_meter_is_full_for_the_highest_score():
    assert strength_meter(100).count("#") == 20


def test_meter_is_half_full_midway():
    assert strength_meter(50).count("#") == 10


# --- Step 12: the application handles Unicode input correctly ---


def test_cli_reads_utf8_from_stdin():
    result = subprocess.run(
        [sys.executable, "main.py", "--json"],
        input="Pässwörd¡Düna2024".encode("utf-8"),
        capture_output=True,
        cwd=ROOT,
    )
    assert json.loads(result.stdout)["length"] == 17


def test_cli_prints_a_report_containing_unicode():
    result = subprocess.run(
        [sys.executable, "main.py"],
        input="ööööabc".encode("utf-8"),
        capture_output=True,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
