"""Command-line Password Strength Checker.

Usage:
    python main.py                 analyse a password typed invisibly
    python main.py --show          analyse a password typed in plain sight
    python main.py --generate 20   generate a strong password and analyse it
    python main.py --json          print the analysis as JSON

The password is held in memory only: it is never written to a file, a log,
a database or the terminal, and it is not accepted as a command-line
argument (that would leave it in your shell history).
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from analyzer.password_checker import (
    STRONG_MIN_LENGTH,
    PasswordAnalysis,
    analyze,
    as_payload,
    generate_password,
)

METER_WIDTH = 20
PASSED = "Passed"
REVIEW = "Review"


def strength_meter(score: int) -> str:
    """An ASCII strength bar, e.g. '[##########----------]'."""
    filled = round(score / 100 * METER_WIDTH)
    return "[" + "#" * filled + "-" * (METER_WIDTH - filled) + "]"


def _check(label: str, passed: bool, detail: str) -> str:
    return f"  {label:<24} {PASSED if passed else REVIEW:<7} {detail}"


def format_report(analysis: PasswordAnalysis) -> str:
    """Render an analysis as the text equivalent of the guide's strength meter."""
    yes_no = lambda present: "yes" if present else "no"  # noqa: E731

    lines = [
        "",
        f"  Password strength       {analysis.strength}",
        f"  {strength_meter(analysis.score)}  {analysis.score}/100",
        "",
        "  Password analysis",
        _check(
            "Length requirement",
            analysis.length >= STRONG_MIN_LENGTH,
            f"{analysis.length} characters ({analysis.length_assessment})",
        ),
        _check(
            "Common password check",
            not analysis.is_common,
            "found on the blocklist" if analysis.is_common else "not on the blocklist",
        ),
        _check(
            "Predictable patterns",
            not analysis.patterns,
            ", ".join(pattern.description for pattern in analysis.patterns)
            or "none found",
        ),
        "",
        "  Character types",
        f"    uppercase {yes_no(analysis.has_uppercase)}"
        f" | lowercase {yes_no(analysis.has_lowercase)}"
        f" | numbers {yes_no(analysis.has_digit)}"
        f" | special {yes_no(analysis.has_special)}",
    ]

    if analysis.suggestions:
        lines += ["", "  Suggestions"]
        lines += [f"    - {suggestion}" for suggestion in analysis.suggestions]
    else:
        lines += ["", "  No changes suggested."]

    lines.append("")
    return "\n".join(lines)


def as_dict(analysis: PasswordAnalysis) -> dict:
    """A JSON-safe view of the analysis (shared with the web application)."""
    return as_payload(analysis)


def _use_utf8(stream) -> None:
    """Read and write UTF-8 regardless of the system code page (Windows)."""
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")


def read_password(show: bool) -> str:
    """Read one password from the terminal (hidden unless ``show`` is set)."""
    if not sys.stdin.isatty():
        _use_utf8(sys.stdin)
        return sys.stdin.readline().rstrip("\r\n")
    if show:
        return input("Password: ")
    return getpass.getpass("Password (hidden): ")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="password-strength-checker",
        description="Check how strong a password is, and how to improve it.",
    )
    parser.add_argument(
        "--show",
        action="store_true",
        help="show the password while typing (default: hidden)",
    )
    parser.add_argument(
        "--generate",
        nargs="?",
        type=int,
        const=16,
        metavar="LENGTH",
        help="generate a strong random password (default length 16) and analyse it",
    )
    parser.add_argument(
        "--json", action="store_true", help="print the analysis as JSON"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _use_utf8(sys.stdout)

    if args.generate is not None:
        try:
            password = generate_password(args.generate)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"Generated password: {password}")
    else:
        try:
            password = read_password(args.show)
        except (KeyboardInterrupt, EOFError):
            print()
            return 0

    try:
        analysis = analyze(password)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    finally:
        del password

    if args.json:
        print(json.dumps(as_dict(analysis), indent=2))
    else:
        print(format_report(analysis))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
