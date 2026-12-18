"""The in-browser analyser must agree with the Python one.

The guide asks for evaluation inside the browser so the password never
reaches the server.  That means the logic exists twice, so these tests run
the JavaScript under Node and compare every field against Python.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from analyzer.password_checker import analyze, as_payload

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "tests" / "js" / "parity.mjs"

CORPUS = [
    "123456",
    "password",
    "admin123",
    "qwerty",
    "Rahul@123",
    "River!Cloud7Garden",
    "correct horse battery staple",
    "Hello@123",
    "xK7!q",
    "abc12345",
    "abcdefghijklmnop",
    "aaaaaaaaaaaaaaaaaaaa",
    "catcatcat",
    "Treeee!!!!999",
    "mangosalsa",
    "P@ssw0rd",
    "trustno1",
    "Summer2024!",
    "qazwsx",
    "River!Cloud1234Garden",
    "a",
    "ab",
    "zzz",
    "  spaced  out  ",
    "Pässwörd¡Düna2024",
    "987654321",
    "lkjhgfdsa",
    "MyDogIsNamedRex2019",
    "correcthorsebatterystaple",
    "1q2w3e4r",
]

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")


@pytest.fixture(scope="module")
def browser_results():
    result = subprocess.run(
        [NODE, str(HARNESS)],
        input=json.dumps(CORPUS),
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize("password", CORPUS, ids=range(len(CORPUS)))
def test_browser_and_server_agree_on_the_verdict(password, browser_results):
    assert browser_results[password]["strength"] == analyze(password).strength


@pytest.mark.parametrize("password", CORPUS, ids=range(len(CORPUS)))
def test_browser_and_server_agree_on_the_score(password, browser_results):
    assert browser_results[password]["score"] == analyze(password).score


@pytest.mark.parametrize("password", CORPUS, ids=range(len(CORPUS)))
def test_browser_and_server_agree_on_the_flags(password, browser_results):
    expected = as_payload(analyze(password))
    actual = browser_results[password]
    for field in (
        "length",
        "has_uppercase",
        "has_lowercase",
        "has_digit",
        "has_special",
        "is_common",
        "length_assessment",
        "pattern_kinds",
    ):
        assert actual[field] == expected[field], field


@pytest.mark.parametrize("password", CORPUS, ids=range(len(CORPUS)))
def test_browser_and_server_agree_on_the_suggestions(password, browser_results):
    expected = analyze(password).suggestions
    assert browser_results[password]["suggestions"] == expected


@pytest.mark.parametrize("password", CORPUS, ids=range(len(CORPUS)))
def test_browser_and_server_agree_on_pattern_coverage(password, browser_results):
    expected = analyze(password).pattern_coverage
    assert abs(browser_results[password]["pattern_coverage"] - expected) < 0.002
