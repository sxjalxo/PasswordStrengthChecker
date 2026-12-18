# Password Strength Checker

A cybersecurity web application that evaluates how strong a password is and
explains how to improve it. It checks length, character variety, presence on a
common-password blocklist and predictable patterns, classifies the password as
**Weak**, **Medium** or **Strong**, and lists concrete improvements.

Built from the project guide (Sections 5 and 6, Steps 1–12). It ships as both a
Flask web application and a command-line tool.

**The password never leaves your browser.** Analysis runs client-side in
JavaScript; only anonymous metadata is ever sent to the server.

## Requirements

- Python 3.10 or later (developed on 3.14)
- Node.js — only to run the JavaScript parity tests

## Installation

```bash
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux / macOS
pip install -r requirements.txt
```

## Running the web application

```bash
python -m flask --app app seed-db     # load the blocklist into SQLite (once)
python -m flask --app app run --debug
```

Then open <http://localhost:5000>.

| Page | What it does |
|------|--------------|
| `/` | Password field, show/hide toggle, live strength meter, suggestions, generator |
| `/about` | How the score works and how your password is handled |
| `/history` | Anonymous metadata for this browser session |
| `/settings` | Theme, suggestions on/off, generator on/off |

## Running the command-line tool

```bash
python main.py                 # type a password invisibly, then see the report
python main.py --show          # type it in plain sight instead
python main.py --generate      # generate a strong 16-character password
python main.py --generate 24   # ...of a chosen length
python main.py --json          # machine-readable output
```

```
  Password strength       Weak
  [#-------------------]  7/100

  Password analysis
  Length requirement       Review  8 characters (Needs improvement)
  Common password check    Passed  not on the blocklist
  Predictable patterns     Review  Keyboard sequence (12345), Sequential numbers (12345)

  Character types
    uppercase no | lowercase yes | numbers yes | special no

  Suggestions
    - Use a longer password or passphrase - at least 12 characters, and longer is better.
    - Avoid sequential numbers or letters such as 1234 or abcd.
    - Avoid keyboard runs such as qwerty or asdfgh.
    - Add more character variety - this password has no uppercase letters, special characters.
```

## Project structure

```
password-strength-checker/
├── app.py                       Flask application, routes, seed-db command
├── main.py                      Command-line interface
├── config.py                    Configuration (normal and testing)
├── conftest.py                  Puts the project root on sys.path for pytest
├── requirements.txt
├── analyzer/
│   ├── password_checker.py      Length, character analysis, blocklist, scoring
│   ├── pattern_detector.py      Sequences, repeats, keyboard runs, repeated words
│   └── suggestions.py           Improvement advice
├── database/
│   ├── models.py                The three SQLite tables
│   └── seed.py                  Loads the blocklist into common_passwords
├── data/
│   └── common_passwords.txt     Small educational blocklist (135 entries)
├── templates/
│   ├── base.html  index.html  about.html  history.html  settings.html
├── static/
│   ├── css/style.css
│   └── js/
│       ├── analyzer.js          In-browser analysis (port of the Python logic)
│       └── script.js            Strength meter wiring
├── tests/
│   ├── test_password_checker.py  test_patterns.py  test_cli.py
│   ├── test_app.py               test_models.py    test_client_analyzer.py
│   └── js/parity.mjs             Harness that runs analyzer.js under Node
└── instance/
    └── database.db              Created on first run
```

## How the analysis works

Scoring follows current NIST guidance: **length and blocklist matching carry the
most weight**, and character variety is a supporting signal rather than a
requirement. A long passphrase beats a short password with four character types.

1. **Length** — 3 points per character, counting up to 24 characters (max 72).
   The guide's educational bands are also reported: 1–7 *Weak*, 8–11
   *Needs improvement*, 12+ *Evaluate further*.
2. **Character variety** — 8 points for each character class beyond the first
   (uppercase, lowercase, digits, special characters; max 24).
3. **Predictable patterns** — up to 40 points removed, in proportion to how much
   of the password the patterns cover. Detected patterns:
   - sequential digits (`12345`) and letters (`abcdef`), ascending or descending
   - keyboard runs along a QWERTY row (`qwerty`, `asdfgh`)
   - a character repeated three or more times (`aaaa`)
   - a repeated word or chunk (`catcatcat`)

   Runs shorter than four characters are ignored, and the penalty is scaled by
   coverage, so one short run inside a long passphrase barely matters.
4. **Common-password match** — the whole password is compared, case-insensitively,
   against the blocklist. A match caps the score at 10 and forces **Weak**.

| Verdict | Condition |
|---------|-----------|
| Strong  | score ≥ 70, at least 12 characters, not on the blocklist, pattern coverage below 40% |
| Medium  | score ≥ 45 and not on the blocklist |
| Weak    | everything else, and always for a blocklisted password |

The 0–100 score is an educational indicator. It is not a measured probability of
resisting an attack.

### The logic exists twice

The guide asks for evaluation inside the browser so the password never reaches
the server, so `static/js/analyzer.js` is a port of `analyzer/*.py`.
`tests/test_client_analyzer.py` runs the JavaScript under Node over a corpus of
30 passwords and asserts that the score, verdict, flags, pattern kinds and
suggestions match Python exactly. **Any change to one must be made in the
other**, or those tests fail.

Known edge: the two agree on ASCII and ordinary accented text. Exotic Unicode
(non-ASCII numerals, astral-plane characters, `ß` casefolding) can differ
slightly, because Python's `str.isdigit`/`casefold` and JavaScript's `\p{Nd}`/
`toLowerCase` are not identical.

## Password handling

- Analysis runs in the browser. The password is **not** sent to the server
  during normal use, and the live meter makes no network request at all.
- It is never stored in the database, in a cookie, in local storage or in a log.
- `POST /history` accepts a fixed list of metadata keys only, and rejects any
  payload carrying extra fields — including one named `password`.
- `analysis_history` has no password column, no encrypted password column and no
  password-derived value (Section 6.2).
- The CLI reads the password with `getpass` (hidden by default) and does not
  accept it as a command-line argument, which would leave it in shell history.
- `POST /analyze` exists for learning purposes and does send the password to the
  server. It is optional and unused by the web interface. It analyses in memory,
  stores only metadata, and the password is not written to any log or response.

## Database (Section 6)

Three SQLite tables, created automatically on first run:

| Table | Purpose |
|-------|---------|
| `common_passwords` | Blocklist entries as SHA-256 hashes, with category and risk level |
| `analysis_history` | Anonymous per-session metadata: length, character-type flags, verdict |
| `application_settings` | Per-session theme, suggestions toggle, generator toggle |

`session_id` is a random id stored in the session cookie. It identifies a
browser session, not a person.

Hashing the blocklist is only a way to represent entries in the database. It
does not make a small password dictionary confidential — anyone can hash the
same list.

## Tests

```bash
python -m pytest
```

264 tests. Highlights:

| Area | Coverage |
|------|----------|
| Pattern detection | Sequences, repeats, keyboard runs, coverage ratio |
| Scoring | Every example from the guide's Sections 5.4 and Step 12 |
| CLI | Report layout, meter, UTF-8 handling, exit codes |
| Flask routes | All six routes, validation, 404s |
| Security | No password stored anywhere; `analysis_history` column set is asserted exactly; metadata payloads carrying a password are rejected |
| Browser/server parity | 30 passwords × 5 assertions, JavaScript vs Python |

Results for the guide's Step 12 table:

| Test case | Result |
|-----------|--------|
| Empty password | Validation message, exit code 1 |
| `123456` | Weak (0/100) |
| `password` | Weak (10/100) |
| `admin123` | Weak (10/100) |
| `Rahul@123` | Medium (51/100) |
| Short random password (`xK7!q`) | Weak |
| Long predictable password (`abcdefghijklmnop`) | Weak, predictability flagged |
| Long random password (16 generated characters) | Strong (72/100) |
| Long passphrase (`correct horse battery staple`) | Strong (80/100) |
| Unicode input | Handled, counted correctly |
| Spaces | Counted as part of the password |

## Limitations

- The blocklist holds 135 entries. Real deployments should use a maintained list
  such as SecLists, or the Have I Been Pwned range API — which must be queried
  with a SHA-1 hash *prefix*, never with a raw password.
- Guessability is estimated with simple rules, not a trained model. The
  `zxcvbn` library would give a better estimate.
- The "personal details" check is a heuristic for the word-plus-digits habit
  (`Rahul@123`); it cannot know your actual name or birthday.
- Blocklist matching compares the whole password only, so `password!` is not
  flagged as common even though it is a trivial variation.
- The Flask development server is not a production server, `SECRET_KEY`
  defaults to a development value, and there is no HTTPS, rate limiting or CSRF
  protection on the settings form.
