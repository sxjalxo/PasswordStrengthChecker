/**
 * In-browser password analysis.
 *
 * A faithful port of analyzer/pattern_detector.py and
 * analyzer/password_checker.py.  The guide asks for evaluation inside the
 * browser so the password never reaches the server, which means the logic
 * exists twice; tests/test_client_analyzer.py runs this file under Node and
 * compares every field against the Python implementation.
 *
 * Keep the two in step: any change here needs the same change in Python.
 */

export const MIN_SEQUENCE_LENGTH = 4;
export const MIN_REPEAT_LENGTH = 3;
export const KEYBOARD_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];

export const WEAK = "Weak";
export const MEDIUM = "Medium";
export const STRONG = "Strong";

export const LENGTH_SCORE_CAP = 24;
export const POINTS_PER_CHARACTER = 3;
export const POINTS_PER_EXTRA_CLASS = 8;
export const MAX_PATTERN_PENALTY = 40;

export const MEDIUM_SCORE = 45;
export const STRONG_SCORE = 70;
export const STRONG_MIN_LENGTH = 12;
export const STRONG_MAX_COVERAGE = 0.4;
export const RECOMMENDED_LENGTH = 12;

const SPECIAL_CHARACTERS = "!@#$%^&*()-_=+[]{};:,.?";

const LETTER = /\p{L}/u;
const DIGIT = /\p{Nd}/u;
const UPPER = /\p{Lu}/u;
const LOWER = /\p{Ll}/u;
const ALPHANUMERIC = /[\p{L}\p{N}]/u;
const PERSONAL_DETAIL = /^[^\d]{3,}\d{2,4}$/;

const isDigit = (character) => DIGIT.test(character);
const isAlpha = (character) => LETTER.test(character);

/** Python's round(): halves go to the nearest even number. */
function pythonRound(value) {
  const floor = Math.floor(value);
  if (Math.abs(value - floor - 0.5) < 1e-9) {
    return floor % 2 === 0 ? floor : floor + 1;
  }
  return Math.round(value);
}

/** Python's repr() for a single character. */
function pythonRepr(text) {
  return text.includes("'") ? `"${text}"` : `'${text}'`;
}

// --- pattern detection -----------------------------------------------------

function orderedRuns(password, isMember) {
  const runs = [];
  const length = password.length;
  let index = 0;

  while (index < length) {
    let end = index;
    let direction = 0;

    while (end + 1 < length) {
      const current = password[end];
      const following = password[end + 1];
      if (!(isMember(current) && isMember(following))) break;

      const step =
        following.toLowerCase().codePointAt(0) -
        current.toLowerCase().codePointAt(0);
      if ((step !== 1 && step !== -1) || (direction !== 0 && step !== direction)) {
        break;
      }
      direction = step;
      end += 1;
    }

    if (end - index + 1 >= MIN_SEQUENCE_LENGTH && isMember(password[index])) {
      runs.push([index, password.slice(index, end + 1)]);
      index = end + 1;
    } else {
      index += 1;
    }
  }
  return runs;
}

function keyboardRuns(password) {
  const lowered = password.toLowerCase();
  const runs = [];
  const length = lowered.length;
  let index = 0;

  while (index < length) {
    let longest = 1;

    for (const row of KEYBOARD_ROWS) {
      const position = row.indexOf(lowered[index]);
      if (position === -1) continue;

      for (const step of [1, -1]) {
        let cursor = index;
        let run = 1;
        let at = position;
        while (cursor + 1 < length) {
          const next = at + step;
          if (next < 0 || next >= row.length || row[next] !== lowered[cursor + 1]) {
            break;
          }
          at = next;
          cursor += 1;
          run += 1;
        }
        longest = Math.max(longest, run);
      }
    }

    if (longest >= MIN_SEQUENCE_LENGTH) {
      runs.push([index, password.slice(index, index + longest)]);
      index += longest;
    } else {
      index += 1;
    }
  }
  return runs;
}

/** Every predictable pattern in the password, ordered by position. */
export function findPatterns(password) {
  if (!password) return [];

  const patterns = [];

  for (const [start, match] of orderedRuns(password, isDigit)) {
    patterns.push({
      kind: "sequential_digits",
      description: `Sequential numbers (${match})`,
      match,
      start,
    });
  }

  for (const [start, match] of orderedRuns(password, isAlpha)) {
    patterns.push({
      kind: "sequential_letters",
      description: `Sequential letters (${match})`,
      match,
      start,
    });
  }

  for (const [start, match] of keyboardRuns(password)) {
    patterns.push({
      kind: "keyboard_sequence",
      description: `Keyboard sequence (${match})`,
      match,
      start,
    });
  }

  const repeatPattern = new RegExp(`(.)\\1{${MIN_REPEAT_LENGTH - 1},}`, "gu");
  for (const found of password.matchAll(repeatPattern)) {
    patterns.push({
      kind: "repeated_characters",
      description: `The character ${pythonRepr(found[1])} repeats`,
      match: found[0],
      start: found.index,
    });
  }

  for (const found of password.matchAll(/(.{2,}?)\1+/gu)) {
    const chunk = found[1];
    if (new Set(chunk).size === 1) continue; // already a repeated character
    patterns.push({
      kind: "repeated_word",
      description: `${pythonRepr(chunk)} repeats`,
      match: found[0],
      start: found.index,
    });
  }

  patterns.sort(
    (a, b) => a.start - b.start || (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0)
  );
  return patterns;
}

/** Fraction of the password taken up by predictable patterns. */
export function coverageRatio(password, patterns) {
  if (!password || patterns.length === 0) return 0;
  const covered = new Set();
  for (const pattern of patterns) {
    for (let i = pattern.start; i < pattern.start + pattern.match.length; i += 1) {
      covered.add(i);
    }
  }
  return covered.size / password.length;
}

// --- analysis --------------------------------------------------------------

/** The guide's educational length bands (Step 4). */
export function assessLength(length) {
  if (length <= 7) return "Weak";
  if (length <= 11) return "Needs improvement";
  return "Evaluate further";
}

/** True when the whole password matches a blocklist entry. */
export function isCommonPassword(password, blocklist) {
  return blocklist.has(password.trim().toLowerCase());
}

export function looksLikePersonalDetail(password) {
  return PERSONAL_DETAIL.test(password);
}

function missingClasses(flags) {
  const labels = [
    ["has_uppercase", "uppercase letters"],
    ["has_lowercase", "lowercase letters"],
    ["has_digit", "numbers"],
    ["has_special", "special characters"],
  ];
  return labels.filter(([key]) => !flags[key]).map(([, label]) => label);
}

/** Advice for this password, most important first (Step 9). */
export function buildSuggestions({
  password,
  length,
  isCommon,
  patterns,
  missing,
  strength,
}) {
  const advice = [];
  const kinds = new Set(patterns.map((pattern) => pattern.kind));
  const has = (...names) => names.some((name) => kinds.has(name));

  if (isCommon) {
    advice.push(
      "Avoid commonly used passwords - this one appears on public " +
        "password lists and would be guessed almost immediately."
    );
  }

  if (length < RECOMMENDED_LENGTH) {
    advice.push(
      `Use a longer password or passphrase - at least ${RECOMMENDED_LENGTH} ` +
        "characters, and longer is better."
    );
  }

  if (has("sequential_digits", "sequential_letters")) {
    advice.push("Avoid sequential numbers or letters such as 1234 or abcd.");
  }

  if (has("keyboard_sequence")) {
    advice.push("Avoid keyboard runs such as qwerty or asdfgh.");
  }

  if (has("repeated_characters", "repeated_word")) {
    advice.push("Avoid predictable repetition of the same character or word.");
  }

  if (looksLikePersonalDetail(password)) {
    advice.push(
      "Avoid names, birthdays or other personal details followed by a " +
        "few digits - this is one of the first combinations attackers try."
    );
  }

  if (missing.length > 0 && strength !== STRONG) {
    advice.push(
      "Add more character variety - this password has no " +
        missing.join(", ") +
        "."
    );
  }

  if (strength !== STRONG && advice.length === 0) {
    advice.push(
      "Choose a longer, less predictable password - a passphrase of " +
        "several unrelated words works well."
    );
  }

  return advice;
}

function score(length, classes, coverage, isCommon) {
  let total = Math.min(length, LENGTH_SCORE_CAP) * POINTS_PER_CHARACTER;
  if (classes) total += (classes - 1) * POINTS_PER_EXTRA_CLASS;
  total -= pythonRound(MAX_PATTERN_PENALTY * coverage);
  total = Math.max(0, Math.min(100, total));
  return isCommon ? Math.min(total, 10) : total;
}

function classify(total, length, coverage, isCommon) {
  if (isCommon) return WEAK;
  if (
    total >= STRONG_SCORE &&
    length >= STRONG_MIN_LENGTH &&
    coverage < STRONG_MAX_COVERAGE
  ) {
    return STRONG;
  }
  return total >= MEDIUM_SCORE ? MEDIUM : WEAK;
}

/**
 * Analyse a password entirely in the browser.
 *
 * @param {string} password
 * @param {Set<string>} blocklist normalised common-password entries
 * @throws {Error} if the password is empty
 */
export function analyzePassword(password, blocklist = new Set()) {
  if (!password) {
    throw new Error("Password is empty - enter a password to analyse.");
  }

  const characters = Array.from(password);
  const flags = {
    has_uppercase: characters.some((character) => UPPER.test(character)),
    has_lowercase: characters.some((character) => LOWER.test(character)),
    has_digit: characters.some((character) => DIGIT.test(character)),
    has_special: characters.some((character) => !ALPHANUMERIC.test(character)),
  };
  const classes = Object.values(flags).filter(Boolean).length;

  const patterns = findPatterns(password);
  const coverage = coverageRatio(password, patterns);
  const isCommon = isCommonPassword(password, blocklist);

  const total = score(password.length, classes, coverage, isCommon);
  const strength = classify(total, password.length, coverage, isCommon);

  return {
    ...flags,
    length: password.length,
    character_classes: classes,
    is_common: isCommon,
    length_assessment: assessLength(password.length),
    patterns,
    pattern_kinds: [...new Set(patterns.map((pattern) => pattern.kind))].sort(),
    pattern_coverage: Math.round(coverage * 1000) / 1000,
    score: total,
    strength,
    suggestions: buildSuggestions({
      password,
      length: password.length,
      isCommon,
      patterns,
      missing: missingClasses(flags),
      strength,
    }),
  };
}

/** Parse the blocklist shipped with the page into a lookup set. */
export function toBlocklist(entries) {
  return new Set(entries.map((entry) => entry.trim().toLowerCase()));
}

/** Generate a random password containing all four character classes. */
export function generatePassword(length = 16) {
  if (length < 8) {
    throw new Error("Generated passwords must be at least 8 characters long.");
  }

  const pools = [
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    SPECIAL_CHARACTERS,
  ];
  const everything = pools.join("");

  const pick = (alphabet) => {
    const buffer = new Uint32Array(1);
    const limit = Math.floor(0xffffffff / alphabet.length) * alphabet.length;
    do {
      crypto.getRandomValues(buffer);
    } while (buffer[0] >= limit);
    return alphabet[buffer[0] % alphabet.length];
  };

  for (let attempt = 0; attempt < 50; attempt += 1) {
    const characters = pools.map(pick);
    for (let i = pools.length; i < length; i += 1) {
      characters.push(pick(everything));
    }
    for (let i = characters.length - 1; i > 0; i -= 1) {
      const buffer = new Uint32Array(1);
      crypto.getRandomValues(buffer);
      const j = buffer[0] % (i + 1);
      [characters[i], characters[j]] = [characters[j], characters[i]];
    }
    const candidate = characters.join("");
    if (findPatterns(candidate).length === 0) return candidate;
  }
  throw new Error("Could not generate a password without predictable patterns.");
}
