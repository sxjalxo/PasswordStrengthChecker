/**
 * Wiring for the strength meter (project guide, Step 10).
 *
 * Everything here runs in the browser. The password is read from the input,
 * analysed in memory and never sent anywhere: the only thing posted to the
 * server is non-sensitive metadata, and only when the user asks for it by
 * pressing Analyze.
 */

import {
  STRONG_MIN_LENGTH,
  analyzePassword,
  generatePassword,
  toBlocklist,
} from "./analyzer.js";

const field = document.getElementById("password");
const results = document.getElementById("results");
const strengthLabel = document.getElementById("strength-label");
const strengthBar = document.getElementById("strength-bar");
const scoreOutput = document.getElementById("score");
const characterTypes = document.getElementById("character-types");
const suggestionsBlock = document.getElementById("suggestions-block");
const suggestionList = document.getElementById("suggestions");

const blocklist = toBlocklist(
  JSON.parse(document.getElementById("blocklist").textContent)
);

const VERDICT_CLASS = {
  Weak: ["verdict-weak", "strength-weak"],
  Medium: ["verdict-medium", "strength-medium"],
  Strong: ["verdict-strong", "strength-strong"],
};

function setCheck(name, passed, detail) {
  const badge = document.getElementById(`${name}-check`);
  badge.textContent = passed ? "Passed" : "Review";
  badge.className = `badge ${passed ? "check-passed" : "check-review"}`;
  document.getElementById(`${name}-detail`).textContent = detail;
}

function render(analysis) {
  results.hidden = false;

  const [verdictClass, barClass] = VERDICT_CLASS[analysis.strength];
  strengthLabel.textContent = analysis.strength;
  strengthLabel.className = `badge ${verdictClass}`;
  strengthBar.className = `progress-bar ${barClass}`;
  strengthBar.style.width = `${analysis.score}%`;
  strengthBar.parentElement.setAttribute("aria-valuenow", analysis.score);
  scoreOutput.textContent = analysis.score;

  setCheck(
    "length",
    analysis.length >= STRONG_MIN_LENGTH,
    `${analysis.length} characters (${analysis.length_assessment})`
  );
  setCheck(
    "common",
    !analysis.is_common,
    analysis.is_common ? "found on the blocklist" : "not on the blocklist"
  );
  setCheck(
    "pattern",
    analysis.patterns.length === 0,
    analysis.patterns.map((pattern) => pattern.description).join(", ") ||
      "none found"
  );

  characterTypes.replaceChildren(
    ...[
      ["uppercase", analysis.has_uppercase],
      ["lowercase", analysis.has_lowercase],
      ["numbers", analysis.has_digit],
      ["special", analysis.has_special],
    ].map(([label, present]) => {
      const badge = document.createElement("span");
      badge.className = `badge ${present ? "text-bg-success" : "text-bg-secondary"}`;
      badge.textContent = `${label}: ${present ? "yes" : "no"}`;
      return badge;
    })
  );

  if (suggestionsBlock) {
    suggestionsBlock.hidden = analysis.suggestions.length === 0;
    suggestionList.replaceChildren(
      ...analysis.suggestions.map((text) => {
        const item = document.createElement("li");
        item.textContent = text;
        return item;
      })
    );
  }
}

function clearResults() {
  results.hidden = true;
  strengthBar.style.width = "0%";
}

function currentAnalysis() {
  if (!field.value) {
    clearResults();
    return null;
  }
  return analyzePassword(field.value, blocklist);
}

/** Live update as the user types. Nothing leaves the browser here. */
field.addEventListener("input", () => {
  const analysis = currentAnalysis();
  if (analysis) render(analysis);
});

document.getElementById("toggle-visibility").addEventListener("click", (event) => {
  const hidden = field.type === "password";
  field.type = hidden ? "text" : "password";
  event.currentTarget.textContent = hidden ? "Hide" : "Show";
});

document.getElementById("clear").addEventListener("click", () => {
  field.value = "";
  clearResults();
  field.focus();
});

document.getElementById("analyze").addEventListener("click", async () => {
  const analysis = currentAnalysis();
  if (!analysis) {
    clearResults();
    strengthLabel.textContent = "Enter a password first";
    strengthLabel.className = "badge text-bg-secondary";
    results.hidden = false;
    return;
  }
  render(analysis);

  // Metadata only. The password is deliberately not part of this payload.
  try {
    await fetch("/history", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        length: analysis.length,
        has_uppercase: analysis.has_uppercase,
        has_lowercase: analysis.has_lowercase,
        has_number: analysis.has_digit,
        has_special_char: analysis.has_special,
        is_common: analysis.is_common,
        strength: analysis.strength,
      }),
    });
  } catch {
    // Recording history is optional; a failure must not break the checker.
  }
});

const generateButton = document.getElementById("generate");
if (generateButton) {
  generateButton.addEventListener("click", () => {
    field.value = generatePassword(16);
    field.type = "text";
    document.getElementById("toggle-visibility").textContent = "Hide";
    render(analyzePassword(field.value, blocklist));
  });
}
