/**
 * Run the in-browser analyser over a list of passwords given as JSON on
 * stdin, and print the results as JSON. Used by tests/test_client_analyzer.py.
 */

import { readFileSync } from "node:fs";
import { analyzePassword, toBlocklist } from "../../static/js/analyzer.js";

const entries = readFileSync("data/common_passwords.txt", "utf8")
  .split(/\r?\n/)
  .map((line) => line.trim())
  .filter((line) => line && !line.startsWith("#"));

const blocklist = toBlocklist(entries);
const passwords = JSON.parse(readFileSync(0, "utf8"));

const results = {};
for (const password of passwords) {
  results[password] = analyzePassword(password, blocklist);
}

process.stdout.write(JSON.stringify(results));
