// The CI files can be read. GitLab does not read GitHub's workflows, so a
// mistake in one shows only once it is published: 1.2.0's release.yml had
// `run: cargo test … -- inside:: atomic_transfer::`, which YAML takes for a key
// and its value, and GitHub refused the whole file. The repository has no YAML
// parser; this looks for that mistake alone: ": " in a value without quotes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** The lines of a YAML text whose unquoted value YAML would read as a key. */
function brokenLines(text) {
  const broken = [];
  let block = null; // the indentation of the key a block of text (`|`, `>`) belongs to
  text.split("\n").forEach((line, n) => {
    const indent = line.match(/^ */)[0].length;
    if (line.trim() === "") return;
    if (block !== null && indent > block) return;
    block = null;
    if (line.trimStart().startsWith("#")) return;
    const [, dashes, rest] = line.match(/^ *((?:- +)*)(.*)$/);
    const value = rest.replace(/^(?:[^\s"'#]+?|"[^"]*"|'[^']*'):(?: +|$)/, "");
    // The keys beside the one after a dash stand where that key does.
    if (/^(?:[&!][^ ]* +)*[|>][-+0-9]*(?: +#.*)?$/.test(value)) block = value === rest ? indent : indent + dashes.length;
    else if (!/^["'[{&*!#]/.test(value) && /:(?: |$)/.test(value.replace(/ #.*$/, ""))) broken.push(n + 1);
  });
  return broken;
}

test("no value in the CI files is read as a key", () => {
  const workflows = join(ROOT, ".github", "workflows");
  const files = [...readdirSync(workflows).map((f) => join(workflows, f)), join(ROOT, ".gitlab-ci.yml")].filter((f) => existsSync(f));
  assert.ok(files.length >= 4, files.join(", "));
  for (const file of files) assert.deepEqual(brokenLines(readFileSync(file, "utf8")), [], file);
});

test("the mistake is found where it is one", () => {
  const broken = (...lines) => brokenLines(lines.join("\n"));
  assert.deepEqual(broken("steps:", "  - name: Test", "    run: cargo test -- inside:: rdp_files::"), [3], "1.2.0's");
  assert.deepEqual(broken("script:", "  - echo a: b"), [2], "not a command either: the key `echo a`");
  assert.deepEqual(broken("script:", "  - echo: a: b", "  - run: x:"), [2, 3]);
  assert.deepEqual(broken("a: 'b: c'", 'd: "e: f"', "g: [h, i]", "j: http://k:1/l", "m: n # o: p", "# q: r: s"), []);
  assert.deepEqual(broken("test:unit:", "  <<: *x", "  env: # y: z", "    k: v"), [], "GitLab's names and merge key, a comment alone");
  assert.deepEqual(broken("a: |", "  b: c: d", "", "  e: f: g", "h: i: j"), [5], "text is text, up to its end");
  assert.deepEqual(broken("- run: |", "    a: b: c", "  name: d: e"), [3], "the next key of the same item");
  assert.deepEqual(broken("- |", "  a: b: c", "- d: e: f"), [3]);
  assert.deepEqual(broken("- &x >-", "  a: b: c"), []);
});
