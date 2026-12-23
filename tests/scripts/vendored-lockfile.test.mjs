// scripts/vendored-lockfile.mjs: the lockfile cargo-audit reads must give every
// vendored crate its crates.io source back (rustsec skips a package without
// one), change nothing else, and refuse a vendor folder it cannot match.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CRATES_IO, packageOf, restoreSources, vendoredCrates } from "../../scripts/vendored-lockfile.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const SCRIPT = join(ROOT, "scripts", "vendored-lockfile.mjs");

const LOCK = `version = 4

[[package]]
name = "dep"
version = "1.0.0"
source = "${CRATES_IO}"
checksum = "aa"

[[package]]
name = "patched"
version = "0.13.0"
dependencies = [
 "dep",
]

[[package]]
name = "patched-other"
version = "0.13.0"
source = "${CRATES_IO}"
checksum = "bb"

[[package]]
name = "solanum"
version = "1.1.3"
dependencies = [
 "patched",
]
`;

test("the published manifest's package is read, not a dependency's", () => {
  const manifest = `[package]\nedition = "2021"\nname = "patched"\nversion = "0.13.0"\n\n[dependencies.dep]\nversion = "1.0.0"\n`;
  assert.deepEqual(packageOf(manifest), { name: "patched", version: "0.13.0" });
  assert.equal(packageOf(`[dependencies]\nname = "x"\n`), null);
});

test("a vendored crate gets its source back, and nothing else changes", () => {
  const { text, problems } = restoreSources(LOCK, [{ name: "patched", version: "0.13.0", dir: "patched" }]);
  assert.deepEqual(problems, []);
  assert.ok(text.includes(`name = "patched"\nversion = "0.13.0"\nsource = "${CRATES_IO}"\ndependencies`));
  assert.equal(text.replace(`source = "${CRATES_IO}"\ndependencies`, "dependencies"), LOCK, "only that one line");
  // Its namesake with a longer name is left alone.
  assert.equal(text.split(`name = "patched-other"`).length, 2);
});

test("a crate the lockfile does not hold, at that version or without a source, is refused", () => {
  assert.match(restoreSources(LOCK, [{ name: "patched", version: "0.12.0", dir: "p" }]).problems[0], /0 times/);
  assert.match(restoreSources(LOCK, [{ name: "missing", version: "1.0.0", dir: "m" }]).problems[0], /0 times/);
  assert.match(restoreSources(LOCK, [{ name: "dep", version: "1.0.0", dir: "d" }]).problems[0], /has a source/);
});

test("the script writes the lockfile, or fails and writes nothing", () => {
  const root = mkdtempSync(join(tmpdir(), "vendored-lockfile-root-"));
  const outDir = mkdtempSync(join(tmpdir(), "vendored-lockfile-out-"));
  try {
    mkdirSync(join(root, "src-tauri", "vendor", "patched"), { recursive: true });
    writeFileSync(join(root, "src-tauri", "Cargo.lock"), LOCK);
    writeFileSync(join(root, "src-tauri", "vendor", "patched", "Cargo.toml"), `[package]\nname = "patched"\nversion = "0.13.0"\n`);
    const out = join(outDir, "audit.lock");
    const ok = spawnSync(process.execPath, [SCRIPT, "--root", root, "--out", out], { encoding: "utf8" });
    assert.equal(ok.status, 0, ok.stderr);
    assert.ok(readFileSync(out, "utf8").includes(`version = "0.13.0"\nsource = "${CRATES_IO}"\ndependencies`));

    mkdirSync(join(root, "src-tauri", "vendor", "stray"));
    const out2 = join(outDir, "audit2.lock");
    const bad = spawnSync(process.execPath, [SCRIPT, "--root", root, "--out", out2], { encoding: "utf8" });
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /vendor\/stray: no Cargo.toml/);
    assert.throws(() => readFileSync(out2), "nothing written");
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outDir, { recursive: true, force: true });
  }
});

test("a crate locked twice, an unused patch, CRLF and a source outside crates.io", () => {
  const twice = LOCK + `\n[[package]]\nname = "patched"\nversion = "0.13.0"\n`;
  assert.match(restoreSources(twice, [{ name: "patched", version: "0.13.0", dir: "p" }]).problems[0], /2 times/);
  const unused = LOCK.replace(`[[package]]\nname = "patched"\nversion = "0.13.0"\ndependencies = [\n "dep",\n]\n\n`, "")
    + `\n[[patch.unused]]\nname = "patched"\nversion = "0.13.0"\n`;
  assert.match(restoreSources(unused, [{ name: "patched", version: "0.13.0", dir: "p" }]).problems.join("\n"), /unused patch/);
  const crlf = restoreSources(LOCK.replace(/\n/g, "\r\n"), [{ name: "patched", version: "0.13.0", dir: "p" }]);
  assert.deepEqual(crlf.problems, [], "a CRLF checkout is read as LF");
  assert.ok(crlf.text.includes(`version = "0.13.0"\nsource = "${CRATES_IO}"\n`));
  // A path patch outside vendor/ (no source) or a git one would escape the audit.
  const pathPatch = LOCK + `\n[[package]]\nname = "elsewhere"\nversion = "1.0.0"\n`;
  assert.match(restoreSources(pathPatch, [{ name: "patched", version: "0.13.0", dir: "p" }]).problems[0], /elsewhere 1.0.0: its source \(none/);
  const git = LOCK + `\n[[package]]\nname = "fromgit"\nversion = "1.0.0"\nsource = "git+https://example.invalid/x#abc"\n`;
  assert.match(restoreSources(git, [{ name: "patched", version: "0.13.0", dir: "p" }]).problems[0], /fromgit 1.0.0: its source \(git\+/);
  // Without the vendored crate named, the copy itself is refused as escaping.
  assert.match(restoreSources(LOCK, []).problems[0], /patched 0.13.0: its source \(none/);
});

test("--out is required and must not be inside the repository", () => {
  const missing = spawnSync(process.execPath, [SCRIPT], { encoding: "utf8" });
  assert.equal(missing.status, 2);
  // On a scratch repository: a regression would damage only it.
  const root = mkdtempSync(join(tmpdir(), "vendored-lockfile-inside-"));
  const elsewhere = mkdtempSync(join(tmpdir(), "vendored-lockfile-link-"));
  try {
    mkdirSync(join(root, "src-tauri"));
    writeFileSync(join(root, "src-tauri", "Cargo.lock"), LOCK);
    for (const out of [join(root, "src-tauri", "Cargo.lock"), join(root, "audit.lock")]) {
      const inside = spawnSync(process.execPath, [SCRIPT, "--root", root, "--out", out], { encoding: "utf8" });
      assert.equal(inside.status, 2, out);
      assert.match(inside.stderr, /inside the repository/);
    }
    // A link outside, to the lockfile or to a file not made yet in the tree, is refused as a link.
    symlinkSync(join(root, "src-tauri", "Cargo.lock"), join(elsewhere, "Cargo.lock"));
    symlinkSync(join(root, "new.lock"), join(elsewhere, "dangling.lock"));
    for (const out of [join(elsewhere, "Cargo.lock"), join(elsewhere, "dangling.lock")]) {
      const linked = spawnSync(process.execPath, [SCRIPT, "--root", root, "--out", out], { encoding: "utf8" });
      assert.equal(linked.status, 2, out);
      assert.match(linked.stderr, /is a link/);
    }
    assert.throws(() => readFileSync(join(root, "new.lock")), "nothing made through the dangling link");
    assert.equal(readFileSync(join(root, "src-tauri", "Cargo.lock"), "utf8"), LOCK, "untouched");
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(elsewhere, { recursive: true, force: true });
  }
});

test("every folder of this repository's vendor/ is matched in its lockfile", () => {
  const { crates, problems } = vendoredCrates(ROOT);
  assert.deepEqual(problems, []);
  assert.deepEqual(crates.map((c) => c.name), ["ironrdp-pdu", "ironrdp-session", "russh", "russh-sftp"]);
  const { text, problems: missing } = restoreSources(readFileSync(join(ROOT, "src-tauri", "Cargo.lock"), "utf8"), crates);
  assert.deepEqual(missing, []);
  for (const { name, version } of crates) {
    assert.ok(text.includes(`name = "${name}"\nversion = "${version}"\nsource = "${CRATES_IO}"\n`), `${name} ${version}`);
  }
});
