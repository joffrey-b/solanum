// scripts/vendored-files.mjs: each vendored crate is the published version
// with only the files its SOLANUM-PATCH.md names changed, as its
// SOLANUM-FILES.sha256 records; compared with Cargo's registry copy where it
// is on this machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkCopy, LIST, registryCopy } from "../../scripts/vendored-files.mjs";
import { vendoredCrates } from "../../scripts/vendored-lockfile.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const sha = (s) => createHash("sha256").update(s).digest("hex");
const crate = { name: "patched", version: "1.0.0", dir: "patched" };

function fixture(files, list, patchNotes = "") {
  const dir = mkdtempSync(join(tmpdir(), "vendored-files-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  writeFileSync(join(dir, LIST), list);
  writeFileSync(join(dir, "SOLANUM-PATCH.md"), patchNotes);
  return dir;
}

test("this repository's vendored crates are as their lists and patch notes say", () => {
  const { crates, problems } = vendoredCrates(ROOT);
  assert.deepEqual(problems, []);
  for (const c of crates) {
    const published = registryCopy(c.name, c.version);
    assert.deepEqual(checkCopy(join(ROOT, "src-tauri", "vendor", c.dir), c, published), [], `${c.name} ${c.version}`);
  }
});

test("a copy as its list says passes; every drift from it is named", () => {
  const files = { "Cargo.toml": "[package]\n", "src/lib.rs": "fn a() {}\n", "src/patched.rs": "fn b() {} // Solanum\n" };
  const list = `${sha(files["Cargo.toml"])}  Cargo.toml\n${sha(files["src/lib.rs"])}  src/lib.rs\n${sha(files["src/patched.rs"])}  src/patched.rs  patched\n`;
  const published = fixture({ "Cargo.toml": "[package]\r\n", "src/lib.rs": "fn a() {}\r\n", "src/patched.rs": "fn b() {}\n" }, "");
  const copies = [];
  const copy = (f = files, l = list, notes = "+++ b/vendor/patched/src/patched.rs") => {
    const dir = fixture(f, l, notes);
    copies.push(dir);
    return dir;
  };
  try {
    assert.deepEqual(checkCopy(copy(), crate, published), [], "line endings aside, the same as published");
    assert.deepEqual(checkCopy(copy(), crate, null), [], "without the registry: the list only");
    assert.match(checkCopy(copy({ ...files, "src/extra.rs": "x" }), crate, null)[0], /src\/extra.rs: not in/);
    assert.match(checkCopy(copy({ ...files, "src/lib.rs": "fn a() { evil() }\n" }), crate, null)[0], /src\/lib.rs: changed/);
    const { "src/lib.rs": _, ...fewer } = files;
    assert.match(checkCopy(copy(fewer), crate, null)[0], /src\/lib.rs: listed .* missing/);
    assert.match(checkCopy(copy(files, list, "nothing named"), crate, null)[0], /marked patched, but SOLANUM-PATCH.md does not name it/);
    // Mentioned inside another path is not named.
    assert.match(checkCopy(copy(files, list, "see src-tauri/src/patched.rs"), crate, null)[0], /does not name it/);
    // A file changed and its hash updated, but not marked: the registry catches it.
    const edited = { ...files, "src/lib.rs": "fn a() { evil() }\n" };
    const editedList = list.replace(sha(files["src/lib.rs"]), sha(edited["src/lib.rs"]));
    assert.match(checkCopy(copy(edited, editedList), crate, published)[0], /src\/lib.rs: differs from the published patched 1.0.0, but is not marked patched/);
    // Marked patched, but it is the published file.
    const unpatched = { ...files, "src/patched.rs": "fn b() {}\n" };
    const unpatchedList = list.replace(sha(files["src/patched.rs"]), sha(unpatched["src/patched.rs"]));
    assert.match(checkCopy(copy(unpatched, unpatchedList), crate, published)[0], /marked patched, but is the published/);
    // A link inside a copy.
    const linked = copy();
    symlinkSync("/etc/hostname", join(linked, "src", "link.rs"));
    assert.ok(checkCopy(linked, crate, null).some((p) => /src\/link.rs: a link/.test(p)));
    assert.match(checkCopy(copy(files, "not a list\n"), crate, null)[0], /not "<sha256>/);
  } finally {
    for (const d of [published, ...copies]) rmSync(d, { recursive: true, force: true });
  }
});
