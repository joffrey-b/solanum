// src-tauri/Cargo.toml's rust-version is the oldest Rust the tree builds
// with (D-008): no lower than the rust-version of any locked crate compiled
// for a target that ships (Cargo enforces a crate's only where it is built),
// and the same in the build documents. It reads those crates through `cargo
// metadata --offline` with the licence list's targets (scripts/ship-targets.mjs),
// so it needs cargo and their downloaded crates. Where they are missing (the
// frontend jobs) it is skipped; the `licenses` jobs, which download them
// first, run it with REQUIRE_CARGO_METADATA=1, which makes a missing
// cargo or crate a failure instead (A-005).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { filterPlatformArgs } from "../../scripts/ship-targets.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const MANIFEST = join(ROOT, "src-tauri", "Cargo.toml");

const parts = (v) => {
  const p = v.split(".").map((n) => Number.parseInt(n, 10));
  while (p.length < 3) p.push(0);
  return p;
};
const compare = (a, b) => {
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
};

const declared = readFileSync(MANIFEST, "utf8").match(/^rust-version\s*=\s*"([^"]+)"/m)?.[1];

test("Cargo.toml declares a rust-version", () => {
  assert.ok(declared, "no rust-version in src-tauri/Cargo.toml");
  assert.equal(compare("1.94", "1.94.0"), 0);
  assert.ok(compare("1.89", "1.94") < 0 && compare("1.100", "1.94") > 0);
});

test("the build documents name the same Rust", () => {
  for (const doc of ["README.md", join("docs", "BUILDING.md")]) {
    const text = readFileSync(join(ROOT, doc), "utf8");
    assert.ok(text.includes(`Rust ${declared} or newer`), `${doc} should say "Rust ${declared} or newer"`);
  }
});

test("rust-version is no lower than any locked crate's", (t) => {
  const r = spawnSync("cargo", ["metadata", "--format-version", "1", "--locked", "--offline", ...filterPlatformArgs(), "--manifest-path", MANIFEST], {
    encoding: "utf8",
    maxBuffer: 512 << 20,
  });
  if (r.error || r.status !== 0) {
    const why = `cargo metadata --offline did not run here (${r.error?.code ?? (r.stderr || "").trim().split("\n").pop()})`;
    assert.ok(process.env.REQUIRE_CARGO_METADATA !== "1", `${why}, and REQUIRE_CARGO_METADATA=1 asks for it`);
    t.skip(why);
    return;
  }
  // Registry crates, and the copies Solanum patches (src-tauri/vendor).
  const crates = JSON.parse(r.stdout).packages.filter((p) => (p.source || /[\\/]vendor[\\/]/.test(p.manifest_path)) && p.rust_version);
  assert.ok(crates.length > 100, `only ${crates.length} crates with a rust-version`);
  const highest = crates.reduce((a, b) => (compare(b.rust_version, a.rust_version) > 0 ? b : a));
  assert.ok(
    compare(declared, highest.rust_version) >= 0,
    `rust-version is ${declared} in src-tauri/Cargo.toml, but ${highest.name} ${highest.version} needs ${highest.rust_version}`,
  );
});
