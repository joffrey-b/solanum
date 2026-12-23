// The Rust dependency audit, as both CI jobs run it (GitHub's weekly audit,
// GitLab's scheduled `audit-cargo`) and as to run it by hand:
// `npm run audit:cargo` (cargo-audit installed). It audits the copy of
// src-tauri/Cargo.lock that scripts/vendored-lockfile.mjs writes, in a
// temporary folder removed afterwards, so the crates Solanum vendors are
// matched against advisories too, and fails on a vulnerability or a crate
// unsound or yanked.
//
// The advisories named below do not fail it; each is explained in SECURITY.md:
// RUSTSEC-2024-0429, glib 0.18's iterator (fixed only in releases the GTK 3
// stack does not use); RUSTSEC-2026-0574 to -0582, heapless 0.7's data
// structures (fixed only in 0.9; IronRDP's smartcard crate pins 0.7 and keeps
// only bytes in its Vec, which none of them concerns; Solanum uses no
// smartcard); RUSTSEC-2026-0717, tao 0.35's unchecked X11 display in its
// display handle functions, which nothing in Solanum's Linux build calls
// (fixed in 0.37.2, with a Tauri upgrade to 2.12 or later: BACKLOG). Further
// arguments go to cargo audit (e.g. --no-fetch).
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { derive } from "./vendored-lockfile.mjs";

export const IGNORED = [
  "RUSTSEC-2024-0429",
  "RUSTSEC-2026-0574",
  "RUSTSEC-2026-0575",
  "RUSTSEC-2026-0576",
  "RUSTSEC-2026-0577",
  "RUSTSEC-2026-0578",
  "RUSTSEC-2026-0579",
  "RUSTSEC-2026-0580",
  "RUSTSEC-2026-0581",
  "RUSTSEC-2026-0582",
  "RUSTSEC-2026-0717",
];

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const { crates, text, problems } = derive(root);
if (problems.length > 0) {
  for (const p of problems) console.error(`audit:cargo: ${p}`);
  process.exit(1);
}
const dir = mkdtempSync(join(tmpdir(), "cargo-audit-lock-"));
let status = 1;
try {
  const lock = join(dir, "Cargo.lock");
  writeFileSync(lock, text);
  console.log(`audit:cargo: ${crates.map((c) => `${c.name} ${c.version}`).join(", ")} audited as the published versions they copy`);
  const args = ["audit", "--file", lock, "--deny", "unsound", "--deny", "yanked", ...IGNORED.flatMap((id) => ["--ignore", id]), ...process.argv.slice(2)];
  const run = spawnSync("cargo", args, { stdio: "inherit" });
  status = run.status ?? 1;
  if (run.error) console.error(`audit:cargo: ${run.error.message}`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
process.exit(status);
