// Checks that each crate in src-tauri/vendor is what its SOLANUM-PATCH.md
// says: the published version, with the files that patch names changed and
// nothing else. The dependency audit judges each copy as that published
// version (scripts/vendored-lockfile.mjs), so a stray edit, or a carry-over
// that bumped the version but kept old code, must not pass unseen.
//
// Each copy holds SOLANUM-FILES.sha256: one line per file, the SHA-256 of its
// bytes and its path, and `patched` after the files Solanum changed. The check
// (default) refuses a file missing from the list, a listed file missing, a
// changed hash, a link, or a patched file its SOLANUM-PATCH.md does not name
// as its diff does (`vendor/<dir>/<path>`).
// Where the published crate is in Cargo's registry (CARGO_HOME, by default
// ~/.cargo), it also compares every file not marked `patched` with the
// published one, line endings aside, and refuses a `patched` file that is in
// fact unchanged.
//
// Usage: node scripts/vendored-files.mjs [--root DIR] [--write]
// --write rewrites every list from the copies as they are, marking `patched`
// what differs from the registry's published crate (which must be there). Run
// it only when carrying a patch over, as each SOLANUM-PATCH.md says.
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { vendoredCrates } from "./vendored-lockfile.mjs";

export const LIST = "SOLANUM-FILES.sha256";
const NOT_LISTED = new Set([LIST, "SOLANUM-PATCH.md"]);

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const lf = (bytes) => Buffer.from(bytes.toString("latin1").replace(/\r\n/g, "\n"), "latin1");

/** Every file under `dir`, as forward-slash paths relative to it; links are reported. */
export function filesOf(dir) {
  const files = [];
  const links = [];
  const walk = (d) => {
    for (const name of readdirSync(d).sort()) {
      const p = join(d, name);
      const st = lstatSync(p);
      const rel = relative(dir, p).split(sep).join("/");
      if (st.isSymbolicLink()) links.push(rel);
      else if (st.isDirectory()) walk(p);
      else if (st.isFile() && !NOT_LISTED.has(rel)) files.push(rel);
    }
  };
  walk(dir);
  return { files, links };
}

/** The published crate's folder in Cargo's registry, if it is there and
 * fully extracted (Cargo writes `.cargo-ok` last). */
export function registryCopy(name, version, cargoHome = process.env.CARGO_HOME || join(homedir(), ".cargo")) {
  const src = join(cargoHome, "registry", "src");
  if (!existsSync(src)) return null;
  for (const index of readdirSync(src).sort()) {
    const candidate = join(src, index, `${name}-${version}`);
    if (existsSync(join(candidate, ".cargo-ok")) && existsSync(join(candidate, "Cargo.toml"))) return candidate;
  }
  return null;
}

export function parseList(text) {
  const entries = new Map();
  for (const line of text.split("\n").filter((l) => l.trim() !== "")) {
    const m = line.match(/^([0-9a-f]{64})  (\S+)(  patched)?$/);
    if (!m) throw new Error(`a line that is not "<sha256>  <path>[  patched]": ${line}`);
    entries.set(m[2], { hash: m[1], patched: Boolean(m[3]) });
  }
  return entries;
}

/** What is wrong with one vendored copy. */
export function checkCopy(copy, { name, version, dir }, published) {
  const problems = [];
  const where = `vendor/${dir}`;
  const listPath = join(copy, LIST);
  if (!existsSync(listPath)) return [`${where}: no ${LIST} (node scripts/vendored-files.mjs --write)`];
  let listed;
  try {
    listed = parseList(readFileSync(listPath, "utf8"));
  } catch (e) {
    return [`${where}/${LIST}: ${e.message}`];
  }
  const { files, links } = filesOf(copy);
  for (const l of links) problems.push(`${where}/${l}: a link`);
  const patchNotes = existsSync(join(copy, "SOLANUM-PATCH.md")) ? readFileSync(join(copy, "SOLANUM-PATCH.md"), "utf8") : "";
  for (const f of files) {
    const entry = listed.get(f);
    if (!entry) {
      problems.push(`${where}/${f}: not in ${LIST}`);
      continue;
    }
    const bytes = readFileSync(join(copy, f));
    if (sha256(bytes) !== entry.hash) problems.push(`${where}/${f}: changed since ${LIST} was written`);
    // Named as its diff names it (`vendor/<dir>/<path>`), not merely mentioned:
    // `src-tauri/src/lib.rs` in the notes must not cover a patched `src/lib.rs`.
    if (entry.patched && !patchNotes.includes(`vendor/${dir}/${f}`)) problems.push(`${where}/${f}: marked patched, but SOLANUM-PATCH.md does not name it (as vendor/${dir}/${f}, in its diff)`);
    if (published) {
      const original = join(published, ...f.split("/"));
      const same = existsSync(original) && lf(readFileSync(original)).equals(lf(bytes));
      if (!entry.patched && !same) problems.push(`${where}/${f}: differs from the published ${name} ${version}, but is not marked patched`);
      if (entry.patched && same) problems.push(`${where}/${f}: marked patched, but is the published ${name} ${version}'s`);
    }
  }
  for (const f of listed.keys()) if (!files.includes(f)) problems.push(`${where}/${f}: listed in ${LIST}, but missing`);
  return problems;
}

/** The list for one copy as it is, `patched` where it differs from the published crate. */
export function writeList(copy, published) {
  const { files, links } = filesOf(copy);
  if (links.length > 0) throw new Error(`links in ${copy}: ${links.join(", ")}`);
  const lines = files.map((f) => {
    const bytes = readFileSync(join(copy, f));
    const original = join(published, ...f.split("/"));
    const same = existsSync(original) && lf(readFileSync(original)).equals(lf(bytes));
    return `${sha256(bytes)}  ${f}${same ? "" : "  patched"}`;
  });
  writeFileSync(join(copy, LIST), lines.join("\n") + "\n");
}

function option(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const root = option("--root") ?? join(dirname(fileURLToPath(import.meta.url)), "..");
  const { crates, problems } = vendoredCrates(root);
  for (const crate of crates) {
    const copy = join(root, "src-tauri", "vendor", crate.dir);
    const published = registryCopy(crate.name, crate.version);
    if (process.argv.includes("--write")) {
      if (!published) {
        problems.push(`vendor/${crate.dir}: ${crate.name} ${crate.version} is not in Cargo's registry (cargo fetch first)`);
        continue;
      }
      writeList(copy, published);
    }
    problems.push(...checkCopy(copy, crate, published));
    if (!published) console.log(`vendored-files: ${crate.name} ${crate.version}: not in Cargo's registry here, checked against ${LIST} only`);
  }
  if (problems.length > 0) {
    for (const p of problems) console.error(`vendored-files: ${p}`);
    process.exit(1);
  }
  console.log(`vendored-files: ${crates.map((c) => `${c.name} ${c.version}`).join(", ")}: as their lists and patch notes say`);
}
