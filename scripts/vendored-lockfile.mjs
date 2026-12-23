// Writes a copy of src-tauri/Cargo.lock for `cargo audit` in which every
// crate Solanum vendors (src-tauri/vendor/<dir>, patched in through
// `[patch.crates-io]`) gets its crates.io source back.
//
// A path-patched crate has no `source` line in Cargo.lock, and cargo-audit
// (rustsec) skips every package without the crates.io source when it matches
// advisories and yanked versions. So without this the vendored copies
// (IronRDP's session and rdpdr, russh-sftp) would never fail the audit. Each
// copy is the published version with Solanum's patch (its SOLANUM-PATCH.md;
// scripts/vendored-files.mjs checks that it is), so an advisory on that
// version concerns it too.
//
// It also refuses a lockfile in which any other package would escape the
// audit: one without the crates.io source (a path or git patch outside
// src-tauri/vendor, a crate from another registry) other than Solanum itself.
//
// Usage: node scripts/vendored-lockfile.mjs [--root DIR] --out FILE
// (npm run audit:cargo writes it to a temporary file and runs cargo audit on
// it.) Fails (exit 1, nothing written) on any of the above, on a vendor folder
// without a Cargo.toml naming a package and version, on its crate not being
// in the lockfile exactly once as a package without a source, or on --out
// inside the repository.
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index";
/** The package the lockfile is for, which has no source of its own. */
export const ROOT_PACKAGE = "solanum";

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const field = (block, key) => block.match(new RegExp(`^${key} = "([^"]*)"$`, "m"))?.[1];

/** The `[package]` name and version of a published (normalised) Cargo.toml. */
export function packageOf(manifest) {
  const section = manifest.replace(/\r\n/g, "\n").split(/^\[/m).find((s) => s.startsWith("package]"));
  if (!section) return null;
  const name = section.match(/^name\s*=\s*"([^"]+)"/m)?.[1];
  const version = section.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
  return name && version ? { name, version } : null;
}

/**
 * The lockfile with `source` put back for each vendored crate, and what is
 * wrong. A vendored crate must be a `[[package]]` exactly once, with that name
 * and version and no source of its own; every other package but the root must
 * have the crates.io source.
 */
export function restoreSources(lockText, vendored) {
  const problems = [];
  const lock = lockText.replace(/\r\n/g, "\n");
  // Every table, so a `[[patch.unused]]` after the last package is its own.
  const blocks = lock.split(/(?=^\[)/m);
  const isPackage = (b) => b.startsWith("[[package]]\n");
  for (const { name, version, dir } of vendored) {
    const named = (b) => new RegExp(`^name = "${escape(name)}"$`, "m").test(b) && field(b, "version") === version;
    const matches = blocks.map((block, i) => ({ block, i })).filter(({ block }) => isPackage(block) && named(block));
    if (blocks.some((b) => b.startsWith("[[patch.unused]]\n") && named(b))) {
      problems.push(`vendor/${dir}: Cargo.lock lists ${name} ${version} as an unused patch: the build takes another version`);
      continue;
    }
    if (matches.length !== 1) {
      problems.push(`vendor/${dir}: ${name} ${version} is in Cargo.lock ${matches.length} times, not once`);
      continue;
    }
    const { block, i } = matches[0];
    if (field(block, "source") !== undefined) {
      problems.push(`vendor/${dir}: ${name} ${version} has a source in Cargo.lock: is it patched in?`);
      continue;
    }
    blocks[i] = block.replace(`\nversion = "${version}"\n`, `\nversion = "${version}"\nsource = "${CRATES_IO}"\n`);
  }
  // Nothing else may escape the audit.
  for (const block of blocks.filter(isPackage)) {
    const name = field(block, "name");
    const source = field(block, "source");
    if (source === CRATES_IO) continue;
    if (source === undefined && name === ROOT_PACKAGE) continue;
    if (source === undefined && vendored.some((v) => v.name === name && v.version === field(block, "version"))) continue;
    problems.push(`${name} ${field(block, "version")}: its source (${source ?? "none: a path patch outside src-tauri/vendor"}) is not crates.io, so the audit would skip it`);
  }
  return { text: blocks.join(""), problems };
}

/** Every vendor folder's crate, or the problems found. */
export function vendoredCrates(root) {
  const vendor = join(root, "src-tauri", "vendor");
  const crates = [];
  const problems = [];
  if (!existsSync(vendor)) return { crates, problems };
  for (const entry of readdirSync(vendor, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    if (!entry.isDirectory()) {
      problems.push(`vendor/${entry.name}: not a plain folder`);
      continue;
    }
    const manifest = join(vendor, entry.name, "Cargo.toml");
    const pkg = existsSync(manifest) ? packageOf(readFileSync(manifest, "utf8")) : null;
    if (!pkg) problems.push(`vendor/${entry.name}: no Cargo.toml with a package name and version`);
    else crates.push({ ...pkg, dir: entry.name });
  }
  return { crates, problems };
}

/** The derived lockfile's text, or the problems that refuse it. */
export function derive(root) {
  const { crates, problems } = vendoredCrates(root);
  const restored = restoreSources(readFileSync(join(root, "src-tauri", "Cargo.lock"), "utf8"), crates);
  return { crates, text: restored.text, problems: [...problems, ...restored.problems] };
}

/** Whether `out` would land inside the repository (the real lockfile included). */
export function insideRoot(root, out) {
  // Where it would really be written: an existing file (or link) resolved,
  // else the folder it would be made in.
  const dir = dirname(resolve(out));
  const o = existsSync(out) ? realpathSync(out) : join(existsSync(dir) ? realpathSync(dir) : dir, basename(out));
  const r = existsSync(root) ? realpathSync(root) : resolve(root);
  return o === r || o.startsWith(r + sep);
}

function option(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const root = option("--root") ?? join(dirname(fileURLToPath(import.meta.url)), "..");
  const out = option("--out");
  if (!out) {
    console.error("vendored-lockfile: --out FILE is required");
    process.exit(2);
  }
  let link = false;
  try {
    link = lstatSync(out).isSymbolicLink();
  } catch {
    // Not there yet: written new.
  }
  if (link) {
    console.error(`vendored-lockfile: --out ${out} is a link: write it to a temporary folder`);
    process.exit(2);
  }
  if (insideRoot(root, out)) {
    console.error(`vendored-lockfile: --out ${out} is inside the repository: write it to a temporary folder`);
    process.exit(2);
  }
  const { crates, text, problems } = derive(root);
  if (problems.length > 0) {
    for (const p of problems) console.error(`vendored-lockfile: ${p}`);
    process.exit(1);
  }
  writeFileSync(out, text);
  console.log(`vendored-lockfile: ${crates.map((c) => `${c.name} ${c.version}`).join(", ") || "no vendored crate"}: sources restored in ${out}`);
}
