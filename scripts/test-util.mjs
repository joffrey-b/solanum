// Unit tests of the logic in src/util: terminal input (prompt detection, the
// typed-line tracker and echo check, paste and snippet keys, highlighting),
// the dialog queue, listener cleanup, the Docker live-log run, per-profile
// storage keys, what a terminal-only session shows, the update check's
// once-per-launch rule, the file browser's sizes and which rows of a long
// listing it renders, the serial settings, and what a drag from one pane to the
// other asks of Rust (src/fs/transfer.ts).
// The modules are TypeScript: esbuild (installed with Vite) bundles each one
// for Node, next to the tests in tests/util, and `node --test` runs them.
// Then the tests in tests/scripts: the repository's own scripts, and the
// Android manifest's properties; and, where the folder exists (GitLab, not the
// published tree), the tests of the reviewer agents' guard in .claude/hooks.
// Usage: npm run test:util
import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MODULES = ["secretPrompt", "terminalInput", "highlight", "dialogQueue", "tauriEvents", "liveStream", "profileStorage", "terminalOnly", "updateCheck", "formatSize", "serialSettings", "rdpSettings", "rdpKeys", "rdpWire", "rdpReconnect", "rdpPhone", "rdpViewport", "rdpGestures", "rdpText", "rdpModifiers", "rdpScreen", "fullscreen", "listWindow"];
const OTHERS = { transfer: "fs" };
const TESTS = join(ROOT, "tests", "util");
const SCRIPT_TESTS = join(ROOT, "tests", "scripts");
const HOOK_TESTS = join(ROOT, ".claude", "hooks");

const out = mkdtempSync(join(tmpdir(), "solanum-test-util-"));
let status = 1;
try {
  for (const name of [...MODULES, ...Object.keys(OTHERS)]) {
    await build({
      entryPoints: [join(ROOT, "src", OTHERS[name] ?? "util", `${name}.ts`)],
      bundle: true,
      format: "esm",
      platform: "node",
      logLevel: "warning",
      outfile: join(out, `${name}.mjs`),
    });
  }
  const tests = readdirSync(TESTS).filter((f) => f.endsWith(".test.mjs"));
  for (const f of tests) copyFileSync(join(TESTS, f), join(out, f));
  status = spawnSync(process.execPath, ["--test", ...tests], { cwd: out, stdio: "inherit" }).status ?? 1;
  const scriptTests = [SCRIPT_TESTS, ...(existsSync(HOOK_TESTS) ? [HOOK_TESTS] : [])].flatMap((dir) =>
    readdirSync(dir)
      .filter((f) => f.endsWith(".test.mjs"))
      .map((f) => join(dir, f)),
  );
  const scripts = spawnSync(process.execPath, ["--test", ...scriptTests], { cwd: ROOT, stdio: "inherit" }).status ?? 1;
  status = status || scripts;
} finally {
  rmSync(out, { recursive: true, force: true });
}
process.exit(status);
