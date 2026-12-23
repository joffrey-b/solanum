// The Rust targets Solanum ships, for the scripts that look only at what
// ships: the licence list (a crate only some other platform needs is left
// out) and the rust-version check (a crate's rust-version matters only where
// it is compiled). One list, so the two cannot drift apart.
export const SHIP_TARGETS = [
  "x86_64-unknown-linux-gnu",
  "x86_64-pc-windows-msvc",
  "aarch64-apple-darwin",
  "aarch64-linux-android",
  "armv7-linux-androideabi",
];

// `cargo metadata`'s arguments that limit it to those targets.
export const filterPlatformArgs = () => SHIP_TARGETS.flatMap((target) => ["--filter-platform", target]);
