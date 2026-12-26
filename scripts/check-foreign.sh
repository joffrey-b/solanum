#!/usr/bin/env bash
# Type-checks the whole crate, tests included, for Windows or macOS on a Linux machine, in a minute:
#
#   bash scripts/check-foreign.sh windows            # cargo check
#   bash scripts/check-foreign.sh macos
#   bash scripts/check-foreign.sh windows clippy -- -D clippy::correctness
#
# Nothing is linked and nothing runs, so the C code, the archives and the Windows resources the build
# scripts ask for need not be real: stand-ins make empty ones. What it finds is what the compiler finds
# (a wrong type, a missing import, a call one system does not have). Whether the code works there is for
# the pipeline's Windows jobs and the release workflow's macOS one to say.
#
# Needs the target once: rustup target add x86_64-pc-windows-msvc (or aarch64-apple-darwin). Its output
# goes to a target folder of its own, src-tauri/target/foreign, never into one a real build uses.
set -euo pipefail

case "${1:-}" in
  windows) target=x86_64-pc-windows-msvc ;;
  macos)   target=aarch64-apple-darwin ;;
  *) echo "usage: $0 windows|macos [check|clippy] [cargo arguments]" >&2; exit 2 ;;
esac
shift
command=check
case "${1:-}" in check|clippy) command=$1; shift ;; esac

root=$(cd "$(dirname "$0")/.." && pwd)
installed=$(rustup target list --installed)
if ! grep -qx "$target" <<<"$installed"; then
  echo "check-foreign: run this first: rustup target add $target" >&2
  exit 1
fi
[ -e "$root/dist/index.html" ] || { echo "check-foreign: dist/index.html is missing (npm run build, or an empty file)" >&2; exit 1; }

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/src-tauri/target}/foreign"
# Always at the same place: build scripts run again when the path of a tool changes.
tools=$CARGO_TARGET_DIR/tools
mkdir -p "$tools"

# A C compiler: every object asked for is made, empty. Asked who it is, it says clang. Not named `cc`:
# that is the linker of the build scripts, which are this machine's own programs and must run.
cat > "$tools/foreign-cc" <<'TOOL'
#!/usr/bin/env bash
made=
previous=
for a in "$@"; do
  case "$a" in -Fo?*|/Fo?*) : > "${a:3}"; made=1 ;; esac
  if [ "$previous" = -o ]; then : > "$a"; made=1; fi
  previous=$a
done
[ -n "$made" ] || echo "clang version 18.0.0"
TOOL
# An archiver, by either system's conventions: an empty archive.
cat > "$tools/foreign-ar" <<'TOOL'
#!/usr/bin/env bash
for a in "$@"; do
  case "$a" in
    [-/][oO][uU][tT]:*) printf '!<arch>\n' > "${a:5}" ;;
    -*|/*:*) ;;
    *.a) [ -e "$a" ] || printf '!<arch>\n' > "$a" ;;
  esac
done
TOOL
# The Windows resource compiler: an empty resource.
cat > "$tools/llvm-rc" <<'TOOL'
#!/usr/bin/env bash
previous=
for a in "$@"; do
  case "$previous" in [-/][fF][oO]) : > "$a" ;; esac
  case "$a" in [-/][fF][oO]?*) : > "${a:3}" ;; esac
  previous=$a
done
TOOL
chmod +x "$tools"/foreign-cc "$tools"/foreign-ar "$tools"/llvm-rc
# The names some build scripts look for by themselves.
ln -sf foreign-cc "$tools/clang-cl"
ln -sf foreign-ar "$tools/llvm-lib"

name=${target//-/_}
if [ "$target" = x86_64-pc-windows-msvc ]; then
  export "CC_$name=$tools/clang-cl" "CXX_$name=$tools/clang-cl" "AR_$name=$tools/llvm-lib"
else
  export "CC_$name=$tools/foreign-cc" "CXX_$name=$tools/foreign-cc" "AR_$name=$tools/foreign-ar"
  export SDKROOT="$tools"   # else they ask Xcode where it is
fi
export PATH="$tools:$PATH" CARGO_INCREMENTAL=0

cd "$root/src-tauri"
what=(--lib --tests)
[ "$command" = clippy ] && what=(--all-targets)
cargo "$command" --locked "${what[@]}" --target "$target" "$@"
