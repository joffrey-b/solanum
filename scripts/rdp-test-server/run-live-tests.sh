#!/usr/bin/env bash
# Solanum's RDP live tests (the #[ignore]d `live_rdp_*` tests in src-tauri/src/rdp.rs):
# builds and starts the xrdp fixture on 127.0.0.1:13389 (its sshd, the jump host of
# the jump-host test, on 127.0.0.1:13322), runs them, removes it. The keyboard
# test reads the layout xrdp chose from its log (docker exec into the container).
# Set SOLANUM_RDP_HOST/PORT/USER/PASSWORD as well to include a Windows server (NLA);
# those tests are skipped when the variables are missing.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
image=solanum-rdp-test-server:local
name="solanum-rdp-test-$$"
docker build -q -t "$image" "$here" >/dev/null
docker run -d --rm --name "$name" -p 127.0.0.1:13389:3389 -p 127.0.0.1:13322:22 "$image" >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 50); do
  if (exec 3<>/dev/tcp/127.0.0.1/13389) 2>/dev/null; then break; fi
  sleep 0.2
done
mkdir -p "$repo/dist"
[ -f "$repo/dist/index.html" ] || echo '<!doctype html><title>t</title>' > "$repo/dist/index.html"
cd "$repo/src-tauri"
# The jump host's key, trusted by the test as a session would have saved it.
fingerprint="$(docker exec "$name" ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')"
SOLANUM_XRDP_PORT=13389 SOLANUM_XRDP_SSH_PORT=13322 SOLANUM_XRDP_SSH_FINGERPRINT="${fingerprint#SHA256:}" SOLANUM_XRDP_CONTAINER="$name" cargo test --locked --lib -- --ignored --test-threads=1 live_rdp_
