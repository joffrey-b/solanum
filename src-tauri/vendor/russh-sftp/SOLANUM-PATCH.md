# Solanum's patch of russh-sftp 3.0.1

This folder is `russh-sftp` 3.0.1 as published on crates.io (Apache-2.0, `LICENSE` here), used through `[patch.crates-io]` in `src-tauri/Cargo.toml`, with three files changed: `src/client/session.rs`, `src/client/rawsession.rs` and `src/client/mod.rs`, each saying so at its top (Apache-2.0 section 4(b)). The published crate's line endings are mixed (most files CRLF); here every file is LF, as the rest of the tree. Its `Cargo.lock`, `.cargo-ok`, `.cargo_vcs_info.json`, `.github`, `.gitignore` and `deny.toml` (registry and repository files) are left out; nothing else differs (`diff -ru --strip-trailing-cr` against `~/.cargo/registry/src/*/russh-sftp-3.0.1`).

## Why (December 2026 audit, A-002, batch 2b)

`SftpSession::read_dir` reads a folder until the server says EOF and keeps everything, re-collecting the whole list each round (quadratic): a server that never says EOF, or sends one name at a time, makes Solanum hold memory and spin without end. Its `RawSftpSession` (`opendir`, `readdir`, `close`) is private inside `SftpSession`, in 3.0.1 and in 4.0.0. This patch gives Solanum the raw session, so that its listings go through `opendir`/`readdir`/`close` with limits of its own (`src-tauri/src/sftp_list.rs`; Solanum never calls `read_dir`), and whether a session has ended, so that a cached session that ended is opened again (`cached_sftp` in `src-tauri/src/lib.rs`) instead of failing every request until a reconnect; and it makes the session end with its reader even while a write is held up, so that this is true.

## What changes

- `SftpSession::raw(&self) -> &RawSftpSession`.
- `RawSftpSession::is_closed(&self) -> bool`: `tx.is_closed()`, true once the session's writer task has ended. A live session never reads as closed.
- The writer task (`client/mod.rs`) races its write and its shutdown against the cancellation the reader sets when it ends. Published, it awaited `write_all` inside its loop's branch, so a write waiting on a channel window the server never opens kept the task, and with it the session's sender, alive after the reader had ended (the session never read as closed, every request queued behind the write until its timeout).

Solanum's tests: `sftp_list.rs` (listings with limits through `raw()`: they do not build on the published crate), `sftp_packet_limit_tests` in `src-tauri/src/lib.rs`: `an_sftp_packet_past_the_size_limit_ends_the_session_at_once` (both accessors), `a_session_whose_writes_are_held_up_still_ends_with_its_reader` (the writer: it fails without the patch), `a_cached_session_that_ended_is_taken_out`.

## Keeping it

- This copy is outside `cargo audit` unless its source is put back: `npm run audit:cargo` (what both audit jobs run) audits the copy of `Cargo.lock` that `scripts/vendored-lockfile.mjs` writes, where every crate in `src-tauri/vendor/` gets its crates.io source back, so an advisory on 3.0.1 still fails the audit.
- `SOLANUM-FILES.sha256` lists every file with its SHA-256, the patched ones marked; `scripts/vendored-files.mjs` (run by `npm run test:util`) refuses any other change, and where Cargo's registry holds the published 3.0.1 it compares every unmarked file with it.
- On a russh-sftp update, take the new published version, copy it here as this one was (its `Cargo.toml`, `Cargo.toml.orig`, `LICENSE`, `README.md`, `src`, `examples` and `benches`, then `sed -i 's/\r$//'` on every file), apply the diff below again, run `node scripts/vendored-files.mjs --write` (with the new version in Cargo's registry: `cargo fetch` first), re-lock with `cargo metadata --offline`, run the tests above and the SSH live tests, and `npm run licenses`.
- russh-sftp 4.0 changes every path argument to `SftpString` (and adds `posix_rename`): its own batch, `audit/BACKLOG.md`.
- When russh-sftp gives access to the raw session or a listing with limits itself, and its writer task ends with its reader, drop the folder and the `[patch.crates-io]` entry.
- Offered upstream: to do (the owner's call; `audit/BACKLOG.md`).

## The diff

```diff
diff -ru --strip-trailing-cr russh-sftp-3.0.1/src/client/mod.rs vendor/russh-sftp/src/client/mod.rs
--- russh-sftp-3.0.1/src/client/mod.rs
+++ vendor/russh-sftp/src/client/mod.rs
@@ -1,3 +1,7 @@
+// Modified by Solanum (see SOLANUM-PATCH.md beside Cargo.toml): the writer task's write and
+// shutdown end when the reader has, as the loop did between writes.
+// The rest of this file is russh-sftp 3.0.1 as published (Apache-2.0).
+
 pub mod error;
 pub mod fs;
 mod handler;
@@ -130,14 +134,25 @@
             select! {
                 data = rx.recv() => {
                     let Some(data) = data else { break; };
+                    // Solanum: a write or shutdown the channel's window holds
+                    // up must not keep this task, and so the session's sender,
+                    // alive once the reader has ended (`RawSftpSession::is_closed`).
                     if data.is_empty() {
-                        let _ = wr.shutdown().await;
+                        select! {
+                            _ = wr.shutdown() => {},
+                            _ = wc.cancelled() => {},
+                        }
                         break;
                     }
 
-                    if let Err(error) = wr.write_all(&data[..]).await {
-                        warn!("{}", error);
-                        break;
+                    select! {
+                        written = wr.write_all(&data[..]) => {
+                            if let Err(error) = written {
+                                warn!("{}", error);
+                                break;
+                            }
+                        },
+                        _ = wc.cancelled() => break,
                     }
                 },
                 _ = wc.cancelled() => break,
diff -ru --strip-trailing-cr russh-sftp-3.0.1/src/client/rawsession.rs vendor/russh-sftp/src/client/rawsession.rs
--- russh-sftp-3.0.1/src/client/rawsession.rs
+++ vendor/russh-sftp/src/client/rawsession.rs
@@ -1,3 +1,6 @@
+// Modified by Solanum (see SOLANUM-PATCH.md beside Cargo.toml): `RawSftpSession::is_closed`, whether the session has ended.
+// The rest of this file is russh-sftp 3.0.1 as published (Apache-2.0).
+
 use bytes::Bytes;
 use dashmap::DashMap as HashMap;
 use std::{
@@ -198,6 +201,17 @@
 }
 
 impl RawSftpSession {
+    /// Whether the session has ended: its writer task is gone, so every
+    /// request would fail. The writer ends with the reader (the stream failed
+    /// or ended, a packet was refused), on `close`, or when a write fails,
+    /// even while a write waits on a channel window the server never opens
+    /// (Solanum's patch to the writer task in `client/mod.rs`); a live session
+    /// never reads as closed. (Solanum: a cached session that ended is opened
+    /// again.)
+    pub fn is_closed(&self) -> bool {
+        self.tx.is_closed()
+    }
+
     pub fn new<S>(stream: S) -> Self
     where
         S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
diff -ru --strip-trailing-cr russh-sftp-3.0.1/src/client/session.rs vendor/russh-sftp/src/client/session.rs
--- russh-sftp-3.0.1/src/client/session.rs
+++ vendor/russh-sftp/src/client/session.rs
@@ -1,3 +1,6 @@
+// Modified by Solanum (see SOLANUM-PATCH.md beside Cargo.toml): `SftpSession::raw`, the session's `RawSftpSession`, for a listing with limits.
+// The rest of this file is russh-sftp 3.0.1 as published (Apache-2.0).
+
 use std::sync::Arc;
 use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
 
@@ -89,6 +92,12 @@
         self.session.set_timeout(secs);
     }
 
+    /// The raw session under this one (Solanum: a folder listing with its own
+    /// limits, through `opendir`/`readdir`/`close`, instead of `read_dir`).
+    pub fn raw(&self) -> &RawSftpSession {
+        &self.session
+    }
+
     /// Closes the inner channel stream.
     pub async fn close(&self) -> SftpResult<()> {
         self.session.close_session()
```
