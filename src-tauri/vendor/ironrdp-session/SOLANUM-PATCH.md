# Solanum's patch of ironrdp-session 0.13.0

This folder is `ironrdp-session` 0.13.0 as published on crates.io (IronRDP commit `0bd400f97fe01ef417e94aab846af84474ad88fb`, `crates/ironrdp-session`; MIT OR Apache-2.0, `LICENSE-MIT` and `LICENSE-APACHE` here), used through `[patch.crates-io]` in `src-tauri/Cargo.toml`, with one file changed: `src/fast_path.rs`. Its `Cargo.lock` and `.cargo-ok` (registry files) are left out; nothing else differs (`diff -r` against `~/.cargo/registry/src/*/ironrdp-session-0.13.0`).

## Why (1.1.0 audit, D-001 and its independent review)

IronRDP decodes and caches the pointer images a server sends, and joins fast-path fragments into one update, before Solanum sees any of it, and none of it was held to what IronRDP's own connector advertises to the server:

- a pointer's width and height are server `u16`s: decoding one allocates width x height x 4 bytes (65535 x 65535 is 16 GiB), and a failed allocation aborts the process, every session with it;
- the pointer cache kept a pointer under any slot the server named (the connector advertises 32);
- a fragmented update grew for as long as the server sent "next" fragments (the connector advertises 8 MB), each one first decompressed with MPPC, which multiplies what the server must send.

## What changes

- `process_pointer_update`: a color, new or large pointer wider or higher than 384 px (the large pointers the connector advertises), or any pointer update naming a cache slot at or past 32, is ignored before it is decoded or cached, as a pointer that fails to decode is: the default pointer is shown and a warning logged.
- `CompleteData`: a first fragment, or a fragment that would take the update past 8 MiB, ends the update with an error (`reason_err!`), which ends the session (Solanum reports it as `Failed`: `rdp::session::unreadable`).

Solanum's test: `rdp::session::tests::what_ironrdp_decodes_for_the_server_is_bounded` (a real `ActiveStage` fed encoded fast-path frames: 32 px and 384 px pointers shown; 385 px and slot 32 not; a fragmented update refused past 8 MiB). It fails on the published crate.

## Keeping it

- On an IronRDP update, take the new published `ironrdp-session`, copy it here as this one was (`cp -r ~/.cargo/registry/src/*/ironrdp-session-<version> vendor/ironrdp-session`, then remove `Cargo.lock` and `.cargo-ok`), apply the diff below again if IronRDP has not made the same checks, re-lock with `cargo metadata --offline`, run the test above and the RDP live tests, and `npm run licenses`.
- When IronRDP bounds these itself, drop the folder and the `[patch.crates-io]` entry.
- Offered upstream: to do (the owner's call; `audit/BACKLOG.md`).

## The diff

```diff
diff --git aironrdp-session-0.13.0/src/fast_path.rs bvendor/ironrdp-session/src/fast_path.rs
index b55bd8e..27f5640 100644
--- aironrdp-session-0.13.0/src/fast_path.rs
+++ bvendor/ironrdp-session/src/fast_path.rs
@@ -21,6 +21,18 @@ use crate::palette::Palette;
 use crate::pointer::PointerCache;
 #[cfg(feature = "qoiz")]
 use crate::qoiz;
+
+// Solanum's patch (vendor/ironrdp-session/SOLANUM-PATCH.md): what a server sends
+// is held to what the client advertised, before anything is decoded or kept.
+/// The largest pointer the client takes: the 384 x 384 large pointers
+/// ironrdp-connector advertises ([MS-RDPBCGR] 2.2.7.2.7).
+const MAX_POINTER_SIZE: u16 = 384;
+/// The pointer cache slots ironrdp-connector advertises
+/// (`DEFAULT_POINTER_CACHE_SIZE`, for color and large pointers alike).
+const POINTER_CACHE_SLOTS: u16 = 32;
+/// The largest fast-path update reassembled from fragments: the
+/// MultifragmentUpdate `max_request_size` ironrdp-connector advertises.
+const MAX_FRAGMENTED_UPDATE: usize = 8 * 1024 * 1024;
 use crate::{SessionError, SessionErrorExt as _, SessionErrorKind, SessionResult, reason_err, rfx};
 
 /// A bounded category for a failed Fast-Path bulk decompression operation.
@@ -547,6 +559,23 @@ impl Processor {
             return Ok(processor_updates);
         }
 
+        // Solanum's patch: a pointer larger than advertised, or in a cache slot
+        // past those advertised, is ignored before it is decoded (which takes
+        // width x height x 4 bytes) or cached (the cache keeps any slot it is
+        // given).
+        let (slot, size) = match &update {
+            PointerUpdateData::Color(p) => (Some(p.cache_index), Some((p.width, p.height))),
+            PointerUpdateData::New(p) => (Some(p.color_pointer.cache_index), Some((p.color_pointer.width, p.color_pointer.height))),
+            PointerUpdateData::Large(p) => (Some(p.cache_index), Some((p.width, p.height))),
+            PointerUpdateData::Cached(p) => (Some(p.cache_index), None),
+            _ => (None, None),
+        };
+        if slot.is_some_and(|s| s >= POINTER_CACHE_SLOTS) || size.is_some_and(|(w, h)| w > MAX_POINTER_SIZE || h > MAX_POINTER_SIZE) {
+            warn!(?slot, ?size, "Ignoring a pointer beyond the advertised size or cache");
+            processor_updates.push(UpdateKind::PointerDefault);
+            return Ok(processor_updates);
+        }
+
         let bitmap_target = if self.pointer_software_rendering {
             PointerBitmapTarget::Software
         } else {
@@ -964,6 +993,9 @@ impl CompleteData {
             Fragmentation::First => {
                 self.check_data_is_empty();
 
+                if data.len() > MAX_FRAGMENTED_UPDATE {
+                    return Err(reason_err!("FastPath", "fragmented update larger than the client advertised"));
+                }
                 self.fragmented_data = Some(FragmentedUpdate {
                     data: data.to_vec(),
                     attributes,
@@ -1005,6 +1037,13 @@ impl CompleteData {
                 return Err(reason_err!("FastPath", "inconsistent fragmented update metadata"));
             }
 
+            // Solanum's patch: never past the MultifragmentUpdate size the client
+            // advertised (the server could otherwise grow this without end).
+            if fragmented_update.data.len().saturating_add(data.len()) > MAX_FRAGMENTED_UPDATE {
+                self.fragmented_data = None;
+                return Err(reason_err!("FastPath", "fragmented update larger than the client advertised"));
+            }
+
             // MS-RDPBCGR 3.2.5.9.3.1 requires equal updateCode and header compression
             // subfield values, but does not require equal compressionFlags. Each fragment
             // has already applied its own compression flags before reassembly.
```
