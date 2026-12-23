# Solanum's patch of russh 0.67.1

This folder is `russh` 0.67.1 as published on crates.io (repository `warp-tech/russh`, commit `44cdd087752f990b02e32ed6558c39050d3bc715`, path `russh`; Apache-2.0), used through `[patch.crates-io]` in `src-tauri/Cargo.toml`, with two files changed: `src/channels/queue.rs` and `src/client/encrypted.rs`, each saying so at its top (Apache-2.0 section 4(b)). The published crate ships no licence file, so `LICENSE-APACHE` is added here: the Apache License 2.0 as `serde` ships it, the text the licence list (`THIRD-PARTY-LICENSES.txt`) gives russh too (Apache-2.0 section 4(a)). Its `Cargo.lock` and `.cargo-ok` (registry files) are left out; nothing else differs (`diff -r` against `~/.cargo/registry/src/*/russh-0.67.1`). The published files are LF already.

## Why (December 2026 audit, batch 7B)

russh 0.67 replaced the channel's tokio queue with its own (`src/channels/queue.rs`): data a reader has not taken waits there, up to the channel's window, and no longer stops the connection. Three things it kept are changed here. The session keeps each channel's record, and with it the queue's sender, in `Session::channels` until the server's CLOSE has been handled, and that handler forgets the record only for a channel still open on both sides:

1. **A dropped reader left its data behind.** Dropping a `QueueReceiver` closed the queue but kept what was in it, as long as the session kept the sender. 0.65's tokio receiver freed its messages when dropped.
2. **A channel the client closed first kept its record for the rest of the connection.** `Encrypted::close` removes the channel from the protocol map (`session.rs`) at once; when the server's CLOSE then arrives, `is_established_channel` is false and the handler returned early (`client/encrypted.rs`), leaving the entry in `Session::channels`: a few hundred bytes per channel, and the unread data with it before change 1. Solanum closes first on every tunnel connection that ends, a Stop, `Answer`'s `Drop`, a terminal tab closed mid-output, an SFTP session closed mid-download, so a long session with many short tunnel connections grew without end (`audit/BACKLOG.md` item 29).
3. **Data of alternating kinds cost 16 bytes a packet** (batch 7B's security review). Waiting data is kept as runs, each a buffer and a list of stretches (the kind and length of each part); a packet of another kind than the last adds a 16-byte stretch, which the window does not count. A server sending 1-byte packets of data and extended data in turn made one unread channel hold 33 times its window: about 66 MiB on a 2 MiB window, and with a remote tunnel, whose connections the server opens and can stop being read (it withholds the window for Solanum's writes, so the local service stops reading), 512 of them: about 33 GiB.

## What changes

- **`QueueReceiver::drop`** takes the queue's entries out under its lock and drops them after it: what was unread goes with the reader, whatever closes the channel.
- **The CHANNEL_CLOSE handler**, at its early return: when the channel is in `Session::channels` but no longer in the protocol map (the client closed it first), its record is removed. A channel still waiting for its open's answer is in the protocol map and is left as before; an id the session does not know removes nothing.
- **`MAX_STRETCHES` (1,024) in `State::push`:** a packet of another kind than the last, on a run that already holds that many stretches, takes a slot of its own (`push_entry`) instead of a stretch. A channel then holds at most `capacity` (100) runs of 1,024 stretches, 16 KiB each, so about 1.6 MiB beside its data (at most about twice the window in buffers); past 100 entries the session waits for the reader, as it does for any message that takes a slot. Data of one kind still joins its stretch, so ordinary traffic never meets the cap; nothing is dropped and the order is kept.
- **What a reader sees:** one kept after Solanum's own close now ends (`None`) when the server's CLOSE arrives, instead of waiting for the connection to end. Every reader Solanum keeps after closing was checked for it (batch 7B's plan): `terminal_io::pump` returns `Closed` before it reads again; the Docker streams and `remote_exec` read no channel they have closed; an SFTP session's reader (the mirror's too) ends with its session anyway; `ssh_connect::close_unread` drops its reader first.

Solanum's tests (`src-tauri/src/ssh_connect.rs`, through a counting allocator in the test binary only, `alloc_count` in `src-tauri/src/lib.rs`):
- `a_dropped_reader_frees_what_it_left_unread`: 1 MiB waiting on a channel the server keeps open; dropping its reader must free it. On the published crate it frees nothing.
- `channels_closed_first_leave_no_record`: 1,000 channels closed first, each answered by the server's CLOSE, must keep less than 64 KiB in all. On the published crate they keep 281 bytes each.
- `alternating_packets_on_an_unread_channel_are_bounded`: 600,000 1-byte packets of alternating kinds on a channel nobody reads must hold less than 8 MiB. Without the cap they hold 18 MB.

russh's own tests in `src/channels/queue.rs` (Solanum's suite does not run them): `consecutive_data_shares_a_slot` alternates kinds 500 times instead of 1,000, which a run no longer holds in one slot, and `a_full_run_takes_a_slot_for_another_kind` is added (another kind takes a slot past `MAX_STRETCHES`, the same kind still joins, the order is kept). They, and the rest of russh's lib tests (258 passed, one ignored as published), were run on 2026-12-23 in a copy of this folder whose `Cargo.toml` left out the examples, integration tests, benchmarks and the optional `criterion` and `sntrup-kem`, with Solanum's features (`cargo test --no-default-features --features ring,flate2,... --lib`): russh's whole dev-dependency set is not in Solanum's lockfile.

## Keeping it

- **`cargo update -p russh` no longer applies:** the version Cargo builds is this folder's. `src-tauri/Cargo.toml`'s requirement (`version = "0.67.1"`) must name it.
- **On a russh update:** take the new published version (with the new version in `Cargo.toml`'s requirement this folder no longer matches it, so `cargo fetch` puts the published crate in Cargo's registry), copy it here as this one was (`cp -r ~/.cargo/registry/src/*/russh-<version> vendor/russh`, then remove `Cargo.lock` and `.cargo-ok`, and add `LICENSE-APACHE` again unless the crate ships one), apply the diff below again unless russh frees a dropped reader's data, forgets a channel closed first and bounds a run's stretches itself, re-lock with `cargo metadata --offline`, run the three tests above, the SSH live tests and `npm run licenses`, then `node scripts/vendored-files.mjs --write`. Check the `client::Handler` trait for a new `server_channel_open_*` default that accepts (`ssh_connect::refuse_unrequested_channels!`).
- **The file list:** `SOLANUM-FILES.sha256` lists every file with its SHA-256, the patched ones (and `LICENSE-APACHE`) marked. `scripts/vendored-files.mjs` (run by `npm run test:util`) refuses any other change, and compares every unmarked file with the published crate where Cargo's registry holds it. The dependency audit judges this copy as the published version (`npm run audit:cargo`, through `scripts/vendored-lockfile.mjs`), so an advisory on russh 0.67.1 still fails the audit.
- **When to drop it:** when a released russh passes the three tests above. Then drop the folder and the `[patch.crates-io]` entry.
- **Offered upstream:** to do (the owner's call; `audit/BACKLOG.md`).

`vendor/russh/LICENSE-APACHE` is added, not changed: the published crate has none.

## The diff

```diff
--- russh-0.67.1/src/channels/queue.rs
+++ vendor/russh/src/channels/queue.rs
@@ -1,3 +1,6 @@
+// Modified by Solanum (see SOLANUM-PATCH.md beside Cargo.toml): a dropped receiver frees what it left unread,
+// and a run of queued data holds at most `MAX_STRETCHES` changes of kind.
+// The rest of this file is russh 0.67.1 as published (Apache-2.0).
 //! The queue between a session and the [`super::ChannelReadHalf`] of one of
 //! its channels.
 //!
@@ -26,6 +29,14 @@
     Data(BytesMut, VecDeque<(Option<u32>, usize)>),
 }
 
+/// Solanum's patch: the changes of kind one run may hold. Past it, data of
+/// another kind takes a slot of its own, so a peer that alternates 1-byte
+/// packets of two kinds makes a channel hold at most `capacity` runs of
+/// this many stretches (100 x 16 KiB with russh's default capacity) beside
+/// its data, instead of 33 times the window; past `capacity` entries the
+/// session waits, as it does for other messages.
+const MAX_STRETCHES: usize = 1024;
+
 fn data_parts(msg: &ChannelMsg) -> Option<(Option<u32>, &Bytes)> {
     match msg {
         ChannelMsg::Data { data } => Some((None, data)),
@@ -54,6 +65,16 @@
         if data.is_empty() {
             return Ok(());
         }
+        // Solanum's patch: a full run takes no further change of kind.
+        let run_full = matches!(
+            self.entries.back(),
+            Some(Entry::Data(_, stretches))
+                if stretches.len() >= MAX_STRETCHES
+                    && stretches.back().is_some_and(|(last, _)| *last != ext)
+        );
+        if run_full {
+            return self.push_entry(msg);
+        }
         // The tail is a single data message. Convert it to a run that can grow
         if let Some(Entry::Msg(tail)) = self.entries.back()
             && let Some((tail_ext, tail_data)) = data_parts(tail)
@@ -247,6 +268,12 @@
 impl Drop for QueueReceiver {
     fn drop(&mut self) {
         self.close();
+        // Solanum's patch: what was queued and not read goes with the reader.
+        // The session can keep this queue's sender for the rest of the
+        // connection (a channel the client closed first), and with it every
+        // byte the reader left, up to the window.
+        let unread = std::mem::take(&mut self.0.lock().entries);
+        drop(unread);
     }
 }
 
@@ -273,8 +300,10 @@
         for _ in 0..1000 {
             sender.try_send(data(b"ab")).expect("joins the data");
         }
-        // Kinds may alternate. An empty packet is dropped
-        for _ in 0..1000 {
+        // Kinds may alternate. An empty packet is dropped. (Solanum's patch:
+        // 500 turns keep the run under `MAX_STRETCHES`; the published test
+        // took 1,000, which a run no longer holds.)
+        for _ in 0..500 {
             sender.try_send(stderr(b"e")).expect("joins the data");
             sender.try_send(data(b"")).expect("dropped");
             sender.try_send(stderr(b"f")).expect("joins the data");
@@ -288,7 +317,7 @@
             Some(ChannelMsg::Data { data }) => assert_eq!(data.len(), 2000),
             other => panic!("unexpected {other:?}"),
         }
-        for _ in 0..1000 {
+        for _ in 0..500 {
             match receiver.recv().await {
                 Some(ChannelMsg::ExtendedData { data, ext: 1 }) => assert_eq!(&data[..], b"ef"),
                 other => panic!("unexpected {other:?}"),
@@ -302,6 +331,45 @@
         assert!(receiver.is_empty());
     }
 
+    /// Solanum's patch: a run that holds `MAX_STRETCHES` changes of kind
+    /// takes no further one; data of another kind then takes a slot, data of
+    /// the same kind still joins, the order is kept and nothing is dropped.
+    #[tokio::test]
+    async fn a_full_run_takes_a_slot_for_another_kind() {
+        let (sender, mut receiver) = queue(2);
+        for n in 0..MAX_STRETCHES {
+            let msg = if n % 2 == 0 { data(b"d") } else { stderr(b"e") };
+            sender.try_send(msg).expect("joins the run");
+        }
+        // The run holds `MAX_STRETCHES` stretches, the last one stderr.
+        sender.try_send(stderr(b"f")).expect("the same kind joins the last stretch");
+        sender.try_send(data(b"g")).expect("another kind takes the second slot");
+        sender.try_send(data(b"h")).expect("and data behind it joins that");
+        sender.try_send(stderr(b"i")).expect("the second run takes its own changes");
+        assert!(sender.try_send(ChannelMsg::Eof).is_err(), "both slots are taken");
+
+        for n in 0..MAX_STRETCHES - 1 {
+            match (n % 2, receiver.recv().await) {
+                (0, Some(ChannelMsg::Data { data })) => assert_eq!(&data[..], b"d"),
+                (1, Some(ChannelMsg::ExtendedData { data, ext: 1 })) => assert_eq!(&data[..], b"e"),
+                (_, other) => panic!("unexpected {other:?} at {n}"),
+            }
+        }
+        match receiver.recv().await {
+            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => assert_eq!(&data[..], b"ef"),
+            other => panic!("unexpected {other:?}"),
+        }
+        match receiver.recv().await {
+            Some(ChannelMsg::Data { data }) => assert_eq!(&data[..], b"gh"),
+            other => panic!("unexpected {other:?}"),
+        }
+        match receiver.recv().await {
+            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => assert_eq!(&data[..], b"i"),
+            other => panic!("unexpected {other:?}"),
+        }
+        assert!(receiver.is_empty());
+    }
+
     #[tokio::test]
     async fn data_joins_a_partly_read_run() {
         let (sender, mut receiver) = queue(1);
--- russh-0.67.1/src/client/encrypted.rs
+++ vendor/russh/src/client/encrypted.rs
@@ -1,3 +1,5 @@
+// Modified by Solanum (see SOLANUM-PATCH.md beside Cargo.toml): a server CLOSE for a channel the client closed first forgets its record.
+// The rest of this file is russh 0.67.1 as published (Apache-2.0).
 // Copyright 2016 Pierre-Étienne Meunier
 //
 // Licensed under the Apache License, Version 2.0 (the "License");
@@ -565,6 +567,20 @@
                 let channel_num = map_err!(ChannelId::decode(&mut r))?;
                 map_err!(ensure_end(&r))?;
                 if !self.common.is_established_channel(channel_num) {
+                    // Solanum's patch: a channel the client closed first is
+                    // gone from the protocol map; the server's CLOSE that
+                    // answers it ends its record here too, or the record
+                    // stays for the rest of the connection. A channel still
+                    // waiting for its open's answer is in that map, and is
+                    // left as it was.
+                    let closed_by_client = self
+                        .common
+                        .encrypted
+                        .as_ref()
+                        .is_some_and(|enc| !enc.channels.contains_key(&channel_num));
+                    if closed_by_client {
+                        self.channels.remove(&channel_num);
+                    }
                     return Ok(());
                 }
                 if let Some(ref mut enc) = self.common.encrypted {
```
