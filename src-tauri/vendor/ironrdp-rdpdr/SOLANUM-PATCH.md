# Solanum's patch of ironrdp-rdpdr 0.9.0

This folder is `ironrdp-rdpdr` 0.9.0 as published on crates.io (IronRDP commit `b13befa0db86f48f523a0b2b007e399f9811e0ec`, `crates/ironrdp-rdpdr`; MIT OR Apache-2.0, `LICENSE-MIT` and `LICENSE-APACHE` here), used through `[patch.crates-io]` in `src-tauri/Cargo.toml`, with one file changed: `src/pdu/efs.rs`. Its `Cargo.lock` and `.cargo-ok` (registry files) are left out; nothing else differs (`diff -r` against `~/.cargo/registry/src/*/ironrdp-rdpdr-0.9.0`). `ironrdp-rdpdr-native` (the backends) uses it through the same patch.

## Why (before publishing 1.1.0, owner's go of 2026-11-29)

A shared folder is announced to the server with its name in the device announce's `DeviceData` ([MS-RDPEFS] 2.2.1.3, with `DRIVE_CAPABILITY_VERSION_02`). IronRDP writes it as UTF-16, as the specification's "Unicode" reads; Windows Server 2025 reads it as single bytes up to the first NUL, so it listed every shared folder under its first letter (`s on solanum`, `\\tsclient\s`; found by the writable shared-folder live test). FreeRDP writes the name one byte per character with a NUL (`channels/drive/client/drive_main.c`, `drive_register_drive_path`), replacing `: < > " / \ |` and space with `_`.

## What changes

- `DeviceAnnounceHeader::new_drive`: `DeviceData` is the name one byte per character and a NUL (`single_bytes_with_nul`), with FreeRDP's filter; a character that is not printable ASCII becomes `_` too (Solanum's `rdp_drive::drive_name` only ever gives ASCII letters, digits, `-`, `_` and `.`, with spaces already written `_`). `PreferredDosName` is unchanged (the server ignores it when `DeviceData` is not empty). Printers keep UTF-16.

Solanum's tests: `rdp_drive::tests::the_drive_is_announced_under_its_whole_name` (the encoded announce carries the whole name in single bytes, and the filter), which fails on the published crate; `rdp::session::tests::live_rdp_windows_shared_folder_writable` (Windows lists the share as `\\tsclient\` and the folder's whole name).

## Keeping it

- On an IronRDP update, take the new published `ironrdp-rdpdr`, copy it here as this one was (`cp -r ~/.cargo/registry/src/*/ironrdp-rdpdr-<version> vendor/ironrdp-rdpdr`, then remove `Cargo.lock` and `.cargo-ok`), apply the diff below again if IronRDP still writes UTF-16 there, re-lock with `cargo metadata --offline`, run the tests above and the RDP live tests, and `npm run licenses`.
- When IronRDP sends the name so itself, drop the folder and the `[patch.crates-io]` entry.
- Offered upstream: to do (the owner's call; `audit/BACKLOG.md`).

## The diff

```diff
diff -ru ironrdp-rdpdr-0.9.0/src/pdu/efs.rs vendor/ironrdp-rdpdr/src/pdu/efs.rs
--- ironrdp-rdpdr-0.9.0/src/pdu/efs.rs
+++ vendor/ironrdp-rdpdr/src/pdu/efs.rs
@@ -1332,7 +1332,10 @@
             // null-terminated Unicode name. The field remains mandatory even
             // though the server ignores it when DeviceDataLength is nonzero.
             preferred_dos_name: PreferredDosName::for_drive(&name),
-            device_data: utf16le_with_nul(&name),
+            // Solanum's patch (vendor/ironrdp-rdpdr/SOLANUM-PATCH.md): Windows
+            // reads DeviceData as single bytes up to the first NUL, so UTF-16
+            // showed the drive under its first letter (`\\tsclient\s`).
+            device_data: single_bytes_with_nul(&name),
         }
     }
 
@@ -1578,6 +1581,24 @@
     }
 }
 
+/// Solanum's patch: a drive's name as Windows reads it in DeviceData, one byte
+/// per character and a NUL, with FreeRDP's filter (`drive_register_drive_path`:
+/// `: < > " / \ |` and space become `_`). Anything else that is not printable
+/// ASCII becomes `_` too, so no code page can read it another way and no NUL
+/// inside cuts the name short.
+fn single_bytes_with_nul(s: &str) -> Vec<u8> {
+    let mut out: Vec<u8> = s
+        .chars()
+        .map(|c| match c {
+            ':' | '<' | '>' | '"' | '/' | '\\' | '|' | ' ' => b'_',
+            c if c.is_ascii_graphic() => c as u8,
+            _ => b'_',
+        })
+        .collect();
+    out.push(0);
+    out
+}
+
 fn utf16le_with_nul(s: &str) -> Vec<u8> {
     let mut out = Vec::with_capacity((s.len() + 1) * 2 /* 2 bytes per UTF-16 unit */);
     for unit in s.encode_utf16() {
```
