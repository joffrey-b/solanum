# Solanum's patch of ironrdp-pdu 0.12.0

This folder is `ironrdp-pdu` 0.12.0 as published on crates.io (IronRDP commit `5ea5b359f3c1e6367237a51e9856d3d620989bba`, `crates/ironrdp-pdu`; MIT OR Apache-2.0, `LICENSE-MIT` and `LICENSE-APACHE` here), used through `[patch.crates-io]` in `src-tauri/Cargo.toml`, with one file changed: `src/crypto/rsa.rs`. Its `Cargo.lock` and `.cargo-ok` (registry files) are left out; nothing else differs (`diff -r` against `~/.cargo/registry/src/*/ironrdp-pdu-0.12.0`).

## Why (batch 7, 2026-12-23)

xrdp 0.9 (0.9.21 in Debian 12, the owner's Mint VM) answers every client with the same Server License Request, `g_lic1` in its `libxrdp/xrdp_sec.c`. It is hard-coded, and its proprietary certificate's RSA key:
- declares 512 bits (keylen 72, bitlen 512), but its modulus's most significant byte is `0x70`, so the key is 511 bits;
- is what licensing encrypts the premaster secret with.

`ironrdp-pdu` 0.11 read that modulus wrongly: the little-endian bytes, padding included, as a big-endian integer, 576 bits. So its 512-bit minimum passed, and xrdp, which never checks the result, connected. 0.12 reads it correctly (#2105), and the minimum (`MIN_MODULUS_BITS`, in `encrypt_le`) refuses it. So IronRDP 0.14 connects to no xrdp 0.9 server: "[ClientNewLicenseRequest] custom error", from "RSA public key modulus is shorter than 512 bits".

Inside TLS, where Solanum always is (it never offers Standard RDP Security), the licensing key protects only the licensing messages.

## What changes

- **`encrypt_with_public_key`:** licensing is its only caller (`client_license_info.rs`, `client_new_license_request`). It takes:
  - a modulus of at least 505 bits (`MIN_LICENSING_MODULUS_BITS`): a 64-byte key whose top byte is not zero, larger than the 48-byte premaster secret it encrypts, and never zero;
  - and refuses one past 16384 bits (`MAX_LICENSING_MODULUS_BITS`), or an exponent past 32 bits. Proprietary keys carry a u32 exponent, and licence servers' X.509 keys use 65537. The server picks both numbers, and the exponentiation, which no await can interrupt, would otherwise take as long as it chose (batch 7's security review). This is older than the patch: upstream 0.11 and 0.12 have no upper bound.

  It does the modular exponentiation itself instead of calling `encrypt_le`.
- **`encrypt_le` is unchanged** (512 bits). Standard RDP Security's `encrypt_client_random` keeps it.

Upstream has a pull request for the same problem, Devolutions/IronRDP#2910 ("fix(pdu): accept 512-bit RSA keys with a 511-bit modulus", opened 2026-12-22): <https://github.com/Devolutions/IronRDP/pull/2910>. It applies the 512-bit minimum to the modulus width the server declares, as FreeRDP does, for licensing and Standard RDP Security alike, and checks that the modulus is larger than the message. This patch is narrower: licensing only, Standard Security kept as strict as IronRDP made it.

Solanum's tests:
- **`rdp::session::tests::xrdps_licensing_key_is_taken`:** a Server License Request in xrdp 0.9's shape (Solanum's own bytes), decoded as the connector decodes it. Answering it must work with a 511-bit and a 505-bit modulus, and fail with a 504-bit one (with the patched check's words) and with one past 16384 bits. It fails on the published crate.
- **The xrdp live suite** (`scripts/rdp-test-server/run-live-tests.sh`) is the end-to-end check.

## Keeping it

- **On an IronRDP update:** take the new published `ironrdp-pdu`, copy it here as this one was (`cp -r ~/.cargo/registry/src/*/ironrdp-pdu-<version> vendor/ironrdp-pdu`, then remove `Cargo.lock` and `.cargo-ok`), and apply the diff below again unless IronRDP takes xrdp's key itself. Then re-lock with `cargo metadata --offline`, run the test above and the RDP live tests, and `npm run licenses`.
- **The file list:** `SOLANUM-FILES.sha256` lists every file with its SHA-256, the patched one marked. `scripts/vendored-files.mjs` (run by `npm run test:util`) refuses any other change, and compares every unmarked file with the published crate where Cargo's registry holds it. After carrying the patch over, run `node scripts/vendored-files.mjs --write`. The dependency audit judges this copy as the published version (`npm run audit:cargo`, through `scripts/vendored-lockfile.mjs`).
- **When to drop it:** when a released `ironrdp-pdu` takes xrdp's key (#2910 or an equivalent), proven by the test above passing on the published crate. Then drop the folder and the `[patch.crates-io]` entry (BACKLOG item 34).

## The diff

```diff
diff --git a/ironrdp-pdu-0.12.0/src/crypto/rsa.rs b/vendor/ironrdp-pdu/src/crypto/rsa.rs
--- a/ironrdp-pdu-0.12.0/src/crypto/rsa.rs
+++ b/vendor/ironrdp-pdu/src/crypto/rsa.rs
@@ -52,11 +52,41 @@
 
     // A positive DER integer can have a leading sign byte that is not part of the RSA key width.
     let n = n.strip_prefix(&[0]).unwrap_or(n);
-    let mut result = encrypt_le(message, &BigUint::from_bytes_be(n), &BigUint::from_bytes_be(e), n.len())?;
+    // Solanum's patch (vendor/ironrdp-pdu/SOLANUM-PATCH.md): licensing, the only
+    // caller, takes a 64-byte modulus whose top byte is not zero. xrdp 0.9
+    // sends a fixed 512-bit-declared licensing key of 511 bits, which
+    // `MIN_MODULUS_BITS` refuses. Inside TLS the licensing key protects only
+    // licensing messages. Standard RDP Security keeps `encrypt_le`'s 512.
+    // The server picks both numbers, and the exponentiation cannot be
+    // interrupted: an exponent past 32 bits (proprietary keys carry a u32,
+    // licence servers' X.509 keys 65537) or a modulus past 16384 bits is
+    // refused before it is computed.
+    let modulus = BigUint::from_bytes_be(n);
+    let exponent = BigUint::from_bytes_be(e);
+    if modulus.bits() < MIN_LICENSING_MODULUS_BITS {
+        return Err(io::Error::new(
+            io::ErrorKind::InvalidData,
+            format!("RSA public key modulus is shorter than {MIN_LICENSING_MODULUS_BITS} bits"),
+        ));
+    }
+    if modulus.bits() > MAX_LICENSING_MODULUS_BITS || exponent.bits() > 32 {
+        return Err(io::Error::new(
+            io::ErrorKind::InvalidData,
+            format!("RSA public key modulus past {MAX_LICENSING_MODULUS_BITS} bits or exponent past 32 bits"),
+        ));
+    }
+    let mut result = BigUint::from_bytes_le(message).modpow(&exponent, &modulus).to_bytes_le();
+    result.resize(n.len(), 0);
     result.extend_from_slice(&[0; 8]);
     Ok(result)
 }
 
+/// Solanum's patch: the smallest licensing modulus, in bits (a 64-byte key
+/// whose top byte is not zero; larger than the 48-byte premaster secret).
+const MIN_LICENSING_MODULUS_BITS: u64 = 505;
+/// Solanum's patch: the largest licensing modulus, in bits.
+const MAX_LICENSING_MODULUS_BITS: u64 = 16384;
+
 pub(crate) fn encrypt_le(message: &[u8], n: &BigUint, e: &BigUint, modulus_len: usize) -> io::Result<Vec<u8>> {
     if n.bits() < MIN_MODULUS_BITS {
         return Err(io::Error::new(
```
