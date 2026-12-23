Test material for the RDP TLS tests in `src-tauri/src/rdp.rs` (`the_tls_handshake_proves_the_servers_key`), made for them with OpenSSL on 2026-12-23. It protects nothing.

- `p256-a.pk8.der`, `p256-b.pk8.der`: P-256 private keys (PKCS#8, DER); `p256-a.cert.der` a self-signed certificate for the first.
- `rsa-a.pk8.der`, `rsa-b.pk8.der`: RSA 2048 private keys; `rsa-a.cert.der` a self-signed certificate for the first.
- `rsa-1024.pk8.der` with `rsa-1024.cert.der`: an RSA 1024 key and its certificate, which Solanum must refuse.

Every certificate is `CN=solanum-rdp-tls-test`, valid for 100 years; nothing checks the dates.
