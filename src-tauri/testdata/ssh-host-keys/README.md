Host keys for the in-process SSH server of Solanum's unit tests (`ssh_stack_tests.rs`, one host-key algorithm at a time), made for them with `ssh-keygen` on 2026-12-23, without passphrase or comment, and stored as the binary `openssh-key-v1` format (the PEM file's base64 body, decoded), not PEM, so secret scanners do not take them for real keys. They protect nothing.

- `ecdsa-p256.bin`, `ecdsa-p384.bin`, `ecdsa-p521.bin`: ECDSA keys on the three NIST curves.
- `rsa-2048.bin`: an RSA key, for `rsa-sha2-512`, `rsa-sha2-256` and, with the legacy setting, `ssh-rsa`.
