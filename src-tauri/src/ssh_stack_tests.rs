//! Protocol-level checks of the SSH stack (russh) the app is built on.
//!
//! The plain tests run everywhere. The `live_*` tests talk to real sshd
//! servers and are `#[ignore]`d: they need the Docker fixtures (a modern sshd
//! on :2201, plus legacy-only ones on :2202 = DH-group14-SHA1 / ssh-rsa /
//! HMAC-SHA1 / AES-CTR, :2203 = DH-group1-SHA1, :2205/:2206 = a key and then a
//! password / keyboard-interactive, :2207 = modern key exchange with only
//! `ssh-rsa` host-key signatures, :2208 = `GatewayPorts clientspecified`) and
//! `SOLANUM_SSH_FIXTURES`
//! pointing at the fixture folder (`keys/` with the test private keys and
//! `out/hostkeys.txt` with the servers' `ssh-keygen -lf` output). Run with:
//! `cargo test --lib ssh_stack_tests -- --ignored --test-threads=1`.

use crate::ssh_connect::{build_ssh_client_config, AlgorithmPolicy};
use crate::ssh_manager::{authenticate_with_key, host_key_fingerprint, host_key_label, normalize_host_key_label, KeyAttempt};
use russh::client;
use russh::client::KeyboardInteractiveAuthResponse;
use russh::keys::{decode_secret_key, PublicKey, PublicKeyOrCertificate};
use russh::ChannelMsg;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// (OpenSSH public key, `ssh-keygen -lf` fingerprint without the `SHA256:` prefix, label)
const KEY_VECTORS: &[(&str, &str, &str)] = &[
    (
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICbHHWTaAn0i6rhfYlgSn0q3k5Jg4bQp4ChYr/byvGDg t-ed",
        "lCM2kZ11BAExAbpaKRn7o1XgaUGvW3NS5zbV4di3lCM",
        "ssh-ed25519",
    ),
    (
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCk5Cdj1mkp+3FmoRsnaSK9XdgxQqKJuf2o4tZVHeTY2HIbwNTayhvikwE4VEjHdY3LAre2eJcKcdXTePdkb0DeOI+zOTlW1/+VNs8U0FkSQGL0sZHV/qtKOZFy8NDCBRsWYF6ms4FZcZWGKGOrhom7KAgGE7CWn+KUrIUPwXHDPF3Y73XHx1Y8ncpul+JoPXhoHntDXbD0zww5k0s0QCmjZFOqREOsgXhL9ja4PxnUzK5Ih8RTqvwyYNjlhuG63AGL96xPow0Q/hqCkrgmR0xJ2OPPIlcNUGIFImzXnGwCZUgD4O6aLgf/zqcbIjHjdwSps3xYIS1wAh19EbHUPhsIByPpwlcyzuK0YpSEdIuMgTrozRP33zEBhQLlSadI9/B6Mg3zw8D5yo8aqKfw8jIekRHJf5C2j5Reupdy17KakLzz7ECnPN+cWGu9xJETgC3hvGvwOdbFBtvweQ+Kp9zWrUTX1iFMS8PUGLkMSMKPDTvgyJozYN7oivoShM27K7U= t-rsa",
        "h6/ven9Tdihex8Qn+X1TYJC0dXNadrWpAeYk5rV5zfQ",
        "ssh-rsa",
    ),
    (
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBED+5M9YSm2JSoJ4TrbfY71dMUObcd4sMpYv3L+5Z1oaROzg2eZGgpCcJKvi4QdDwyj+nJRLeVH0i+chINlAHoE= t-ec",
        "xgDDHMbzIDRh377uUH1/vRTnpYJgmlq+PkNlSR2pyR0",
        "ecdsa-sha2-nistp256",
    ),
];

/// The string stored in `known_hosts` by every vault written before the russh
/// upgrade is exactly `ssh-keygen -lf` minus its `SHA256:` prefix. If this
/// test breaks, every saved host would look like a changed key.
#[test]
fn stored_host_key_fingerprints_keep_the_ssh_keygen_format() {
    for (line, fingerprint, label) in KEY_VECTORS {
        let key = PublicKey::from_openssh(line).expect("test vector parses");
        assert_eq!(host_key_fingerprint(&key), *fingerprint, "fingerprint of {label}");
        assert_eq!(host_key_label(&key), *label);
    }
}

#[test]
fn one_rsa_key_offered_under_any_signature_name_is_one_key_type() {
    for name in ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"] {
        assert_eq!(normalize_host_key_label(name), "ssh-rsa");
    }
    assert_eq!(normalize_host_key_label("ssh-ed25519"), "ssh-ed25519");
    assert_eq!(normalize_host_key_label("ecdsa-sha2-nistp256"), "ecdsa-sha2-nistp256");
}

/// With a server's legacy setting on, the SHA-1 algorithms are offered, but
/// only after every strong one.
#[test]
fn strong_algorithms_are_negotiated_first_and_legacy_ones_only_last() {
    let preferred = build_ssh_client_config(&AlgorithmPolicy { legacy: true, ..AlgorithmPolicy::default() }).preferred;
    let kex: Vec<&str> = preferred.kex.iter().map(|n| n.as_ref()).collect();
    let mac: Vec<&str> = preferred.mac.iter().map(|n| n.as_ref()).collect();
    let pos = |list: &[&str], name: &str| list.iter().position(|n| *n == name);

    assert_eq!(pos(&kex, "curve25519-sha256").is_some(), true);
    for legacy in ["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"] {
        let legacy_at = pos(&kex, legacy).expect("legacy kex kept for old servers");
        assert!(legacy_at > pos(&kex, "curve25519-sha256").unwrap());
        assert!(legacy_at > pos(&kex, "diffie-hellman-group14-sha256").unwrap());
    }
    for legacy in ["hmac-sha1", "hmac-sha1-etm@openssh.com"] {
        let legacy_at = pos(&mac, legacy).expect("legacy mac kept for old servers");
        assert!(legacy_at > pos(&mac, "hmac-sha2-256").unwrap());
        assert!(legacy_at > pos(&mac, "hmac-sha2-512-etm@openssh.com").unwrap());
    }
    let key: Vec<String> = preferred.key.iter().map(|a| a.to_string()).collect();
    assert_eq!(key.last().map(String::as_str), Some("ssh-rsa"), "SHA-1 host keys last");
    // The ext-info and strict-kex markers must stay: RSA hash selection and
    // the Terrapin countermeasure both depend on them.
    assert!(pos(&kex, "ext-info-c").is_some());
    assert!(pos(&kex, "kex-strict-c-v00@openssh.com").is_some());
}

/// F-076: without the server's legacy setting nothing SHA-1 is offered, and
/// without its compression one no compression; before login never.
#[test]
fn without_the_legacy_setting_no_sha1_algorithm_is_offered() {
    let preferred = build_ssh_client_config(&AlgorithmPolicy::default()).preferred;
    let kex: Vec<&str> = preferred.kex.iter().map(|n| n.as_ref()).collect();
    let mac: Vec<&str> = preferred.mac.iter().map(|n| n.as_ref()).collect();
    let key: Vec<String> = preferred.key.iter().map(|a| a.to_string()).collect();
    let compression: Vec<&str> = preferred.compression.iter().map(|n| n.as_ref()).collect();
    assert!(!kex.iter().any(|n| n.ends_with("-sha1")), "{kex:?}");
    assert!(!mac.iter().any(|n| n.starts_with("hmac-sha1")), "{mac:?}");
    assert!(!key.iter().any(|n| n == "ssh-rsa"), "{key:?}");
    assert!(key.iter().any(|n| n == "rsa-sha2-512") && key.iter().any(|n| n == "rsa-sha2-256"));
    assert_eq!(compression, ["none"]);
    assert!(kex.contains(&"curve25519-sha256") && kex.contains(&"kex-strict-c-v00@openssh.com"));
    for (legacy, compress) in [(true, true), (true, false), (false, true), (false, false)] {
        let c = build_ssh_client_config(&AlgorithmPolicy { legacy, compress, ..AlgorithmPolicy::default() }).preferred;
        assert!(!c.compression.iter().any(|n| n.as_ref() == "zlib"), "pre-auth zlib never offered");
    }
}

// ---------------------------------------------------------------------------
// A server that offers ECDH and SHA-1 key exchange (Cisco IOS)
// ---------------------------------------------------------------------------

/// The key exchange a connection to a server offering `offered` settles on,
/// or why it failed.
async fn negotiated_kex(offered: Vec<russh::kex::Name>, legacy: bool) -> Result<String, String> {
    use crate::ssh_test_server::{ed25519_key, serve, Script, TestClient};
    let served = serve(Script { kex: Some(offered), ..Script::default() }, vec![ed25519_key(1)]);
    let (handler, _offered) = TestClient::new();
    let negotiated = Arc::clone(&handler.negotiated_kex);
    let config = build_ssh_client_config(&AlgorithmPolicy { legacy, ..AlgorithmPolicy::default() });
    client::connect_stream(Arc::new(config), served.stream, handler).await.map_err(|e| e.to_string())?;
    let kex = negotiated.lock().unwrap().clone();
    kex.ok_or_else(|| "no key exchange finished".to_string())
}

/// A host key of `testdata/ssh-host-keys` (binary OpenSSH format).
fn test_host_key(name: &str) -> russh::keys::PrivateKey {
    let bytes = std::fs::read(format!("{}/testdata/ssh-host-keys/{name}.bin", env!("CARGO_MANIFEST_DIR"))).unwrap();
    russh::keys::PrivateKey::from_bytes(&bytes).unwrap()
}

/// The cipher, MAC and host-key algorithm a connection to `script`'s
/// server settles on, or why it failed.
async fn negotiated(script: crate::ssh_test_server::Script, keys: Vec<russh::keys::PrivateKey>, legacy: bool) -> Result<(String, String, String), String> {
    use crate::ssh_test_server::{serve, TestClient};
    let served = serve(script, keys);
    let (handler, _offered) = TestClient::new();
    let negotiated = Arc::clone(&handler.negotiated);
    let config = build_ssh_client_config(&AlgorithmPolicy { legacy, ..AlgorithmPolicy::default() });
    client::connect_stream(Arc::new(config), served.stream, handler).await.map_err(|e| e.to_string())?;
    let names = negotiated.lock().unwrap().clone();
    names.ok_or_else(|| "no key exchange finished".to_string())
}

/// A server's "Compress" setting: with a server that offers all of it (as
/// OpenSSH does, `zlib` aside), nothing is compressed without it, and with it
/// both directions are, from the login on.
#[tokio::test]
async fn compression_is_negotiated_only_with_the_setting() {
    use crate::ssh_test_server::{ed25519_key, serve, Script, TestClient};
    use russh::compression::{Compression, NONE, ZLIB, ZLIB_LEGACY};
    for theirs in [vec![NONE, ZLIB_LEGACY, ZLIB], vec![ZLIB, ZLIB_LEGACY, NONE]] {
        for compress in [false, true] {
            let served = serve(Script { compression: Some(theirs.clone()), ..Script::default() }, vec![ed25519_key(1)]);
            let (handler, _) = TestClient::new();
            let settled = Arc::clone(&handler.compression);
            let config = build_ssh_client_config(&AlgorithmPolicy { compress, ..AlgorithmPolicy::default() });
            let _handle = client::connect_stream(Arc::new(config), served.stream, handler).await.expect("handshake");
            let settled = settled.lock().unwrap();
            let as_asked = match settled[..] {
                [[Compression::ZlibOpenSSH, Compression::ZlibOpenSSH]] => compress,
                [[Compression::None, Compression::None]] => !compress,
                _ => false,
            };
            assert!(as_asked, "compress {compress}, the server's {theirs:?}: {settled:?}");
        }
    }
}

/// A server that takes only compressed connections: refused without the
/// setting, with an error the message to the user is made from, and working in
/// both directions with it. One that has only `zlib` before login is refused
/// either way, and the setting is not what it lacks.
#[tokio::test]
async fn a_server_that_only_compresses_needs_the_setting() {
    use crate::ssh_connect::takes_only_compressed;
    use crate::ssh_test_server::{logged_in_with, Script};
    use russh::compression::{ZLIB, ZLIB_LEGACY};
    let policy = |compress| AlgorithmPolicy { compress, ..AlgorithmPolicy::default() };
    let answer: Vec<u8> = (0..40_000).flat_map(|n| format!("line {n}\n").into_bytes()).collect();
    let script = || Script { compression: Some(vec![ZLIB_LEGACY]), exec_output: Some(answer.clone()), ..Script::default() };

    let refused = logged_in_with(script(), None, policy(false)).await.err().expect("nothing in common");
    assert!(takes_only_compressed(&refused), "{refused}");
    assert!(crate::ssh_connect::legacy_only_offer(&refused).is_none(), "not the legacy setting's business");

    let (conn, seen) = logged_in_with(script(), None, policy(true)).await.expect("with the setting");
    let mut channel = crate::ssh_connect::open_session_channel(&conn).await.unwrap();
    let sent: String = (0..20_000).map(|n| format!("echo {n}\n")).collect();
    crate::remote_exec::send_script(&channel, &sent).await.unwrap();
    let mut out = Vec::new();
    while let Some(msg) = channel.wait().await {
        if let ChannelMsg::Data { data } = msg {
            out.extend_from_slice(&data);
        }
    }
    assert!(out == answer, "{} of {} bytes came back", out.len(), answer.len());
    assert!(seen.lock().unwrap().stdin == sent.as_bytes(), "the server got every byte sent");

    for compress in [false, true] {
        let before_login = Script { compression: Some(vec![ZLIB]), ..Script::default() };
        let refused = logged_in_with(before_login, None, policy(compress)).await.err().expect("never offered");
        assert!(!takes_only_compressed(&refused), "{refused}");
    }
}

/// Every cipher Solanum offers works on its own (russh 0.67 builds only
/// what its features name: one missing would fail here).
#[tokio::test]
async fn each_cipher_is_negotiated_on_its_own() {
    use crate::ssh_test_server::{ed25519_key, Script};
    use russh::cipher::{AES_128_CTR, AES_192_CTR, AES_256_CTR, AES_256_GCM, CHACHA20_POLY1305};
    for cipher in [CHACHA20_POLY1305, AES_256_GCM, AES_256_CTR, AES_192_CTR, AES_128_CTR] {
        let got = negotiated(Script { ciphers: Some(vec![cipher]), ..Script::default() }, vec![ed25519_key(1)], false).await;
        assert_eq!(got.map(|n| n.0).as_deref(), Ok(cipher.as_ref()));
    }
}

/// Every MAC works on its own, with AES-CTR, a cipher that uses one (with
/// chacha20-poly1305 or AES-GCM a MAC is named but unused, and the handshake
/// succeeds without one in common), and the SHA-1 MACs only with the legacy
/// setting.
#[tokio::test]
async fn each_mac_is_negotiated_and_sha1_only_with_the_legacy_setting() {
    use crate::ssh_test_server::{ed25519_key, Script};
    use russh::mac::{HMAC_SHA1, HMAC_SHA1_ETM, HMAC_SHA256, HMAC_SHA256_ETM, HMAC_SHA512, HMAC_SHA512_ETM};
    let script = |mac| Script { ciphers: Some(vec![russh::cipher::AES_256_CTR]), macs: Some(vec![mac]), ..Script::default() };
    for mac in [HMAC_SHA512_ETM, HMAC_SHA256_ETM, HMAC_SHA512, HMAC_SHA256] {
        let got = negotiated(script(mac), vec![ed25519_key(1)], false).await;
        assert_eq!(got.map(|n| (n.0, n.1)), Ok(("aes256-ctr".to_string(), mac.as_ref().to_string())));
    }
    for mac in [HMAC_SHA1_ETM, HMAC_SHA1] {
        let got = negotiated(script(mac), vec![ed25519_key(1)], true).await;
        assert_eq!(got.map(|n| n.1).as_deref(), Ok(mac.as_ref()), "with the legacy setting");
        assert!(negotiated(script(mac), vec![ed25519_key(1)], false).await.is_err(), "{} without the legacy setting", mac.as_ref());
    }
}

/// Every host-key type works: Ed25519, ECDSA on the three curves, RSA with
/// SHA-512 and SHA-256, and SHA-1 `ssh-rsa` only with the legacy setting.
#[tokio::test]
async fn each_host_key_type_is_negotiated() {
    use crate::ssh_test_server::{ed25519_key, Script};
    use russh::keys::{Algorithm, HashAlg};
    assert_eq!(negotiated(Script::default(), vec![ed25519_key(1)], false).await.map(|n| n.2).as_deref(), Ok("ssh-ed25519"));
    for (file, alg) in [("ecdsa-p256", "ecdsa-sha2-nistp256"), ("ecdsa-p384", "ecdsa-sha2-nistp384"), ("ecdsa-p521", "ecdsa-sha2-nistp521")] {
        assert_eq!(negotiated(Script::default(), vec![test_host_key(file)], false).await.map(|n| n.2).as_deref(), Ok(alg), "{file}");
    }
    let rsa = |hash| Script { host_key_algs: Some(vec![Algorithm::Rsa { hash }]), ..Script::default() };
    for (hash, alg) in [(Some(HashAlg::Sha512), "rsa-sha2-512"), (Some(HashAlg::Sha256), "rsa-sha2-256")] {
        assert_eq!(negotiated(rsa(hash), vec![test_host_key("rsa-2048")], false).await.map(|n| n.2).as_deref(), Ok(alg));
    }
    assert_eq!(negotiated(rsa(None), vec![test_host_key("rsa-2048")], true).await.map(|n| n.2).as_deref(), Ok("ssh-rsa"), "with the legacy setting");
    assert!(negotiated(rsa(None), vec![test_host_key("rsa-2048")], false).await.is_err(), "ssh-rsa without the legacy setting");
}

/// A-019: an ECDSA P-256 key whose private scalar OpenSSH wrote without its
/// leading zero byte (about 1 key in 512) loads, plain and with its
/// passphrase, through Solanum's own call (`decode_secret_key` on the PEM
/// text, as `lib.rs` and `monitor.rs` load a saved key), and signs. ssh-key
/// before 0.7.0 refused it ("length invalid"). Upstream's fixtures, made by
/// ssh-keygen (`testdata/ssh-key-a019`, with their MIT notice).
#[test]
fn a_p256_key_with_a_short_scalar_decodes_and_signs() {
    use base64::Engine as _;
    let pem = |name: &str| {
        let bytes = std::fs::read(format!("{}/testdata/ssh-key-a019/{name}.bin", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(bytes);
        let lines: Vec<&str> = body.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n"))
    };
    let plain = decode_secret_key(&pem("id_ecdsa_p256_short"), None).expect("the short-scalar key loads");
    let protected = decode_secret_key(&pem("id_ecdsa_p256_short.enc"), Some("password")).expect("and with its passphrase");
    assert_eq!(plain.public_key(), protected.public_key(), "one key, plain and protected");
    assert_eq!(plain.algorithm().as_str(), "ecdsa-sha2-nistp256");
    let signature = plain.sign("solanum", russh::keys::HashAlg::Sha256, b"a login").expect("signs");
    plain.public_key().verify("solanum", b"a login", &signature).expect("and the signature verifies");
}

/// What the switch in the bug report offers. Which of them wins is the
/// client's order, whatever the legacy setting says: never SHA-1 with ECDH on
/// offer.
#[tokio::test]
async fn ecdh_wins_over_sha1_key_exchange_with_and_without_the_legacy_setting() {
    use russh::kex::{DH_G14_SHA1, ECDH_SHA2_NISTP256, ECDH_SHA2_NISTP384, ECDH_SHA2_NISTP521};
    for legacy in [true, false] {
        let kex = negotiated_kex(vec![ECDH_SHA2_NISTP256, ECDH_SHA2_NISTP384, ECDH_SHA2_NISTP521, DH_G14_SHA1], legacy).await;
        assert_eq!(kex.as_deref(), Ok("ecdh-sha2-nistp256"), "legacy setting {legacy}");
    }
    // Each curve works, not only the first.
    assert_eq!(negotiated_kex(vec![ECDH_SHA2_NISTP384], false).await.as_deref(), Ok("ecdh-sha2-nistp384"));
    assert_eq!(negotiated_kex(vec![ECDH_SHA2_NISTP521], false).await.as_deref(), Ok("ecdh-sha2-nistp521"));
}

/// DH groups 16 and 18, which Solanum offers again (russh 0.67 dropped them
/// from its defaults), are negotiated: their names alone are pinned
/// elsewhere, and a live server never picks them (ML-KEM comes first).
#[tokio::test]
async fn the_restored_dh_groups_are_negotiated() {
    use russh::kex::{DH_G16_SHA512, DH_G18_SHA512};
    assert_eq!(negotiated_kex(vec![DH_G16_SHA512], false).await.as_deref(), Ok("diffie-hellman-group16-sha512"));
    assert_eq!(negotiated_kex(vec![DH_G18_SHA512], false).await.as_deref(), Ok("diffie-hellman-group18-sha512"));
}

/// SHA-1 key exchange stays behind the per-server opt-in.
#[tokio::test]
async fn sha1_key_exchange_is_used_only_with_the_legacy_setting() {
    use russh::kex::DH_G14_SHA1;
    assert_eq!(negotiated_kex(vec![DH_G14_SHA1], true).await.as_deref(), Ok("diffie-hellman-group14-sha1"));
    assert!(negotiated_kex(vec![DH_G14_SHA1], false).await.is_err());
}

/// curve25519 is still preferred, ECDH comes right after it, and everything
/// else (SHA-1 last of all) after that.
#[test]
fn the_key_exchange_order_is_curve25519_then_ecdh_then_the_rest() {
    let preferred = build_ssh_client_config(&legacy()).preferred;
    let kex: Vec<&str> = preferred.kex.iter().map(|n| n.as_ref()).collect();
    let at = |name: &str| kex.iter().position(|n| *n == name).unwrap_or_else(|| panic!("{name} not offered: {kex:?}"));
    assert!(at("curve25519-sha256") < at("ecdh-sha2-nistp256"));
    assert!(at("curve25519-sha256@libssh.org") < at("ecdh-sha2-nistp256"));
    assert!(at("ecdh-sha2-nistp256") < at("ecdh-sha2-nistp384"));
    assert!(at("ecdh-sha2-nistp384") < at("ecdh-sha2-nistp521"));
    assert!(at("ecdh-sha2-nistp521") < at("diffie-hellman-group-exchange-sha256"));
    assert!(at("ecdh-sha2-nistp521") < at("diffie-hellman-group14-sha1"));
    assert!(at("diffie-hellman-group14-sha256") < at("diffie-hellman-group14-sha1"));
}

// ---------------------------------------------------------------------------
// One channel per connection
// ---------------------------------------------------------------------------

/// The bug report: a server that accepts the first channel and refuses every
/// other one, with a terminal on the first. Everything a tool panel opens is
/// refused once, is not asked for again, and the terminal and the connection
/// carry on: the health watcher's probe still answers, no close or end-of-file
/// goes to the terminal's channel, and keys still arrive.
#[tokio::test]
async fn refused_channels_leave_the_terminal_and_the_session_open() {
    use crate::ssh_connect::{open_feature_channel, open_terminal_channel, probe_alive, ChannelGate, TerminalOnly};
    use crate::ssh_manager::{PtySize, TerminalCommand};
    use crate::ssh_test_server::{eventually, logged_in, Script, Sessions};
    use crate::terminal_io::{pump, SshTerminal};

    let (handle, seen) = logged_in(Script { sessions: Sessions::FirstOnly, ..Script::default() }).await;
    let gate = ChannelGate::default();

    let terminal = open_terminal_channel(&handle, &gate).await.unwrap();
    terminal.exec(true, "shell").await.unwrap();
    let (keys, input) = tokio::sync::mpsc::channel(32);
    let (_sizes, sizes) = tokio::sync::watch::channel(PtySize { cols: 80, rows: 24 });
    let running = tokio::spawn(pump(SshTerminal::new(terminal), input, sizes, None, |_: &[u8]| {}));
    assert_eq!(gate.limit(), None, "one channel says nothing yet");

    // Every feature that opens a channel: live info, an Info action, Docker,
    // the SFTP browser.
    let refusal = TerminalOnly::RefusedChannel.refusal();
    assert_eq!(crate::info_script_on(&handle, &gate, crate::monitor::BUILTIN_PROBE, 5).await.err().unwrap(), refusal);
    assert_eq!(gate.limit(), Some(TerminalOnly::RefusedChannel), "the first refusal marks the connection");
    assert_eq!(seen.lock().unwrap().session_opens, 2, "the terminal's channel and the refused one");
    assert_eq!(crate::exec_capture_on(&handle, &gate, "true", 5, None).await.err().unwrap(), refusal);
    let docker = crate::docker::run_capture_on(&handle, &gate, "docker ps", 5, crate::docker::Keep::Head).await;
    assert_eq!(docker.err().unwrap(), refusal);
    assert_eq!(crate::open_sftp_on(&handle, &gate).await.err().unwrap(), refusal);
    for _ in 0..5 {
        assert!(open_feature_channel(&handle, &gate).await.is_err());
    }
    assert_eq!(seen.lock().unwrap().session_opens, 2, "and nothing asks the server again");

    // What the health watcher looks at: it must not see a dead connection.
    for _ in 0..3 {
        assert!(probe_alive(&handle, Duration::from_secs(2)).await, "a refused channel is no strike");
    }
    assert!(!handle.is_closed());

    // The terminal is untouched and still works.
    keys.send(TerminalCommand::Data(b"show version\n".to_vec())).await.unwrap();
    assert!(eventually(|| seen.lock().unwrap().stdin.ends_with(b"show version\n")).await, "keys reach the terminal");
    {
        let seen = seen.lock().unwrap();
        assert_eq!((seen.closes, seen.eofs), (0, 0), "nothing closed the terminal's channel");
    }
    assert!(!running.is_finished(), "the terminal is still running");
    assert!(!handle.is_closed());

    // Only closing its tab ends it, and then only its own channel.
    drop(keys);
    tokio::time::timeout(Duration::from_secs(5), running).await.unwrap().unwrap();
    assert!(eventually(|| seen.lock().unwrap().closes == 1).await);
    assert!(!handle.is_closed(), "the connection outlives the terminal's channel");
}

/// The identification string reaches the code that decides, the way the app's
/// handler reads it: a server announcing itself as IOS gets a plain terminal
/// without one refused channel.
#[tokio::test]
async fn a_cisco_identification_string_makes_the_connection_terminal_only_up_front() {
    use crate::ssh_connect::{open_feature_channel, open_terminal_channel, ChannelGate, TerminalOnly};
    use crate::ssh_test_server::{ed25519_key, serve, Script, Seen, Sessions, PASSWORD, USER};

    struct Reads {
        gate: Arc<ChannelGate>,
        unrequested: crate::ssh_connect::UnrequestedChannels,
    }
    impl client::Handler for Reads {
        type Error = russh::Error;
        crate::ssh_connect::refuse_unrequested_channels!();
        async fn check_server_key(&mut self, _offered: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
            Ok(true)
        }
        async fn kex_done(
            &mut self,
            _shared_secret: Option<&[u8]>,
            _names: &russh::Names,
            session: &mut client::Session,
        ) -> Result<(), Self::Error> {
            self.gate.note_server_ident(session.remote_sshid());
            Ok(())
        }
    }
    async fn connect(server_id: &'static str) -> (Arc<ChannelGate>, crate::ssh_connect::Conn<Reads>, Arc<Mutex<Seen>>) {
        let served = serve(Script { sessions: Sessions::FirstOnly, server_id: Some(server_id), ..Script::default() }, vec![ed25519_key(1)]);
        let gate = Arc::new(ChannelGate::default());
        let config = Arc::new(build_ssh_client_config(&AlgorithmPolicy::default()));
        let mut handle = client::connect_stream(config, served.stream, Reads { gate: Arc::clone(&gate), unrequested: Default::default() }).await.expect("handshake");
        assert!(handle.authenticate_password(USER, PASSWORD).await.expect("login").success());
        (gate, crate::ssh_connect::Conn::new(handle), served.seen)
    }

    let (gate, handle, seen) = connect("SSH-2.0-Cisco-1.25").await;
    assert_eq!(gate.limit(), Some(TerminalOnly::ServerIdent));
    assert!(open_feature_channel(&handle, &gate).await.is_err());
    assert_eq!(seen.lock().unwrap().session_opens, 0, "nothing was asked of the server");
    assert!(open_terminal_channel(&handle, &gate).await.is_ok(), "the terminal opens");

    let (gate, handle, seen) = connect("SSH-2.0-OpenSSH_9.6").await;
    assert_eq!(gate.limit(), None, "a normal host keeps its features");
    assert!(open_terminal_channel(&handle, &gate).await.is_ok());
    assert_eq!(seen.lock().unwrap().session_opens, 1);
}

// ---------------------------------------------------------------------------
// Live tests against the Docker sshd fixtures
// ---------------------------------------------------------------------------

const USER: &str = "tester";
const PASSWORD: &str = "pw";
const MODERN: u16 = 2201;
const LEGACY_GROUP14: u16 = 2202;
const LEGACY_GROUP1: u16 = 2203;
const NO_FORWARDING: u16 = 2204;
/// `AuthenticationMethods publickey,password`.
const KEY_THEN_PASSWORD: u16 = 2205;
/// `AuthenticationMethods publickey,keyboard-interactive`.
const KEY_THEN_KBI: u16 = 2206;
/// Modern key exchange and MACs, but only `ssh-rsa` (SHA-1) host-key signatures.
const SHA1_HOST_KEY_ONLY: u16 = 2207;
/// `GatewayPorts clientspecified`: a remote forward listens where the client asks.
const GATEWAY_PORTS: u16 = 2208;
/// `MaxSessions 1`: one channel per connection.
const ONE_SESSION: u16 = 2209;
/// The key exchanges Cisco IOS offers: ECDH on the NIST curves and DH-group14-SHA1.
const ECDH_AND_SHA1_KEX: u16 = 2210;

fn legacy() -> AlgorithmPolicy {
    AlgorithmPolicy { legacy: true, ..AlgorithmPolicy::default() }
}

type Seen = Arc<Mutex<Vec<(String, String)>>>;

struct Probe {
    seen: Seen,
    echo_forwarded: bool,
    unrequested: crate::ssh_connect::UnrequestedChannels,
}

impl client::Handler for Probe {
    type Error = russh::Error;

    // As the app's handlers (A-001); remote forwards are echoed below.
    crate::ssh_connect::refuse_unrequested_channels!(except forwarded_tcpip);

    async fn check_server_key(&mut self, offered: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = offered else {
            return Ok(false);
        };
        self.seen.lock().unwrap().push((host_key_fingerprint(key), host_key_label(key)));
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if !self.echo_forwarded {
            drop(reply);
            return self.unrequested.refuse();
        }
        reply.accept().await;
        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(channel.into_stream());
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        Ok(())
    }
}

fn fixtures() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var("SOLANUM_SSH_FIXTURES").expect("set SOLANUM_SSH_FIXTURES to the sshd fixture folder"),
    )
}

/// `ssh-keygen -lf` output of the servers' host keys, keyed by label.
fn server_host_keys() -> Vec<(String, String)> {
    let text = std::fs::read_to_string(fixtures().join("out/hostkeys.txt")).expect("hostkeys.txt");
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let _bits = parts.next()?;
            let fp = parts.next()?.strip_prefix("SHA256:")?.to_string();
            let label = match line.rsplit('(').next()?.trim_end_matches(')') {
                "ED25519" => "ssh-ed25519",
                "RSA" => "ssh-rsa",
                "ECDSA" => "ecdsa-sha2-nistp256",
                _ => return None,
            };
            Some((label.to_string(), fp))
        })
        .collect()
}

async fn try_connect_config(port: u16, echo_forwarded: bool, config: client::Config) -> (Result<client::Handle<Probe>, russh::Error>, Seen) {
    let seen: Seen = Arc::default();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("tcp connect");
    let handle = tokio::time::timeout(
        Duration::from_secs(20),
        client::connect_stream(Arc::new(config), tcp, Probe { seen: Arc::clone(&seen), echo_forwarded, unrequested: Default::default() }),
    )
    .await
    .expect("handshake timed out");
    (handle, seen)
}

async fn connect_config(port: u16, echo_forwarded: bool, config: client::Config) -> (client::Handle<Probe>, Seen) {
    let (handle, seen) = try_connect_config(port, echo_forwarded, config).await;
    (handle.expect("handshake failed"), seen)
}

async fn connect_with(port: u16, echo_forwarded: bool) -> (client::Handle<Probe>, Seen) {
    connect_config(port, echo_forwarded, build_ssh_client_config(&AlgorithmPolicy::default())).await
}

/// A client that does not announce ext-info support, so the server never
/// sends `server-sig-algs`: what an SSH server older than OpenSSH 7.2 looks
/// like from the client's side.
async fn connect_as_if_server_is_ancient(port: u16, policy: &AlgorithmPolicy) -> (client::Handle<Probe>, Seen) {
    let mut config = build_ssh_client_config(policy);
    let mut preferred = config.preferred.clone();
    let kex: Vec<_> = preferred.kex.iter().copied().filter(|n| n.as_ref() != "ext-info-c").collect();
    preferred.kex = std::borrow::Cow::Owned(kex);
    config.preferred = preferred;
    connect_config(port, false, config).await
}

async fn connect(port: u16) -> (client::Handle<Probe>, Seen) {
    connect_with(port, false).await
}

fn load_key(name: &str, passphrase: Option<&str>) -> russh::keys::PrivateKey {
    let text = std::fs::read_to_string(fixtures().join("keys").join(name)).expect("key file");
    decode_secret_key(&text.replace("\r\n", "\n"), passphrase).unwrap_or_else(|e| panic!("decode {name}: {e}"))
}

fn assert_seen_matches_server(seen: &Seen, expected_label: &str) {
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "check_server_key runs once per handshake");
    let (fp, label) = &seen[0];
    assert_eq!(label, expected_label);
    let server = server_host_keys();
    let want = server.iter().find(|(l, _)| l == expected_label).expect("server key on file");
    assert_eq!(fp, &want.1, "fingerprint must equal what `ssh-keygen -lf` reports for the server");
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_password_auth_and_host_key_format_on_a_modern_server() {
    let (mut handle, seen) = connect(MODERN).await;
    assert_seen_matches_server(&seen, "ssh-ed25519");
    let ok = handle.authenticate_password(USER, PASSWORD).await.unwrap().success();
    assert!(ok, "right password is accepted");

    let (mut handle, _) = connect(MODERN).await;
    let bad = handle.authenticate_password(USER, "not-the-password").await.unwrap().success();
    assert!(!bad, "wrong password is rejected");
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_every_supported_private_key_format_authenticates() {
    let cases: &[(&str, Option<&str>)] = &[
        ("ed25519", None),
        ("ed25519_pass", Some("secret-pass")),
        ("rsa", None),
        ("rsa_pem", None),
        ("ecdsa", None),
        ("ecdsa_384", None),
        ("ecdsa_521", None),
        // PuTTY .ppk fixtures bundled in the `ssh-key` crate's own test suite
        // (real puttygen output, not something we generate). "123" is that
        // crate's documented fixture passphrase, not a Solanum convention.
        ("id_ed25519.ppk", None),
        ("id_ed25519_enc.ppk", Some("123")),
        ("id_rsa_3072.ppk", None),
        ("id_rsa_3072_enc.ppk", Some("123")),
    ];
    for (name, pass) in cases {
        let (mut handle, _) = connect(MODERN).await;
        let attempt = authenticate_with_key(&mut handle, USER, Arc::new(load_key(name, *pass)), false).await.unwrap();
        assert!(attempt.success(), "{name} should authenticate without the legacy setting");
    }

    let (mut handle, _) = connect(MODERN).await;
    let stranger = russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]));
    assert!(
        !authenticate_with_key(&mut handle, USER, Arc::new(stranger), false).await.unwrap().success(),
        "a key the server does not know is rejected"
    );
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_sec1_ecdsa_pem_key_decodes() {
    // The import validator still rejects `BEGIN EC PRIVATE KEY`. This records
    // whether russh could now take it, so the validator can be relaxed.
    let text = std::fs::read_to_string(fixtures().join("keys/ecdsa_pem")).unwrap();
    match decode_secret_key(&text, None) {
        Ok(key) => {
            let (mut handle, _) = connect(MODERN).await;
            let ok = authenticate_with_key(&mut handle, USER, Arc::new(key), false).await.unwrap().success();
            println!("SEC1 ECDSA PEM: decodes and authenticates = {ok}");
        }
        Err(e) => println!("SEC1 ECDSA PEM: not decodable ({e})"),
    }
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_keyboard_interactive_password_prompt() {
    let (mut handle, _) = connect(MODERN).await;
    let mut resp = handle.authenticate_keyboard_interactive_start(USER, None::<String>).await.unwrap();
    let mut prompted = false;
    loop {
        match resp {
            KeyboardInteractiveAuthResponse::Success => break,
            KeyboardInteractiveAuthResponse::Failure { .. } => panic!("keyboard-interactive was refused"),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                prompted = true;
                let answers = prompts.iter().map(|_| PASSWORD.to_string()).collect();
                resp = handle.authenticate_keyboard_interactive_respond(answers).await.unwrap();
            }
        }
    }
    assert!(prompted, "the server asked at least one question");
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_legacy_server_group14_sha1_ssh_rsa_hmac_sha1_aes_ctr() {
    let (mut handle, seen) = connect_config(LEGACY_GROUP14, false, build_ssh_client_config(&legacy())).await;
    assert_seen_matches_server(&seen, "ssh-rsa");
    assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());

    // This server only accepts SHA-1 `ssh-rsa` signatures for public keys.
    // (OpenSSH 9.2 still advertises rsa-sha2-* in server-sig-algs even when
    // PubkeyAcceptedAlgorithms excludes them, so the realistic stand-in for a
    // truly old server is one that never announces server-sig-algs at all.)
    for name in ["rsa", "rsa_pem"] {
        let (mut handle, _) = connect_as_if_server_is_ancient(LEGACY_GROUP14, &legacy()).await;
        assert!(
            authenticate_with_key(&mut handle, USER, Arc::new(load_key(name, None)), true).await.unwrap().success(),
            "{name} authenticates against an ssh-rsa-only server that sends no server-sig-algs"
        );
        // Without the legacy setting the key is not used at all (F-076).
        let (mut handle, _) = connect_as_if_server_is_ancient(LEGACY_GROUP14, &legacy()).await;
        assert!(matches!(
            authenticate_with_key(&mut handle, USER, Arc::new(load_key(name, None)), false).await.unwrap(),
            KeyAttempt::NeedsSha1
        ));
    }
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_legacy_server_group1_sha1() {
    let (mut handle, seen) = connect_config(LEGACY_GROUP1, false, build_ssh_client_config(&legacy())).await;
    assert_seen_matches_server(&seen, "ssh-rsa");
    assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
}

/// F-076: without a server's legacy setting, SHA-1 key exchange and
/// `ssh-rsa` host keys are refused, and the error names what the server
/// offered so the app can point to the setting.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_legacy_algorithms_are_refused_without_the_setting() {
    for port in [LEGACY_GROUP14, LEGACY_GROUP1, SHA1_HOST_KEY_ONLY] {
        let (res, seen) = try_connect_config(port, false, build_ssh_client_config(&AlgorithmPolicy::default())).await;
        let err = res.err().unwrap_or_else(|| panic!(":{port} connected without the legacy setting"));
        let offered = crate::ssh_connect::legacy_only_offer(&err).unwrap_or_else(|| panic!(":{port}: {err:?}"));
        assert!(!offered.is_empty());
        assert!(seen.lock().unwrap().is_empty(), "no host key was even looked at");
    }
    // The host-key-only server works with the setting, over a modern key exchange.
    let (mut handle, seen) = connect_config(SHA1_HOST_KEY_ONLY, false, build_ssh_client_config(&legacy())).await;
    assert_seen_matches_server(&seen, "ssh-rsa");
    assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
}

/// Answers every keyboard-interactive question with the test password.
struct PasswordPrompter;

impl crate::ssh_connect::KbiPrompter for PasswordPrompter {
    fn ask(&self, round: crate::ssh_connect::KbiRound) -> impl std::future::Future<Output = Option<Vec<String>>> + Send {
        let n = round.prompts.len();
        async move { Some(vec![PASSWORD.to_string(); n]) }
    }
}

fn key_login(name: &str, typed_password: Option<&str>) -> crate::ssh_connect::Credentials {
    crate::ssh_connect::Credentials {
        key_login: true,
        key: Some(Arc::new(load_key(name, None))),
        key_problem: None,
        password: typed_password.map(str::to_string),
        password_can_be_typed: true,
        allow_sha1_rsa: false,
    }
}

async fn ladder(port: u16, creds: crate::ssh_connect::Credentials) -> Result<(), crate::ssh_connect::AuthFailure> {
    let (mut handle, _) = connect(port).await;
    crate::ssh_connect::authenticate(
        &mut handle,
        USER,
        creds,
        Some(&PasswordPrompter),
        crate::ssh_connect::AuthLimits::default(),
        &|_: &str, _: &str| {},
    )
    .await
}

/// C4: OpenSSH with `AuthenticationMethods publickey,password` answers the
/// key with a partial success; the login goes on with the typed password,
/// and without one says what is missing.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_key_and_then_a_password_log_in() {
    let (mut handle, _) = connect(KEY_THEN_PASSWORD).await;
    match authenticate_with_key(&mut handle, USER, Arc::new(load_key("ed25519", None)), false).await.unwrap() {
        KeyAttempt::Answered(client::AuthResult::Failure { remaining_methods, partial_success }) => {
            assert!(partial_success, "the key is one accepted step");
            assert!(remaining_methods.contains(&russh::MethodKind::Password));
        }
        other => panic!("{other:?}"),
    }
    ladder(KEY_THEN_PASSWORD, key_login("ed25519", Some(PASSWORD))).await.expect("logs in");
    match ladder(KEY_THEN_PASSWORD, key_login("ed25519", None)).await {
        Err(crate::ssh_connect::AuthFailure::Unanswerable(reason)) => assert!(reason.contains("also asks for a password"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

/// F-027: OpenSSH answers the keepalive request (with a failure reply), so
/// the probe sees a live connection without opening a channel.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_the_liveness_probe_gets_an_answer_from_openssh() {
    let handle = crate::ssh_connect::Conn::new(logged_in(MODERN, false).await);
    for _ in 0..3 {
        assert!(crate::ssh_connect::probe_alive(&handle, Duration::from_secs(5)).await);
    }
}

/// C4: `AuthenticationMethods publickey,keyboard-interactive` (PAM asks for
/// the password after the key).
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_key_and_then_keyboard_interactive_log_in() {
    ladder(KEY_THEN_KBI, key_login("ed25519", None)).await.expect("logs in");
}

async fn logged_in(port: u16, echo_forwarded: bool) -> client::Handle<Probe> {
    let (mut handle, _) = connect_with(port, echo_forwarded).await;
    assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
    handle
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_exec_returns_output_and_exit_status() {
    let handle = logged_in(MODERN, false).await;
    let mut channel = handle.channel_open_session().await.unwrap();
    channel.exec(true, "echo hello-from-sshd; exit 3").await.unwrap();
    let (mut out, mut status) = (Vec::new(), None);
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                _ => {}
            }
        }
    })
    .await
    .expect("exec timed out");
    assert_eq!(String::from_utf8_lossy(&out).trim(), "hello-from-sshd");
    assert_eq!(status, Some(3));
}

/// Output of `command` run on its own channel.
async fn exec_output(handle: &client::Handle<Probe>, command: &str) -> String {
    let mut channel = handle.channel_open_session().await.unwrap();
    channel.exec(true, command).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::Data { data } = msg {
                out.extend_from_slice(&data);
            }
        }
    })
    .await
    .expect("exec timed out");
    String::from_utf8_lossy(&out).into_owned()
}

/// F-041: stopping a Docker live log ends the command on the server. A quiet
/// `tail -f` stands in for `docker logs -f` of an idle container: stopped
/// through `DockerStreams` (signal, EOF, close) it is gone; closed the old
/// way (the channel only) it keeps running, because sshd just closes its
/// pipes and it never writes.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_stopping_a_log_stream_ends_the_remote_command() {
    use rand::Rng;
    let control = logged_in(MODERN, false).await;
    let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in(MODERN, false).await));
    let tag = format!("{:012x}", rand::thread_rng().gen::<u64>() & 0xffff_ffff_ffff);
    let marker = |which: &str| format!("/tmp/solanum-f041-{which}-{tag}");
    // A pattern that matches the marker but not the command line searching for it.
    let running = |which: &str| {
        let m = marker(which);
        let (head, tail) = m.split_at(1);
        format!("grep -l '[{head}]{tail}' /proc/[0-9]*/cmdline 2>/dev/null; true")
    };
    let follow = |which: &str| format!("touch {m} && exec tail -f {m}", m = marker(which));

    let stopped = crate::ssh_connect::open_session_channel(&handle).await.unwrap();
    stopped.exec(true, follow("new")).await.unwrap();
    let streams = crate::docker::DockerStreams::new();
    let sink = crate::docker::LogSink { text: Box::new(|_| {}), closed: Box::new(|| {}) };
    streams.start("logs".into(), "session-1".into(), stopped, sink).await;

    let old_way = handle.raw().channel_open_session().await.unwrap();
    old_way.exec(true, follow("old")).await.unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!exec_output(&control, &running("new")).await.trim().is_empty(), "the command runs");
    assert!(!exec_output(&control, &running("old")).await.trim().is_empty());

    streams.stop_session("session-1").await;
    drop(old_way.into_stream()); // what the old stop did: the channel is closed, nothing else
    let mut gone = false;
    for _ in 0..25 {
        if exec_output(&control, &running("new")).await.trim().is_empty() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let old_still_running = !exec_output(&control, &running("old")).await.trim().is_empty();
    // Clean up the old-way process and the marker files.
    let pids = format!(
        "for f in $({}); do p=${{f#/proc/}}; kill ${{p%/cmdline}}; done; rm -f {} {}",
        running("old").trim_end_matches("; true"),
        marker("new"),
        marker("old")
    );
    exec_output(&control, &pids).await;
    assert!(gone, "a stopped log stream's command is ended on the server");
    assert!(old_still_running, "closing the channel alone leaves a quiet command running (why the signal is sent)");
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_direct_tcpip_reaches_a_service_behind_the_server() {
    let handle = logged_in(MODERN, false).await;
    let channel = handle.channel_open_direct_tcpip("127.0.0.1", MODERN as u32, "127.0.0.1", 0).await.unwrap();
    let mut stream = channel.into_stream();
    let mut banner = [0u8; 15];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut banner)).await.unwrap().unwrap();
    assert_eq!(&banner, b"SSH-2.0-OpenSSH");
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_remote_forward_bridges_inbound_connections_and_can_be_refused() {
    let a = logged_in(MODERN, true).await;
    a.tcpip_forward("127.0.0.1", 18022).await.expect("server accepts the forward");

    // A second connection dials the forwarded port from inside the server.
    let b = logged_in(MODERN, false).await;
    let channel = b.channel_open_direct_tcpip("127.0.0.1", 18022, "127.0.0.1", 0).await.unwrap();
    let mut stream = channel.into_stream();
    stream.write_all(b"ping-pong").await.unwrap();
    let mut echoed = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed)).await.unwrap().unwrap();
    assert_eq!(&echoed, b"ping-pong");

    a.cancel_tcpip_forward("127.0.0.1", 18022).await.expect("forward can be cancelled");

    // An address the server cannot bind (its own sshd already listens on it)
    // comes back as a refusal, never as a silent "listening".
    let refused = a.tcpip_forward("127.0.0.1", MODERN as u32).await;
    assert!(matches!(refused, Err(russh::Error::RequestDenied)), "got {refused:?}");
}

/// Tunnel events nobody watches.
fn quiet_events() -> crate::tunnel::TunnelEvents {
    crate::tunnel::TunnelEvents { update: Arc::new(|_| {}), log: Arc::new(|_, _| {}) }
}

/// Starts a tunnel through the app's tunnel code on `handle`.
async fn tunnel_on(
    handle: &Arc<crate::ssh_connect::Conn<Probe>>,
    tunnels: &crate::tunnel::TunnelMap,
    kind: &str,
    local: &str,
    remote: &str,
) -> Result<String, String> {
    let spec = crate::tunnel::TunnelSpec { kind: kind.into(), local: local.into(), remote: remote.into() };
    crate::tunnel::start_tunnel(quiet_events(), "live".into(), Arc::clone(handle), Arc::clone(tunnels), Default::default(), spec).await
}

/// F-020: against a server that lets the client choose the bind address, a
/// remote tunnel given a bare port listens on the server's loopback only, and
/// `0.0.0.0:port` on its network address as well.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_bare_remote_port_listens_on_the_server_s_loopback_only() {
    let owner = Arc::new(crate::ssh_connect::Conn::new(logged_in(GATEWAY_PORTS, false).await));
    let tunnels = crate::tunnel::TunnelMap::default();
    tunnel_on(&owner, &tunnels, "R", "18030", "127.0.0.1:9").await.expect("bare port forwarded");
    tunnel_on(&owner, &tunnels, "R", "0.0.0.0:18031", "127.0.0.1:9").await.expect("wide bind forwarded");

    // A second connection asks the server to connect to those ports, from
    // inside: on loopback, and on the container's own network address.
    let probe = logged_in(GATEWAY_PORTS, false).await;
    let address = exec_output(&probe, "hostname -I").await.split_whitespace().next().expect("an address").to_string();
    let reaches = |host: String, port: u32| {
        let probe = &probe;
        async move { probe.channel_open_direct_tcpip(host, port, "127.0.0.1", 0).await.is_ok() }
    };
    assert!(reaches("127.0.0.1".into(), 18030).await, "bare port: on loopback");
    assert!(!reaches(address.clone(), 18030).await, "bare port: not on {address}");
    assert!(reaches(address.clone(), 18031).await, "0.0.0.0: on {address} too");
    crate::tunnel::stop_all(&tunnels).await;
}

/// F-066: OpenSSH refuses a bracketed host in `direct-tcpip` (it hands the
/// string to getaddrinfo), and an L tunnel to `[::1]:port` sends it bare.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_an_ipv6_target_reaches_the_server_without_brackets() {
    let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in(MODERN, false).await));
    let bracketed = handle.open_direct_tcpip(("[::1]", MODERN as u32), ("127.0.0.1", 0), Duration::from_secs(10)).await;
    assert!(bracketed.is_err(), "the server must refuse [::1]");
    let tunnels = crate::tunnel::TunnelMap::default();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    tunnel_on(&handle, &tunnels, "L", &port.to_string(), &format!("[::1]:{MODERN}")).await.expect("started");
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut banner = [0u8; 15];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut banner)).await.unwrap().unwrap();
    assert_eq!(&banner, b"SSH-2.0-OpenSSH", "sshd answered on ::1");
    crate::tunnel::stop_all(&tunnels).await;
}

/// A-004: a dynamic tunnel's connections open side by side against OpenSSH,
/// each on its own channel: twenty SOCKS5 requests at once, each reading the
/// banner of one of the fixture's sshd instances (two per instance, under
/// OpenSSH's `MaxStartups`).
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_dynamic_tunnel_opens_many_connections_at_once() {
    let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in(MODERN, false).await));
    let tunnels = crate::tunnel::TunnelMap::default();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    tunnel_on(&handle, &tunnels, "D", &port.to_string(), "").await.expect("started");
    let clients: Vec<_> = (0..20u16)
        .map(|i| {
            tokio::spawn(async move {
                let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
                client.write_all(&[5, 1, 0]).await?;
                let mut method = [0u8; 2];
                client.read_exact(&mut method).await?;
                let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
                request.extend_from_slice(&(2201 + i % 10).to_be_bytes());
                client.write_all(&request).await?;
                let mut reply = [0u8; 10];
                client.read_exact(&mut reply).await?;
                let mut banner = [0u8; 15];
                client.read_exact(&mut banner).await?;
                Ok::<_, std::io::Error>((method, reply[1], banner))
            })
        })
        .collect();
    for (i, client) in clients.into_iter().enumerate() {
        let (method, granted, banner) = tokio::time::timeout(Duration::from_secs(20), client)
            .await
            .expect("in time")
            .unwrap()
            .unwrap_or_else(|e| panic!("connection {i}: {e}"));
        assert_eq!((method, granted), ([5, 0], 0), "connection {i}");
        assert_eq!(&banner, b"SSH-2.0-OpenSSH", "connection {i}");
    }
    crate::tunnel::stop_all(&tunnels).await;
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_forwarding_disabled_by_the_server_is_reported_as_a_refusal() {
    let handle = logged_in(NO_FORWARDING, false).await;
    let remote = handle.tcpip_forward("127.0.0.1", 18023).await;
    assert!(matches!(remote, Err(russh::Error::RequestDenied)), "remote forward: got {remote:?}");
    let local = handle.channel_open_direct_tcpip("127.0.0.1", MODERN as u32, "127.0.0.1", 0).await;
    assert!(local.is_err(), "direct-tcpip must fail when the server forbids forwarding");
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_sftp_roundtrip_with_a_multi_megabyte_file() {
    use russh_sftp::protocol::OpenFlags;
    let handle = logged_in(MODERN, false).await;
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = crate::new_sftp_session(channel.into_stream()).await.unwrap();

    let dir = "/tmp/solanum-sftp-test";
    let _ = sftp.remove_dir(dir).await;
    sftp.create_dir(dir).await.unwrap();

    // 6 MiB of deterministic pseudo-random bytes, written in 256 KiB chunks
    // exactly like the app's uploader.
    let mut state = 0x9E3779B97F4A7C15u64;
    let payload: Vec<u8> = (0..6 * 1024 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    let path = format!("{dir}/blob.bin");
    let mut remote = sftp
        .open_with_flags(&path, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
        .await
        .unwrap();
    for chunk in payload.chunks(256 * 1024) {
        remote.write_all(chunk).await.unwrap();
    }
    remote.shutdown().await.unwrap();

    assert_eq!(sftp.metadata(&path).await.unwrap().size, Some(payload.len() as u64));
    let mut back = Vec::new();
    sftp.open(&path).await.unwrap().read_to_end(&mut back).await.unwrap();
    assert!(back == payload, "downloaded bytes match what was uploaded");

    let names: Vec<String> = sftp.read_dir(dir).await.unwrap().map(|e| e.file_name()).collect();
    assert_eq!(names, vec!["blob.bin".to_string()]);

    sftp.rename(&path, format!("{dir}/renamed.bin")).await.unwrap();
    sftp.remove_file(format!("{dir}/renamed.bin")).await.unwrap();
    sftp.remove_dir(dir).await.unwrap();
}

/// The "Compress" setting against OpenSSH: a command's text and a file come
/// through whole, both ways, over several re-keys (each starts zlib afresh, and
/// every other live test runs without it).
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_compressed_connection_carries_data_across_re_keys() {
    use crate::ssh_test_server::TestClient;
    use russh::compression::Compression;
    let mut config = build_ssh_client_config(&AlgorithmPolicy { compress: true, ..AlgorithmPolicy::default() });
    config.limits = russh::Limits::new(1024 * 1024, 1024 * 1024, Duration::from_secs(3600));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", MODERN)).await.expect("tcp connect");
    let (handler, _) = TestClient::new();
    let settled = Arc::clone(&handler.compression);
    let mut handle = client::connect_stream(Arc::new(config), tcp, handler).await.expect("handshake");
    assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());

    let work = async {
        // Text, which gets much smaller, then bytes that do not.
        let mut channel = handle.channel_open_session().await.unwrap();
        channel.exec(true, "seq 1 400000").await.unwrap();
        let mut out = Vec::new();
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::Data { data } = msg {
                out.extend_from_slice(&data);
            }
        }
        let expected: String = (1..=400_000).map(|n| format!("{n}\n")).collect();
        assert!(out == expected.as_bytes(), "{} of {} bytes", out.len(), expected.len());

        let channel = handle.channel_open_session().await.unwrap();
        channel.request_subsystem(true, "sftp").await.unwrap();
        let sftp = crate::new_sftp_session(channel.into_stream()).await.unwrap();
        let data = noise(6 * 1024 * 1024);
        put(&sftp, "/tmp/solanum-live-compressed.bin", &data).await;
        let back = sftp.read("/tmp/solanum-live-compressed.bin").await.unwrap();
        assert!(back == data, "{} of {} bytes came back", back.len(), data.len());
        sftp.remove_file("/tmp/solanum-live-compressed.bin").await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(120), work).await.expect("all of it, in time");

    let settled = settled.lock().unwrap();
    assert!(settled.len() >= 4, "re-keyed as it went: {} key exchanges", settled.len());
    assert!(settled.iter().all(|c| matches!(c, [Compression::ZlibOpenSSH, Compression::ZlibOpenSSH])), "{settled:?}");
}

/// Bytes zlib cannot shrink, the same at every run.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x2545F4914F6CDD1Du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// What SFTP moves per second on both kinds of connection that carry it
/// (batch 7B): the shared one's 2 MiB window and the dedicated `::sftp`
/// one's 8 MiB, each with a server's "Compress" setting off (where the window
/// shows) and on (zlib then sets the pace). It asserts only that the bytes come back; the
/// speeds are printed (`--nocapture`), to be compared across russh updates.
/// With `SOLANUM_SSH_CONTAINER` naming the fixture container, started with
/// `NET_ADMIN` and `tc` in its image (`run-live-tests.sh` does both), it
/// measures again with 50 ms added to every packet the server sends;
/// without them that part is skipped, never failed.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_sftp_throughput() {
    use crate::ssh_connect::{build_ssh_client_config_for, ConnectionKind};
    const SIZE: usize = 256 * 1024 * 1024;
    let configs = || {
        [("shared connection, 2 MiB window", ConnectionKind::Shared), ("::sftp connection, 8 MiB window", ConnectionKind::Sftp)].into_iter().flat_map(|(label, kind)| {
            [true, false].map(|compress| {
                let config = build_ssh_client_config_for(&AlgorithmPolicy { compress, ..AlgorithmPolicy::default() }, kind);
                (format!("{label}, {}", if compress { "zlib" } else { "no compression" }), config)
            })
        })
    };
    for (label, config) in configs() {
        sftp_throughput(&format!("loopback, {label}"), config, SIZE).await;
    }
    let Some(delay) = NetemDelay::add() else { return };
    for (label, config) in configs() {
        sftp_throughput(&format!("50 ms, {label}"), config, SIZE).await;
    }
    drop(delay);
}

/// 50 ms added to every packet the fixture container sends, taken away again
/// when dropped (a failed test included: the other live tests share it).
struct NetemDelay(String);

impl NetemDelay {
    fn add() -> Option<Self> {
        let Ok(name) = std::env::var("SOLANUM_SSH_CONTAINER") else {
            eprintln!("sftp throughput: the delayed part is skipped (SOLANUM_SSH_CONTAINER is not set)");
            return None;
        };
        // netem's default queue of 1,000 packets would drop some of a fast
        // link's 50 ms in flight.
        let added = std::process::Command::new("docker")
            .args(["exec", &name, "tc", "qdisc", "add", "dev", "eth0", "root", "netem", "delay", "50ms", "limit", "100000"])
            .output();
        match added {
            Ok(out) if out.status.success() => Some(Self(name)),
            Ok(out) => {
                eprintln!("sftp throughput: the delayed part is skipped (tc: {})", String::from_utf8_lossy(&out.stderr).trim());
                None
            }
            Err(e) => {
                eprintln!("sftp throughput: the delayed part is skipped (docker: {e})");
                None
            }
        }
    }
}

impl Drop for NetemDelay {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker").args(["exec", &self.0, "tc", "qdisc", "del", "dev", "eth0", "root"]).status();
    }
}

/// Uploads `size` bytes (a 16 MiB pseudo-random block, again and again: the
/// connection's compression sees only its 32 KiB window, so it cannot tell),
/// downloads them, checks them and prints both speeds.
async fn sftp_throughput(label: &str, config: client::Config, size: usize) {
    use russh_sftp::protocol::OpenFlags;
    const BLOCK: usize = 16 * 1024 * 1024;
    assert_eq!(size % BLOCK, 0);
    let block = noise(BLOCK);
    let (mut handle, _) = connect_config(MODERN, false, config).await;
    assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = crate::new_sftp_session(channel.into_stream()).await.unwrap();
    let path = "/tmp/solanum-sftp-throughput.bin";
    let bound = Duration::from_secs(600);

    let started = std::time::Instant::now();
    tokio::time::timeout(bound, async {
        let mut remote = sftp.open_with_flags(path, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE).await.unwrap();
        for _ in 0..size / BLOCK {
            // 256 KiB at a time, as the app's uploader writes.
            for chunk in block.chunks(256 * 1024) {
                remote.write_all(chunk).await.unwrap();
            }
        }
        remote.shutdown().await.unwrap();
    })
    .await
    .expect("the upload finishes");
    let up = started.elapsed();
    assert_eq!(sftp.metadata(path).await.unwrap().size, Some(size as u64));

    let started = std::time::Instant::now();
    tokio::time::timeout(bound, async {
        let mut remote = sftp.open(path).await.unwrap();
        let mut back = vec![0u8; BLOCK];
        for n in 0..size / BLOCK {
            remote.read_exact(&mut back).await.unwrap();
            assert!(back == block, "block {n} comes back as it was sent");
        }
        assert_eq!(remote.read(&mut back[..1]).await.unwrap(), 0, "nothing after the end");
    })
    .await
    .expect("the download finishes");
    let down = started.elapsed();
    sftp.remove_file(path).await.unwrap();

    let mib = (size / (1024 * 1024)) as f64;
    eprintln!(
        "sftp throughput, {label}: {mib:.0} MiB up in {:.1} s ({:.0} MiB/s), down in {:.1} s ({:.0} MiB/s)",
        up.as_secs_f64(),
        mib / up.as_secs_f64(),
        down.as_secs_f64(),
        mib / down.as_secs_f64()
    );
}

// ---------------------------------------------------------------------------
// Live tests of the SFTP helpers (atomic_transfer.rs)
// ---------------------------------------------------------------------------

/// A logged-in SFTP session; the handle must outlive it.
async fn sftp_session() -> (client::Handle<Probe>, russh_sftp::client::SftpSession) {
    let handle = logged_in(MODERN, false).await;
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let sftp = crate::new_sftp_session(channel.into_stream()).await.unwrap();
    (handle, sftp)
}

/// A fresh, empty remote folder for one test.
async fn fresh_dir(sftp: &russh_sftp::client::SftpSession, name: &str) -> String {
    let dir = format!("/tmp/solanum-live-{name}");
    let _ = crate::remove_remote_tree(sftp, &dir).await;
    sftp.create_dir(&dir).await.unwrap();
    dir
}

async fn put(sftp: &russh_sftp::client::SftpSession, path: &str, data: &[u8]) {
    use russh_sftp::protocol::OpenFlags;
    let mut f = sftp.open_with_flags(path, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE).await.unwrap();
    f.write_all(data).await.unwrap();
    f.shutdown().await.unwrap();
}

async fn listing(sftp: &russh_sftp::client::SftpSession, dir: &str) -> Vec<String> {
    let mut names: Vec<String> = sftp.read_dir(dir).await.unwrap().map(|e| e.file_name()).collect();
    names.sort();
    names
}

/// `data` written to a local file, the source an upload reads.
struct LocalSource(std::path::PathBuf);

impl LocalSource {
    fn new(data: &[u8]) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir()
            .join(format!("solanum-upload-src-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&path, data).unwrap();
        LocalSource(path)
    }
}

impl Drop for LocalSource {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn upload(
    sftp: &russh_sftp::client::SftpSession,
    path: &str,
    data: &[u8],
    allow_replace: bool,
) -> Result<crate::atomic_transfer::Replaced, crate::atomic_transfer::ReplaceError> {
    let source = LocalSource::new(data);
    crate::atomic_transfer::replace_remote_file(sftp, path, &source.0, allow_replace, &mut |_: u64, _: &[u8]| true).await
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_replace_remote_file_keeps_the_mode_and_leaves_nothing_behind() {
    use crate::atomic_transfer::{ReplaceError, Replaced};
    let (_handle, sftp) = sftp_session().await;
    let dir = fresh_dir(&sftp, "replace").await;

    let new = format!("{dir}/new.txt");
    assert_eq!(upload(&sftp, &new, b"first", false).await, Ok(Replaced::New));
    assert_eq!(sftp.read(&new).await.unwrap(), b"first");

    let tool = format!("{dir}/tool.sh");
    put(&sftp, &tool, b"#!/bin/sh\necho old\n").await;
    let mut mode = russh_sftp::protocol::FileAttributes::empty();
    mode.permissions = Some(0o754);
    sftp.set_metadata(&tool, mode).await.unwrap();
    let payload = pattern(700 * 1024, 7);
    // OpenSSH's rename refuses an existing target, so this takes the move-aside path.
    assert_eq!(upload(&sftp, &tool, &payload, true).await, Ok(Replaced::MovedAside { leftover: None }));
    assert!(sftp.read(&tool).await.unwrap() == payload, "the new content is in place");
    let after = sftp.metadata(&tool).await.unwrap();
    assert_eq!(after.permissions.unwrap() & 0o7777, 0o754, "the mode is kept");

    assert_eq!(upload(&sftp, &tool, b"never", false).await, Err(ReplaceError::Exists));
    assert!(sftp.read(&tool).await.unwrap() == payload, "an existing file is not touched without consent");

    assert_eq!(listing(&sftp, &dir).await, vec!["new.txt", "tool.sh"], "no part or aside file is left");
}

/// F-025: a cancelled (or failed) upload leaves the server file as it was.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_cancelled_upload_leaves_the_target_untouched() {
    use crate::atomic_transfer::ReplaceError;
    let (_handle, sftp) = sftp_session().await;
    let dir = fresh_dir(&sftp, "cancel").await;
    let target = format!("{dir}/data.bin");
    let original = pattern(1024 * 1024, 1);
    put(&sftp, &target, &original).await;

    let source = LocalSource::new(&pattern(1024 * 1024, 2));
    let mut chunks = 0;
    let result = crate::atomic_transfer::replace_remote_file(&sftp, &target, &source.0, true, &mut |_: u64, _: &[u8]| {
        chunks += 1;
        chunks < 2
    })
    .await;
    assert_eq!(result, Err(ReplaceError::Cancelled));
    assert!(sftp.read(&target).await.unwrap() == original, "the target keeps its old content");
    assert_eq!(listing(&sftp, &dir).await, vec!["data.bin"], "the part file is removed");
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_replacing_through_a_symlink_keeps_the_link() {
    let (_handle, sftp) = sftp_session().await;
    let dir = fresh_dir(&sftp, "link").await;
    let real = format!("{dir}/real.conf");
    let link = format!("{dir}/link.conf");
    put(&sftp, &real, b"old").await;
    // OpenSSH takes SSH_FXP_SYMLINK's arguments in reverse order (target first).
    sftp.symlink("real.conf", &link).await.unwrap();
    assert!(sftp.symlink_metadata(&link).await.unwrap().file_type().is_symlink(), "test setup: a link");

    upload(&sftp, &link, b"new through the link", true).await.unwrap();
    assert!(sftp.symlink_metadata(&link).await.unwrap().file_type().is_symlink(), "the link stays a link");
    assert_eq!(sftp.read(&real).await.unwrap(), b"new through the link");
    assert_eq!(listing(&sftp, &dir).await, vec!["link.conf", "real.conf"]);
}

/// A file whose group is not the user's primary group (the user is in that
/// group) keeps it: the part file gets it before any content is sent.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_replace_keeps_a_group_other_than_the_users_own() {
    use crate::atomic_transfer::Replaced;
    let (_handle, sftp) = sftp_session().await;
    let team = "/srv/solanum/team/team.txt";
    let before = sftp.metadata(team).await.unwrap();
    let r = upload(&sftp, team, b"edited by tester", true).await.unwrap();
    assert_eq!(r, Replaced::MovedAside { leftover: None });
    let after = sftp.metadata(team).await.unwrap();
    assert_eq!((after.uid, after.gid), (before.uid, before.gid), "owner and group kept");
    assert_eq!(after.permissions.unwrap() & 0o7777, 0o664);
    assert_eq!(sftp.read(team).await.unwrap(), b"edited by tester");
}

/// A file nobody may write is not replaced around its mode: the upload fails
/// as the old in-place write did.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_read_only_file_is_not_replaced() {
    let (_handle, sftp) = sftp_session().await;
    let dir = fresh_dir(&sftp, "readonly").await;
    let target = format!("{dir}/frozen.txt");
    put(&sftp, &target, b"keep").await;
    sftp.set_metadata(&target, crate::mode_change(0o444)).await.unwrap();
    assert!(upload(&sftp, &target, b"overwrite", true).await.is_err());
    assert_eq!(sftp.read(&target).await.unwrap(), b"keep");
    assert_eq!(listing(&sftp, &dir).await, vec!["frozen.txt"]);
}

/// Owner decision: when the new file could not keep the target's owner, or the
/// folder is not writable, the file is written in place.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_files_that_cannot_keep_their_identity_are_written_in_place() {
    use crate::atomic_transfer::Replaced;
    let (_handle, sftp) = sftp_session().await;

    let root_owned = "/srv/solanum/root-owned.txt";
    let r = upload(&sftp, root_owned, b"written by tester", true).await.unwrap();
    assert!(matches!(r, Replaced::InPlace(_)), "got {r:?}");
    assert_eq!(sftp.metadata(root_owned).await.unwrap().uid, Some(0), "still owned by root");
    assert_eq!(sftp.read(root_owned).await.unwrap(), b"written by tester");

    let locked = "/srv/solanum/locked/mine.txt";
    let r = upload(&sftp, locked, b"in a folder I cannot write", true).await.unwrap();
    assert!(matches!(r, Replaced::InPlace(_)), "got {r:?}");
    assert_eq!(sftp.read(locked).await.unwrap(), b"in a folder I cannot write");
    assert_eq!(listing(&sftp, "/srv/solanum").await, vec!["locked", "root-owned.txt", "team"], "no part file left");
    assert_eq!(listing(&sftp, "/srv/solanum/locked").await, vec!["mine.txt"]);
}

/// The folder mirror's options: the replaced version moved to a given place
/// (kept), or replaced as usual when that place is refused; a new file gets
/// the given mode.
#[cfg(unix)]
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_replace_can_keep_the_previous_version() {
    use crate::atomic_transfer::{replace_remote_file_with, ReplaceOptions, Replaced};
    let (_handle, sftp) = sftp_session().await;
    let dir = fresh_dir(&sftp, "keep-previous").await;
    let target = format!("{dir}/conf.txt");
    put(&sftp, &target, b"version 1").await;
    sftp.set_metadata(&target, crate::mode_change(0o640)).await.unwrap();
    sftp.create_dir(format!("{dir}/kept")).await.unwrap();
    let kept_at = format!("{dir}/kept/conf.txt");
    let source = LocalSource::new(b"version 2");
    let mut go_on = |_: u64, _: &[u8]| true;

    let keep = ReplaceOptions { allow_replace: true, keep_previous: Some(&kept_at), ..ReplaceOptions::default() };
    let r = replace_remote_file_with(&sftp, &target, crate::atomic_transfer::Source::Path(&source.0), &keep, &mut go_on).await;
    assert_eq!(r, Ok(Replaced::KeptPrevious { at: kept_at.clone() }));
    assert_eq!(sftp.read(&target).await.unwrap(), b"version 2");
    assert_eq!(sftp.read(&kept_at).await.unwrap(), b"version 1", "the previous version is where it was asked to go");
    assert_eq!(sftp.metadata(&target).await.unwrap().permissions.unwrap() & 0o7777, 0o640);

    // A place that cannot take it (no such folder): the old version stays
    // beside the file under its hidden aside name, never deleted.
    let nowhere = format!("{dir}/no-such-folder/conf.txt");
    let refused = ReplaceOptions { allow_replace: true, keep_previous: Some(&nowhere), ..ReplaceOptions::default() };
    let source3 = LocalSource::new(b"version 3");
    let r = replace_remote_file_with(&sftp, &target, crate::atomic_transfer::Source::Path(&source3.0), &refused, &mut go_on).await;
    let Ok(Replaced::KeptPrevious { at }) = r else { panic!("got {r:?}") };
    assert!(at.starts_with(&format!("{dir}/.conf.txt.")) && at.ends_with(".solanum-old"), "{at}");
    assert_eq!(sftp.read(&at).await.unwrap(), b"version 2");
    assert_eq!(sftp.read(&target).await.unwrap(), b"version 3");
    sftp.remove_file(&at).await.unwrap();

    // Nothing to keep for a new file, which gets the local file's mode, as the
    // server's umask (022 here) allows: 0750 stays, 0777 becomes 0755.
    let local_mode = |mode| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&source.0, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let fresh = format!("{dir}/fresh.sh");
    local_mode(0o750);
    let new_mode = ReplaceOptions { allow_replace: true, keep_mode: true, keep_previous: Some(&nowhere), finish_in_place: false };
    let r = replace_remote_file_with(&sftp, &fresh, crate::atomic_transfer::Source::Path(&source.0), &new_mode, &mut go_on).await;
    assert_eq!(r, Ok(Replaced::New));
    assert_eq!(sftp.metadata(&fresh).await.unwrap().permissions.unwrap() & 0o7777, 0o750);
    let wide = format!("{dir}/wide.txt");
    local_mode(0o777);
    let wide_mode = ReplaceOptions { allow_replace: true, keep_mode: true, ..ReplaceOptions::default() };
    replace_remote_file_with(&sftp, &wide, crate::atomic_transfer::Source::Path(&source.0), &wide_mode, &mut go_on).await.unwrap();
    assert_eq!(sftp.metadata(&wide).await.unwrap().permissions.unwrap() & 0o7777, 0o755, "never wider than the umask allows");
    assert_eq!(listing(&sftp, &dir).await, vec!["conf.txt", "fresh.sh", "kept", "wide.txt"], "no part or aside file is left");
}

/// Review of batch 8: a file that can only be written in place is finished
/// when `finish_in_place` is set, even if the caller asks to stop; without
/// it the stop cuts it short (the user's own cancel of an upload).
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_file_written_in_place_is_finished_despite_a_stop() {
    use crate::atomic_transfer::{replace_remote_file_with, ReplaceError, ReplaceOptions, Replaced};
    let (_handle, sftp) = sftp_session().await;
    let root_owned = "/srv/solanum/root-owned.txt";
    let payload = pattern(900 * 1024, 9);
    let source = LocalSource::new(&payload);
    let finish = ReplaceOptions { allow_replace: true, finish_in_place: true, ..ReplaceOptions::default() };
    let mut chunks = 0;
    let r = replace_remote_file_with(&sftp, root_owned, crate::atomic_transfer::Source::Path(&source.0), &finish, &mut |_: u64, _: &[u8]| {
        chunks += 1;
        false
    })
    .await;
    assert!(matches!(r, Ok(Replaced::InPlace(_))), "got {r:?}");
    assert!(chunks >= 3, "every chunk was still reported ({chunks})");
    assert!(sftp.read(root_owned).await.unwrap() == payload, "the whole file is there");

    let cancel = ReplaceOptions { allow_replace: true, ..ReplaceOptions::default() };
    let r = replace_remote_file_with(&sftp, root_owned, crate::atomic_transfer::Source::Path(&source.0), &cancel, &mut |_: u64, _: &[u8]| false).await;
    assert_eq!(r, Err(ReplaceError::Cancelled), "a user's cancel still stops it");
    put(&sftp, root_owned, b"written by tester").await;
}

// ---------------------------------------------------------------------------
// Live edit against a real server (live_edit.rs)
// ---------------------------------------------------------------------------

struct FixtureLink {
    sftp: russh_sftp::client::SftpSession,
    statuses: tokio::sync::mpsc::UnboundedSender<crate::live_edit::SyncStatus>,
}

impl crate::live_edit::LiveEditLink for FixtureLink {
    fn target(&self) -> Option<crate::live_edit::ServerIdentity> {
        Some(crate::live_edit::ServerIdentity { address: format!("{USER}@127.0.0.1:{MODERN}"), host_key: "fixture".into() })
    }
    fn fetch<'a>(
        &'a self,
        remote: &'a str,
        dest: &'a std::path::Path,
        cap: u64,
    ) -> crate::live_edit::BoxFut<'a, Result<crate::live_edit::Fetched, String>> {
        Box::pin(crate::live_edit::fetch_over_sftp(&self.sftp, remote, dest, cap))
    }
    fn store<'a>(
        &'a self,
        local: &'a std::path::Path,
        remote: &'a str,
    ) -> crate::live_edit::BoxFut<'a, Result<crate::live_edit::Stored, String>> {
        Box::pin(crate::live_edit::store_over_sftp(&self.sftp, local, remote))
    }
    fn report(&self, status: crate::live_edit::SyncStatus) {
        let _ = self.statuses.send(status);
    }
}

async fn wait_for_sync(
    statuses: &mut tokio::sync::mpsc::UnboundedReceiver<crate::live_edit::SyncStatus>,
    remote: &str,
) {
    use crate::live_edit::StatusKind;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let status = tokio::time::timeout_at(deadline, statuses.recv())
            .await
            .unwrap_or_else(|_| panic!("{remote} was not synced in time"))
            .expect("status channel open");
        if status.remote_path == remote {
            assert_ne!(status.kind, StatusKind::Failed, "{}", status.message);
            if status.kind == StatusKind::Synced {
                return;
            }
        }
    }
}

/// F-001: two remote files with the same name, opened in one session, each
/// save to their own remote path (the old staging gave them one local copy,
/// and the first file's watcher uploaded the second file's content).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_edit_same_named_files_sync_to_their_own_paths() {
    let (_handle, sftp) = sftp_session().await;
    let dir_a = fresh_dir(&sftp, "edit-a").await;
    let dir_b = fresh_dir(&sftp, "edit-b").await;
    let (remote_a, remote_b) = (format!("{dir_a}/x.conf"), format!("{dir_b}/x.conf"));
    put(&sftp, &remote_a, b"server A config").await;
    put(&sftp, &remote_b, b"backup B config").await;

    let base = std::env::temp_dir().join(format!("solanum-live-edit-live-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let edits = crate::live_edit::LiveEdits::new_in(base.clone(), Duration::from_millis(200));
    let (tx, mut statuses) = tokio::sync::mpsc::unbounded_channel();
    let link = Arc::new(FixtureLink { sftp, statuses: tx });
    let as_link = || Arc::clone(&link) as Arc<dyn crate::live_edit::LiveEditLink>;
    let no_refusal = |_: &[u8]| None;

    let a = edits.open(as_link(), "s1", &remote_a, "x.conf", &no_refusal).await.unwrap();
    let b = edits.open(as_link(), "s1", &remote_b, "x.conf", &no_refusal).await.unwrap();
    assert_ne!(a.path, b.path, "each file has its own local copy");
    assert_eq!(std::fs::read(&a.path).unwrap(), b"server A config");

    std::fs::write(&a.path, b"server A config, edited").unwrap();
    wait_for_sync(&mut statuses, &remote_a).await;
    std::fs::write(&b.path, b"backup B config, edited").unwrap();
    wait_for_sync(&mut statuses, &remote_b).await;

    assert_eq!(link.sftp.read(&remote_a).await.unwrap(), b"server A config, edited");
    assert_eq!(link.sftp.read(&remote_b).await.unwrap(), b"backup B config, edited");
    assert_eq!(listing(&link.sftp, &dir_a).await, vec!["x.conf"], "nothing left beside the file");

    for task in edits.stop_session("s1", crate::live_edit::StopReason::Disconnected) {
        task.await.unwrap();
    }
    std::fs::remove_dir_all(&base).unwrap();
}

/// F-024: the download into the staging folder is capped whatever the
/// server announced, and a refused download leaves no copy.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_edit_download_is_capped_and_hashed() {
    use sha2::Digest;
    let (_handle, sftp) = sftp_session().await;
    let dir = fresh_dir(&sftp, "edit-cap").await;
    let remote = format!("{dir}/big.log");
    let content = pattern(1001, 3);
    put(&sftp, &remote, &content).await;

    let local_dir = std::env::temp_dir().join(format!("solanum-live-edit-cap-{}", std::process::id()));
    std::fs::create_dir_all(&local_dir).unwrap();
    let dest = local_dir.join("big.log");
    let refused = crate::live_edit::fetch_over_sftp(&sftp, &remote, &dest, 1000).await;
    assert!(refused.is_err(), "one byte over the cap is refused");
    assert!(!dest.exists(), "and leaves no copy");

    let fetched = crate::live_edit::fetch_over_sftp(&sftp, &remote, &dest, 1001).await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), content);
    assert_eq!(fetched.hash, <[u8; 32]>::from(sha2::Sha256::digest(&content)));
    assert_eq!(fetched.head, content[..64]);
    std::fs::remove_dir_all(&local_dir).unwrap();
}

// ---------------------------------------------------------------------------
// Folder delete and attribute changes (F-074)
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_folder_delete_removes_the_contents_but_never_follows_a_link() {
    let (_handle, sftp) = sftp_session().await;
    let outside = fresh_dir(&sftp, "delete-outside").await;
    put(&sftp, &format!("{outside}/keep.txt"), b"keep").await;
    let tree = fresh_dir(&sftp, "delete-tree").await;
    sftp.create_dir(format!("{tree}/sub")).await.unwrap();
    sftp.create_dir(format!("{tree}/sub/deeper")).await.unwrap();
    for f in ["a.txt", "sub/b.txt", "sub/deeper/c.txt"] {
        put(&sftp, &format!("{tree}/{f}"), b"x").await;
    }
    // OpenSSH takes SSH_FXP_SYMLINK's arguments in reverse order (target first).
    sftp.symlink(&outside, format!("{tree}/sub/link-to-folder")).await.unwrap();
    sftp.symlink(format!("{outside}/keep.txt"), format!("{tree}/link-to-file")).await.unwrap();

    crate::remove_remote_tree(&sftp, &tree).await.unwrap();
    assert!(sftp.symlink_metadata(&tree).await.is_err(), "the folder and everything in it are gone");
    assert_eq!(sftp.read(format!("{outside}/keep.txt")).await.unwrap(), b"keep", "nothing behind a link is touched");

    // A path that is itself a link to a folder: only the link goes.
    let link = format!("{outside}-link");
    let _ = sftp.remove_file(&link).await;
    sftp.symlink(&outside, &link).await.unwrap();
    crate::remove_remote_tree(&sftp, &link).await.unwrap();
    assert!(sftp.symlink_metadata(&link).await.is_err());
    assert_eq!(listing(&sftp, &outside).await, vec!["keep.txt"]);

    assert!(crate::remove_remote_tree(&sftp, "/").await.is_err());
    assert!(crate::remove_remote_tree(&sftp, "relative/folder").await.is_err());
    assert!(crate::remove_remote_tree(&sftp, &format!("{outside}/keep.txt")).await.is_err(), "a file is not a folder");
}

/// A-002: a folder of a few thousand files on OpenSSH (it sends about 100
/// names per answer) goes through the capped listing whole, every name in
/// it, and is deleted whole.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_large_folder_is_listed_and_deleted_whole() {
    let (_handle, sftp) = sftp_session().await;
    let dir = fresh_dir(&sftp, "large-folder").await;
    for i in 0..3000 {
        put(&sftp, &format!("{dir}/f{i:04}"), b"").await;
    }
    let listing = crate::sftp_list::list_dir(&sftp, &dir, None).await.unwrap();
    assert_eq!(listing.cut, None);
    let mut names: Vec<String> = listing.entries.iter().map(|e| e.name.clone()).filter(|n| n != "." && n != "..").collect();
    names.sort();
    assert_eq!(names, (0..3000).map(|i| format!("f{i:04}")).collect::<Vec<_>>());
    crate::remove_remote_tree(&sftp, &dir).await.unwrap();
    assert!(sftp.symlink_metadata(&dir).await.is_err());
}

#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mode_and_owner_changes_touch_nothing_else() {
    let (_handle, sftp) = sftp_session().await;
    let dir = fresh_dir(&sftp, "attrs").await;
    let shared = format!("{dir}/shared");
    sftp.create_dir(&shared).await.unwrap();
    sftp.set_metadata(&shared, crate::mode_change(0o2775)).await.unwrap();
    assert_eq!(sftp.metadata(&shared).await.unwrap().permissions.unwrap() & 0o7777, 0o2775, "setgid is set and kept");

    let file = format!("{dir}/data.bin");
    put(&sftp, &file, &pattern(4096, 5)).await;
    let before = sftp.metadata(&file).await.unwrap();
    sftp.set_metadata(&file, crate::mode_change(0o640)).await.unwrap();
    let after = sftp.metadata(&file).await.unwrap();
    assert_eq!(after.permissions.unwrap() & 0o7777, 0o640);
    assert_eq!((after.size, after.uid, after.gid), (before.size, before.uid, before.gid));

    // Changing only the group keeps the owner (the user's own group here).
    let attrs = crate::owner_change(None, before.gid, Some(&before)).unwrap();
    sftp.set_metadata(&file, attrs).await.unwrap();
    let again = sftp.metadata(&file).await.unwrap();
    assert_eq!((again.uid, again.gid, again.size), (before.uid, before.gid, before.size));
}

// ---------------------------------------------------------------------------
// Folder mirror against a real server (mirror.rs)
// ---------------------------------------------------------------------------

/// N-021: transfers running at once may all need the same new folder; each
/// of them gets it (OpenSSH answers the losing `mkdir` with a bare "Failure").
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_folders_created_at_once_all_succeed() {
    let (_handle, sftp) = sftp_session().await;
    let base = fresh_dir(&sftp, "mirror-mkdir-race").await;
    let sftp = Arc::new(sftp);
    for round in 0..5 {
        let path = format!("{base}/r{round}/a/b/c");
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let sftp = Arc::clone(&sftp);
                let path = path.clone();
                tokio::spawn(async move { crate::mirror::sftp_mkdir_p(&sftp, &path).await })
            })
            .collect();
        for task in tasks {
            assert_eq!(task.await.unwrap(), Ok(()), "round {round}");
        }
    }
}

/// What a mirror reported: its states in order and its log lines.
#[derive(Default)]
struct MirrorSeen {
    states: Vec<String>,
    /// (event, path, message)
    logs: Vec<(String, Option<String>, Option<String>)>,
    last: Option<crate::mirror::MirrorStatus>,
}

fn mirror_recorder() -> (crate::mirror::MirrorEvents, Arc<Mutex<MirrorSeen>>) {
    let seen: Arc<Mutex<MirrorSeen>> = Arc::default();
    let (updates, logs) = (Arc::clone(&seen), Arc::clone(&seen));
    let events = crate::mirror::MirrorEvents {
        update: Arc::new(move |status: &crate::mirror::MirrorStatus| {
            let mut seen = updates.lock().unwrap();
            if seen.states.last() != Some(&status.state) {
                seen.states.push(status.state.clone());
            }
            seen.last = Some(status.clone());
        }),
        log: Arc::new(move |_session: &str, entry: &crate::mirror::MirrorLogEntry<'_>| {
            logs.lock().unwrap().logs.push((entry.event.to_string(), entry.path.clone(), entry.message.clone()));
        }),
    };
    (events, seen)
}

/// How long a mirror test waits for something the watcher should do (an
/// upload, a deletion, a pause): a passing run returns as soon as it happens,
/// so the bound only matters on a loaded machine, where 20 s once missed a
/// deletion's 2 s settle (A-010).
const WATCHER_WAIT: u64 = 60;

/// Wait (up to `secs`) until `done` holds.
async fn within(secs: u64, done: impl Fn() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < deadline {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    done()
}

/// A fresh, empty local folder for one mirror test.
fn local_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("solanum-live-mirror-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn mirror_spec(local: &std::path::Path, remote: &str) -> crate::mirror::MirrorSpec {
    crate::mirror::MirrorSpec {
        local: local.to_string_lossy().into_owned(),
        remote: remote.to_string(),
        soft_delete: true,
        excludes: Vec::new(),
        conflict_resolution: "local".into(),
    }
}

/// A mirror of `local` to `remote` on its own connection, started and
/// watching. Returns the map it is registered in and what it reported.
async fn running_mirror(
    spec: crate::mirror::MirrorSpec,
) -> (crate::mirror::MirrorMap, String, Arc<Mutex<MirrorSeen>>) {
    let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in(MODERN, false).await));
    let map: crate::mirror::MirrorMap = Arc::default();
    let (events, seen) = mirror_recorder();
    let id = crate::mirror::start(events, "s1".into(), handle, Arc::clone(&map), spec, None).await.expect("mirror starts");
    let watching = within(WATCHER_WAIT, || seen.lock().unwrap().states.iter().any(|s| s == "watching" || s == "error")).await;
    assert!(watching, "the mirror reaches the watching state");
    assert!(
        !seen.lock().unwrap().states.iter().any(|s| s == "error"),
        "mirror failed: {:?}",
        seen.lock().unwrap().logs
    );
    // Its second look at the folder is over too: a change from here on is
    // the watcher's alone.
    assert!(within(WATCHER_WAIT, || logged(&seen, "compared").is_some()).await, "{:?}", seen.lock().unwrap().logs);
    (map, id, seen)
}

/// The first line a mirror logged of this kind: its path and message.
fn logged(seen: &Mutex<MirrorSeen>, event: &str) -> Option<(Option<String>, String)> {
    let seen = seen.lock().unwrap();
    seen.logs.iter().find(|(e, _, _)| e == event).map(|(_, path, message)| (path.clone(), message.clone().unwrap_or_default()))
}

/// The paths a mirror logged this kind of line for, sorted.
fn logged_paths(seen: &Mutex<MirrorSeen>, event: &str) -> Vec<String> {
    let mut paths: Vec<String> =
        seen.lock().unwrap().logs.iter().filter(|(e, _, _)| e == event).filter_map(|(_, path, _)| path.clone()).collect();
    paths.sort();
    paths
}

/// A mirror that runs `hook` with each line it logs, and each state it reaches
/// (`state:watching`), from its own task, before it goes on: a change made
/// there falls exactly between two of its steps. `port`: the fixture, or a
/// link to it.
async fn hooked_mirror(
    port: u16,
    spec: crate::mirror::MirrorSpec,
    hook: impl Fn(&str, Option<&str>) + Send + Sync + 'static,
) -> (crate::mirror::MirrorMap, String, Arc<Mutex<MirrorSeen>>) {
    hooked_mirror_after(port, spec, None, hook).await
}

/// `hooked_mirror`, after a preview that saw `seen_before`.
async fn hooked_mirror_after(
    port: u16,
    spec: crate::mirror::MirrorSpec,
    seen_before: Option<crate::mirror::Seen>,
    hook: impl Fn(&str, Option<&str>) + Send + Sync + 'static,
) -> (crate::mirror::MirrorMap, String, Arc<Mutex<MirrorSeen>>) {
    let (mut handle, _) = connect_config(port, false, build_ssh_client_config(&AlgorithmPolicy::default())).await;
    assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
    let map: crate::mirror::MirrorMap = Arc::default();
    let (mut events, seen) = mirror_recorder();
    let hook = Arc::new(hook);
    let (record, on_state, reached) = (Arc::clone(&events.update), Arc::clone(&hook), Mutex::new(String::new()));
    events.update = Arc::new(move |status: &crate::mirror::MirrorStatus| {
        record(status);
        if std::mem::replace(&mut *reached.lock().unwrap(), status.state.clone()) != status.state {
            on_state(&format!("state:{}", status.state), None);
        }
    });
    let record = Arc::clone(&events.log);
    events.log = Arc::new(move |session: &str, entry: &crate::mirror::MirrorLogEntry<'_>| {
        record(session, entry);
        hook(entry.event, entry.path.as_deref());
    });
    let id = crate::mirror::start(events, "s1".into(), Arc::new(crate::ssh_connect::Conn::new(handle)), Arc::clone(&map), spec, seen_before)
        .await
        .expect("mirror starts");
    (map, id, seen)
}

/// Do something on the server from a mirror's hook, which is not async.
fn now<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(work))
}

/// Every file of the mirror's trash, without its stamp folder.
async fn trashed(sftp: &russh_sftp::client::SftpSession, remote: &str) -> Vec<String> {
    let mut files: Vec<String> = remote_files(sftp, &format!("{remote}/.solanum-trash"))
        .await
        .into_iter()
        .filter_map(|p| p.split_once('/').map(|(_, rel)| rel.to_string()))
        .collect();
    files.sort();
    files
}

/// Every file of a mirrored server folder, the trash aside.
async fn mirrored(sftp: &russh_sftp::client::SftpSession, remote: &str) -> Vec<String> {
    remote_files(sftp, remote).await.into_iter().filter(|p| !p.starts_with(".solanum-trash")).collect()
}

/// Content of a remote file, or None when it is missing.
async fn remote_content(sftp: &russh_sftp::client::SftpSession, path: &str) -> Option<Vec<u8>> {
    sftp.read(path).await.ok()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_syncs_a_folder_and_watches_it() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-smoke").await;
    put(&sftp, &format!("{remote}/from-server.txt"), b"server side").await;
    let local = local_dir("smoke");
    std::fs::write(local.join("a.txt"), b"alpha").unwrap();
    std::fs::create_dir_all(local.join("sub")).unwrap();
    std::fs::write(local.join("sub/b.txt"), b"bravo").unwrap();

    let (map, id, _seen) = running_mirror(mirror_spec(&local, &remote)).await;
    assert_eq!(remote_content(&sftp, &format!("{remote}/a.txt")).await.as_deref(), Some(&b"alpha"[..]));
    assert_eq!(remote_content(&sftp, &format!("{remote}/sub/b.txt")).await.as_deref(), Some(&b"bravo"[..]));
    assert_eq!(std::fs::read(local.join("from-server.txt")).unwrap(), b"server side", "remote-only files come down");

    std::fs::write(local.join("c.txt"), b"charlie").unwrap();
    let c = format!("{remote}/c.txt");
    let mut uploaded = false;
    for _ in 0..WATCHER_WAIT * 10 {
        if remote_content(&sftp, &c).await.as_deref() == Some(&b"charlie"[..]) {
            uploaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(uploaded, "a new local file is uploaded by the watcher");

    crate::mirror::stop(&map, &id).await.unwrap();
    assert!(within(5, || map.try_lock().map(|m| m.is_empty()).unwrap_or(false)).await, "the stopped mirror leaves the map");
    let _ = std::fs::remove_dir_all(&local);
}

/// Wait (up to `secs`) until the remote file has `want` (None: is missing).
async fn remote_becomes(sftp: &russh_sftp::client::SftpSession, path: &str, want: Option<&[u8]>, secs: u64) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let now = remote_content(sftp, path).await;
        if now.as_deref() == want {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Every file under a remote folder, as paths relative to it.
async fn remote_files(sftp: &russh_sftp::client::SftpSession, dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let path = if rel.is_empty() { dir.to_string() } else { format!("{dir}/{rel}") };
        let Ok(entries) = sftp.read_dir(&path).await else { continue };
        for e in entries {
            let name = e.file_name();
            let child = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            if e.file_type().is_dir() {
                stack.push(child);
            } else {
                out.push(child);
            }
        }
    }
    out.sort();
    out
}

/// Every file under a local folder (not following links), relative to it.
fn local_files(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let kind = e.file_type().unwrap();
            if kind.is_dir() {
                stack.push(e.path());
            } else {
                out.push(e.path().strip_prefix(dir).unwrap().to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

/// N-023: a folder renamed or moved into the mirrored folder arrives as one
/// watcher event, none for its files; what it holds is uploaded with it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_uploads_a_folder_moved_in_with_its_files() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-moved-in").await;
    let local = local_dir("moved-in");
    let outside = local_dir("moved-in-outside");
    std::fs::create_dir_all(outside.join("proj/sub")).unwrap();
    std::fs::write(outside.join("proj/a.txt"), b"alpha").unwrap();
    std::fs::write(outside.join("proj/sub/b.txt"), b"bravo").unwrap();
    let (map, id, _seen) = running_mirror(mirror_spec(&local, &remote)).await;

    std::fs::rename(outside.join("proj"), local.join("proj")).unwrap();
    assert!(
        remote_becomes(&sftp, &format!("{remote}/proj/sub/b.txt"), Some(&b"bravo"[..]), WATCHER_WAIT).await,
        "the files of a folder moved in reach the server: {:?}",
        remote_files(&sftp, &remote).await
    );
    assert_eq!(remote_content(&sftp, &format!("{remote}/proj/a.txt")).await.as_deref(), Some(&b"alpha"[..]));

    // Renamed inside the mirror: the new name gets the files too (the old
    // one goes to the trash, soft delete being on).
    std::fs::rename(local.join("proj"), local.join("renamed")).unwrap();
    assert!(
        remote_becomes(&sftp, &format!("{remote}/renamed/sub/b.txt"), Some(&b"bravo"[..]), WATCHER_WAIT).await,
        "the files of a renamed folder reach the server: {:?}",
        remote_files(&sftp, &remote).await
    );
    assert_eq!(remote_content(&sftp, &format!("{remote}/renamed/a.txt")).await.as_deref(), Some(&b"alpha"[..]));

    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
    let _ = std::fs::remove_dir_all(&outside);
}

/// N-023 (review of batch 11): only a folder that is new on the server is
/// walked. Any other event on a folder (a chmod here; on Windows, a change of
/// an entry inside it) leaves its files to their own events, so a newer
/// server copy is not overwritten by a walk.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_an_event_on_an_existing_folder_walks_nothing() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-existing-folder").await;
    let local = local_dir("existing-folder");
    std::fs::create_dir_all(local.join("keep")).unwrap();
    let x = local.join("keep/x.txt");
    std::fs::write(&x, b"local v1").unwrap();
    filetime::set_file_mtime(&x, filetime::FileTime::from_unix_time(1_000_000_000, 0)).unwrap();
    let (map, id, seen) = running_mirror(mirror_spec(&local, &remote)).await;
    assert_eq!(remote_content(&sftp, &format!("{remote}/keep/x.txt")).await.as_deref(), Some(&b"local v1"[..]));
    put(&sftp, &format!("{remote}/keep/x.txt"), b"edited on the server").await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(local.join("keep"), std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    std::fs::write(local.join("keep/new.txt"), b"new").unwrap();
    assert!(
        remote_becomes(&sftp, &format!("{remote}/keep/new.txt"), Some(&b"new"[..]), WATCHER_WAIT).await,
        "the new file is uploaded by its own event: {:?}",
        seen.lock().unwrap().logs
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        remote_content(&sftp, &format!("{remote}/keep/x.txt")).await.as_deref(),
        Some(&b"edited on the server"[..]),
        "the folder event did not walk the folder"
    );

    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// F-007: the mirror replaces server files through the shared helper: the
/// mode and a link survive, nothing is left beside them, and (owner) the
/// version an initial sync replaces is kept in the trash; a file the mirror
/// creates gets the local file's mode.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_keeps_mode_links_and_the_replaced_version() {
    let (_handle, sftp) = sftp_session().await;
    let target_dir = fresh_dir(&sftp, "mirror-identity-target").await;
    put(&sftp, &format!("{target_dir}/real.conf"), b"old").await;
    let remote = fresh_dir(&sftp, "mirror-identity").await;
    put(&sftp, &format!("{remote}/tool.sh"), b"#!/bin/sh\necho old\n").await;
    sftp.set_metadata(format!("{remote}/tool.sh"), crate::mode_change(0o754)).await.unwrap();
    sftp.symlink(format!("{target_dir}/real.conf"), format!("{remote}/link.conf")).await.unwrap();

    let local = local_dir("identity");
    std::fs::write(local.join("tool.sh"), b"#!/bin/sh\necho new and longer\n").unwrap();
    std::fs::write(local.join("link.conf"), b"new through the link").unwrap();
    std::fs::write(local.join("new.sh"), b"#!/bin/sh\n").unwrap();
    std::fs::write(local.join("secret.txt"), b"s3cret").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(local.join("new.sh"), std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::set_permissions(local.join("secret.txt"), std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let (map, id, _seen) = running_mirror(mirror_spec(&local, &remote)).await;
    let mode = |m: russh_sftp::protocol::FileAttributes| m.permissions.unwrap() & 0o7777;
    assert_eq!(sftp.read(format!("{remote}/tool.sh")).await.unwrap(), b"#!/bin/sh\necho new and longer\n");
    assert_eq!(mode(sftp.metadata(format!("{remote}/tool.sh")).await.unwrap()), 0o754, "the server file keeps its mode");
    assert!(sftp.symlink_metadata(format!("{remote}/link.conf")).await.unwrap().file_type().is_symlink(), "the link stays a link");
    assert_eq!(sftp.read(format!("{target_dir}/real.conf")).await.unwrap(), b"new through the link");
    #[cfg(unix)]
    {
        assert_eq!(mode(sftp.metadata(format!("{remote}/new.sh")).await.unwrap()), 0o750, "a new file gets the local mode");
        assert_eq!(mode(sftp.metadata(format!("{remote}/secret.txt")).await.unwrap()), 0o600);
    }
    let kept = remote_files(&sftp, &format!("{remote}/.solanum-trash")).await;
    assert!(kept.iter().any(|p| p.ends_with("/tool.sh")), "the replaced server version is in the trash: {kept:?}");
    let kept_tool = kept.iter().find(|p| p.ends_with("/tool.sh")).unwrap();
    assert_eq!(sftp.read(format!("{remote}/.solanum-trash/{kept_tool}")).await.unwrap(), b"#!/bin/sh\necho old\n");
    assert_eq!(listing(&sftp, &remote).await, vec![".solanum-trash", "link.conf", "new.sh", "secret.txt", "tool.sh"], "nothing left beside the files");

    // A watcher upload: same rules, and no copy of your own previous upload.
    std::fs::write(local.join("tool.sh"), b"#!/bin/sh\necho third\n").unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/tool.sh"), Some(b"#!/bin/sh\necho third\n"), WATCHER_WAIT).await);
    assert_eq!(mode(sftp.metadata(format!("{remote}/tool.sh")).await.unwrap()), 0o754);
    assert_eq!(remote_files(&sftp, &format!("{remote}/.solanum-trash")).await.len(), kept.len(), "watcher uploads keep no copies");
    assert_eq!(listing(&sftp, &remote).await, vec![".solanum-trash", "link.conf", "new.sh", "secret.txt", "tool.sh"]);

    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// F-046: an uploaded file gets the local modification time, so the next
/// start sees it as in sync without reading it again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_stamps_uploads_with_the_local_mtime() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-mtime").await;
    let local = local_dir("mtime");
    std::fs::write(local.join("dated.txt"), b"from 2001").unwrap();
    filetime::set_file_mtime(local.join("dated.txt"), filetime::FileTime::from_unix_time(1_000_000_000, 0)).unwrap();

    let (map, id, _seen) = running_mirror(mirror_spec(&local, &remote)).await;
    assert_eq!(sftp.metadata(format!("{remote}/dated.txt")).await.unwrap().mtime, Some(1_000_000_000));

    std::fs::write(local.join("later.txt"), b"later").unwrap();
    filetime::set_file_mtime(local.join("later.txt"), filetime::FileTime::from_unix_time(1_100_000_000, 0)).unwrap();
    let later = format!("{remote}/later.txt");
    let mut stamped = false;
    for _ in 0..WATCHER_WAIT * 10 {
        if sftp.metadata(&later).await.ok().and_then(|m| m.mtime) == Some(1_100_000_000) {
            stamped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(stamped, "a watcher upload is stamped too");
    crate::mirror::stop(&map, &id).await.unwrap();

    // A second start finds nothing to do.
    let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in(MODERN, false).await));
    let (report, _) = crate::mirror::dry_run(handle, mirror_spec(&local, &remote)).await.unwrap();
    assert!(report.entries.is_empty(), "{:?}", report.entries);
    let _ = std::fs::remove_dir_all(&local);
}

/// F-046: a server file the mirror cannot check (here: in a folder the user
/// may not search) is left alone and reported, never treated as missing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_leaves_alone_what_it_could_not_check() {
    let (_handle, sftp) = sftp_session().await;
    let _ = sftp.set_metadata("/tmp/solanum-live-mirror-unreadable/locked", crate::mode_change(0o755)).await;
    let remote = fresh_dir(&sftp, "mirror-unreadable").await;
    let locked = format!("{remote}/locked");
    sftp.create_dir(&locked).await.unwrap();
    put(&sftp, &format!("{locked}/x.txt"), b"server copy").await;
    sftp.set_metadata(&locked, crate::mode_change(0o000)).await.unwrap();

    let local = local_dir("unreadable");
    std::fs::create_dir_all(local.join("locked")).unwrap();
    std::fs::write(local.join("locked/x.txt"), b"local copy, longer").unwrap();
    std::fs::write(local.join("plain.txt"), b"plain").unwrap();

    let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in(MODERN, false).await));
    let report = crate::mirror::dry_run(handle, mirror_spec(&local, &remote)).await;
    sftp.set_metadata(&locked, crate::mode_change(0o755)).await.unwrap();
    let (report, _) = report.unwrap();
    assert!(
        !report.entries.iter().any(|e| e.path == "locked/x.txt"),
        "a file that could not be checked is not uploaded over: {:?}",
        report.entries
    );
    assert!(report.entries.iter().any(|e| e.path == "plain.txt" && e.action == "upload-new"));
    assert!(
        report.problems.iter().any(|p| p.path == "locked/x.txt" && p.reason.contains("could not check")),
        "and it is reported: {:?}",
        report.problems
    );
    let _ = std::fs::remove_dir_all(&local);
}

/// A-010's mirror race, made exact: the recorder writes a local file inside
/// the update that says "watching" (updates are reported inline, from the
/// mirror's own task), so the file appears at the very moment the window
/// learns the mirror watches. It must reach the server. When "watching" was
/// reported before the watch was armed, it never did.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_sees_a_change_made_as_it_reports_watching() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-at-watching").await;
    let local = local_dir("at-watching");
    std::fs::write(local.join("first.txt"), b"first").unwrap();
    let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in(MODERN, false).await));
    let map: crate::mirror::MirrorMap = Arc::default();
    let (mut events, seen) = mirror_recorder();
    let record = Arc::clone(&events.update);
    let (written, at_watching) = (Arc::new(AtomicBool::new(false)), local.join("at-watching.txt"));
    let written_in = Arc::clone(&written);
    events.update = Arc::new(move |status: &crate::mirror::MirrorStatus| {
        if status.state == "watching" && !written_in.swap(true, SeqCst) {
            std::fs::write(&at_watching, b"made as it said watching").unwrap();
        }
        record(status);
    });
    let id = crate::mirror::start(events, "s1".into(), handle, Arc::clone(&map), mirror_spec(&local, &remote), None).await.expect("mirror starts");
    assert!(within(WATCHER_WAIT, || written.load(SeqCst)).await, "never watching: {:?}", seen.lock().unwrap().logs);
    let arrived = remote_becomes(&sftp, &format!("{remote}/at-watching.txt"), Some(&b"made as it said watching"[..]), WATCHER_WAIT).await;
    assert!(arrived, "a file made as the mirror said watching was missed: {:?}", seen.lock().unwrap().logs);
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// F-047: a soft delete keeps the file's relative path in the trash, and a
/// folder removed in one go lands in one place.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_trash_keeps_the_relative_path() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-trash").await;
    let local = local_dir("trash");
    std::fs::create_dir_all(local.join("sub/deep")).unwrap();
    std::fs::write(local.join("sub/deep/file.txt"), b"file").unwrap();
    std::fs::write(local.join("sub/deep/keep.txt"), b"keep").unwrap();
    std::fs::create_dir_all(local.join("gone/inner")).unwrap();
    for f in ["gone/a.txt", "gone/b.txt", "gone/inner/c.txt"] {
        std::fs::write(local.join(f), f.as_bytes()).unwrap();
    }
    let (map, id, seen) = running_mirror(mirror_spec(&local, &remote)).await;
    let logs = || seen.lock().unwrap().logs.clone();

    std::fs::remove_file(local.join("sub/deep/file.txt")).unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/sub/deep/file.txt"), None, WATCHER_WAIT).await, "the mirror logged: {:?}", logs());
    let trash = format!("{remote}/.solanum-trash");
    let kept = remote_files(&sftp, &trash).await;
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(kept[0].ends_with("/sub/deep/file.txt"), "the relative path is kept: {kept:?}");

    std::fs::remove_dir_all(local.join("gone")).unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/gone/a.txt"), None, WATCHER_WAIT).await, "the mirror logged: {:?}", logs());
    tokio::time::sleep(Duration::from_secs(2)).await;
    let kept: Vec<String> = remote_files(&sftp, &trash).await.into_iter().filter(|p| !p.ends_with("/sub/deep/file.txt")).collect();
    let stamps: std::collections::BTreeSet<&str> = kept.iter().map(|p| p.split('/').next().unwrap()).collect();
    assert_eq!(stamps.len(), 1, "one removal, one trash folder: {kept:?}");
    let stamp = stamps.iter().next().unwrap();
    assert_eq!(kept, vec![format!("{stamp}/gone/a.txt"), format!("{stamp}/gone/b.txt"), format!("{stamp}/gone/inner/c.txt")]);
    assert_eq!(sftp.read(format!("{remote}/sub/deep/keep.txt")).await.unwrap(), b"keep");

    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// F-047: a download that fails half way (here: a server link to a folder,
/// listed as a file, whose read fails) leaves no temporary file behind.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_failed_download_leaves_no_temporary_file() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-faildown").await;
    sftp.create_dir(format!("{remote}/realdir")).await.unwrap();
    put(&sftp, &format!("{remote}/realdir/f.txt"), b"f").await;
    sftp.symlink(format!("{remote}/realdir"), format!("{remote}/dirlink")).await.unwrap();
    // A hostile server's link to an endless device must not fill the disk.
    sftp.symlink("/dev/zero", format!("{remote}/zero")).await.unwrap();
    let local = local_dir("faildown");

    let (map, id, seen) = running_mirror(mirror_spec(&local, &remote)).await;
    for name in ["dirlink", "zero"] {
        assert!(
            seen.lock().unwrap().logs.iter().any(|(event, path, message)| event == "download-fail"
                && path.as_deref() == Some(name)
                && message.as_deref().is_some_and(|m| m.contains("not a regular file"))),
            "{name}: {:?}",
            seen.lock().unwrap().logs
        );
    }
    assert_eq!(local_files(&local), vec!["realdir/f.txt"], "nothing but the real file");
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// F-008 and N-018: a link inside the mirrored folder is never written
/// through by a download nor read through by the watcher.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_never_goes_through_a_local_link() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-locallink").await;
    sftp.create_dir(format!("{remote}/linkdir")).await.unwrap();
    put(&sftp, &format!("{remote}/linkdir/planted.txt"), b"from the server").await;
    let outside = local_dir("locallink-outside");
    let local = local_dir("locallink");
    std::os::unix::fs::symlink(&outside, local.join("linkdir")).unwrap();

    let (map, id, _seen) = running_mirror(mirror_spec(&local, &remote)).await;
    assert!(!outside.join("planted.txt").exists(), "a download does not land outside the mirrored folder");

    std::fs::write(outside.join("secret.txt"), b"not for the server").unwrap();
    std::fs::write(local.join("ok.txt"), b"ok").unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/ok.txt"), Some(b"ok"), WATCHER_WAIT).await, "the watcher runs");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(remote_content(&sftp, &format!("{remote}/linkdir/secret.txt")).await, None, "nothing behind the link is uploaded");

    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
    let _ = std::fs::remove_dir_all(&outside);
}

/// F-008: many local deletions at once are held, not propagated.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_pauses_on_a_mass_delete() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-massdel").await;
    let local = local_dir("massdel");
    std::fs::write(local.join("keep.txt"), b"keep").unwrap();
    std::fs::write(local.join("extra.txt"), b"extra").unwrap();
    for i in 0..60 {
        std::fs::write(local.join(format!("f{i:02}.txt")), format!("{i}")).unwrap();
    }
    let (map, id, seen) = running_mirror(mirror_spec(&local, &remote)).await;
    assert_eq!(remote_files(&sftp, &remote).await.len(), 62);

    for i in 0..60 {
        std::fs::remove_file(local.join(format!("f{i:02}.txt"))).unwrap();
    }
    let held = || seen.lock().unwrap().last.as_ref().map(|s| (s.state.clone(), s.held_deletes));
    assert!(within(WATCHER_WAIT, || held() == Some(("paused".into(), 60))).await, "paused with 60 held: {:?}", held());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let left: Vec<String> = remote_files(&sftp, &remote).await.into_iter().filter(|p| !p.starts_with(".solanum-trash")).collect();
    assert_eq!(left.len(), 62, "nothing is deleted on the server yet");

    // Uploads go on while deletions are held; more deletions join the held ones.
    std::fs::write(local.join("new.txt"), b"new").unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/new.txt"), Some(b"new"), WATCHER_WAIT).await);
    std::fs::remove_file(local.join("extra.txt")).unwrap();
    assert!(within(WATCHER_WAIT, || held() == Some(("paused".into(), 61))).await, "61 held: {:?}", held());
    // A held path that exists again is not deleted by Resume.
    std::fs::write(local.join("f00.txt"), b"back").unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/f00.txt"), Some(b"back"), WATCHER_WAIT).await);

    crate::mirror::resume(&map, &id).await.unwrap();
    let mut applied = false;
    for _ in 0..WATCHER_WAIT * 10 {
        let left: Vec<String> = remote_files(&sftp, &remote).await.into_iter().filter(|p| !p.starts_with(".solanum-trash")).collect();
        if left == ["f00.txt", "keep.txt", "new.txt"] {
            applied = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(applied, "Resume applies the held deletions, except the path that came back");
    assert_eq!(sftp.read(format!("{remote}/f00.txt")).await.unwrap(), b"back");
    assert_eq!(remote_files(&sftp, &format!("{remote}/.solanum-trash")).await.len(), 60, "into the trash");
    assert_eq!(held(), Some(("watching".into(), 0)));
    assert!(crate::mirror::resume(&map, &id).await.is_err(), "nothing to resume any more");

    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// F-008: a local folder that disappears (unmounted, renamed, deleted) does
/// not empty the server folder.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_pauses_when_the_local_folder_goes() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-rootgone").await;
    let local = local_dir("rootgone");
    for f in ["a.txt", "b.txt", "c.txt"] {
        std::fs::write(local.join(f), f).unwrap();
    }
    let (map, id, seen) = running_mirror(mirror_spec(&local, &remote)).await;
    std::fs::remove_dir_all(&local).unwrap();
    let paused = || seen.lock().unwrap().last.as_ref().is_some_and(|s| s.state == "paused" && s.pause_reason.as_deref().is_some_and(|r| r.contains("gone")));
    assert!(within(WATCHER_WAIT, paused).await, "{:?}", seen.lock().unwrap().last);
    // Resume is refused while the folder is still missing.
    crate::mirror::resume(&map, &id).await.unwrap();
    assert!(within(WATCHER_WAIT, || seen.lock().unwrap().logs.iter().any(|(event, _, _)| event == "resume-refused")).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let left: Vec<String> = remote_files(&sftp, &remote).await.into_iter().filter(|p| !p.starts_with(".solanum-trash")).collect();
    assert_eq!(left, vec!["a.txt", "b.txt", "c.txt"], "the server keeps everything");
    crate::mirror::stop(&map, &id).await.unwrap();
    assert!(
        seen.lock().unwrap().logs.iter().any(|(event, _, _)| event == "held-discarded"),
        "Stop says the held deletions were not applied"
    );
}

/// A TCP relay to a fixture that can freeze the link: the connection stays
/// open but no byte gets through, which is what a dead network path looks
/// like to both ends.
struct FreezableLink {
    port: u16,
    frozen: Arc<std::sync::atomic::AtomicBool>,
}

async fn freezable_link_to(target: u16) -> FreezableLink {
    use std::sync::atomic::{AtomicBool, Ordering};
    async fn pump(
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        frozen: Arc<AtomicBool>,
    ) {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match from.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            while frozen.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if to.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let frozen = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&frozen);
    tokio::spawn(async move {
        let (inbound, _) = listener.accept().await.unwrap();
        let outbound = tokio::net::TcpStream::connect(("127.0.0.1", target)).await.unwrap();
        let (in_r, in_w) = inbound.into_split();
        let (out_r, out_w) = outbound.into_split();
        tokio::spawn(pump(in_r, out_w, Arc::clone(&f)));
        tokio::spawn(pump(out_r, in_w, f));
    });
    FreezableLink { port, frozen }
}

/// F-009: Stop returns promptly while the mirror waits on a dead link (every
/// SFTP request there waits for russh-sftp's 10 s timeout).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_stop_returns_on_a_frozen_link() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-frozen").await;
    let local = local_dir("frozen");
    std::fs::write(local.join("first.txt"), b"first").unwrap();

    let link = freezable_link_to(MODERN).await;
    let (handle, _) = connect_config(link.port, false, build_ssh_client_config(&AlgorithmPolicy::default())).await;
    let mut handle = handle;
    assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
    let map: crate::mirror::MirrorMap = Arc::default();
    let (events, seen) = mirror_recorder();
    let id = crate::mirror::start(events, "s1".into(), Arc::new(crate::ssh_connect::Conn::new(handle)), Arc::clone(&map), mirror_spec(&local, &remote), None)
        .await
        .unwrap();
    assert!(within(WATCHER_WAIT, || seen.lock().unwrap().states.iter().any(|s| s == "watching")).await);

    link.frozen.store(true, std::sync::atomic::Ordering::SeqCst);
    for i in 0..3 {
        std::fs::write(local.join(format!("queued{i}.txt")), b"queued").unwrap();
    }
    // Debounce (0.5 s), then the worker is inside its first event.
    let busy = || seen.lock().unwrap().last.as_ref().is_some_and(|s| s.queue_depth > 0);
    assert!(within(WATCHER_WAIT, busy).await, "the worker is working on the queued events");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let started = std::time::Instant::now();
    let stopped = tokio::time::timeout(Duration::from_secs(90), crate::mirror::stop(&map, &id)).await;
    let took = started.elapsed();
    assert!(stopped.is_ok(), "stop returns");
    assert!(took < Duration::from_secs(6), "stop took {took:?}");

    // The link comes back: the upload that was under way sees the stop and
    // cleans up after itself; the queued ones never start.
    link.frozen.store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let names = listing(&sftp, &remote).await;
    assert!(!names.iter().any(|n| n.contains(".solanum-part") || n.contains(".solanum-old")), "{names:?}");
    assert!(!names.iter().any(|n| n == "queued1.txt" || n == "queued2.txt"), "{names:?}");
    let _ = std::fs::remove_dir_all(&local);
}

/// Review of batch 8: a stop during the initial sync leaves the server file
/// whole: the upload under way removes its part file, nothing is aborted
/// between the renames of a replace.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_stop_during_the_initial_sync_leaves_the_server_file_whole() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-stop-sync").await;
    put(&sftp, &format!("{remote}/big.bin"), b"old version").await;
    let local = local_dir("stop-sync");
    let big = std::fs::File::create(local.join("big.bin")).unwrap();
    big.set_len(300 * 1024 * 1024).unwrap();
    drop(big);

    let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in(MODERN, false).await));
    let map: crate::mirror::MirrorMap = Arc::default();
    let (events, seen) = mirror_recorder();
    let id = crate::mirror::start(events, "s1".into(), handle, Arc::clone(&map), mirror_spec(&local, &remote), None).await.unwrap();
    assert!(within(WATCHER_WAIT, || seen.lock().unwrap().states.iter().any(|s| s == "initial-sync")).await);
    let started = std::time::Instant::now();
    crate::mirror::stop(&map, &id).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(6), "stop took {:?}", started.elapsed());

    tokio::time::sleep(Duration::from_secs(3)).await;
    let names: Vec<String> = listing(&sftp, &remote).await.into_iter().filter(|n| n != ".solanum-trash").collect();
    assert_eq!(names, vec!["big.bin"], "no part or aside file left");
    let size = sftp.metadata(format!("{remote}/big.bin")).await.unwrap().size;
    assert!(
        size == Some(11) || size == Some(300 * 1024 * 1024),
        "the server file is the old one or the whole new one, never part of it: {size:?}"
    );
    let _ = std::fs::remove_dir_all(&local);
}

/// The key exchange against a real server offering what the switch offers:
/// ECDH, whatever the legacy setting says.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_ecdh_wins_over_sha1_key_exchange() {
    use crate::ssh_test_server::TestClient;
    for legacy in [true, false] {
        let (handler, _) = TestClient::new();
        let negotiated = Arc::clone(&handler.negotiated_kex);
        let config = build_ssh_client_config(&AlgorithmPolicy { legacy, ..AlgorithmPolicy::default() });
        let _handle = client::connect(Arc::new(config), ("127.0.0.1", ECDH_AND_SHA1_KEX), handler).await.expect("handshake");
        assert_eq!(negotiated.lock().unwrap().as_deref(), Some("ecdh-sha2-nistp256"), "legacy setting {legacy}");
    }
}

/// Reads a shell until `text` appears, and says whether it did.
async fn shell_prints(shell: &mut russh::Channel<client::Msg>, text: &str) -> bool {
    let wait = async {
        let mut output = Vec::new();
        while let Some(message) = shell.wait().await {
            if let ChannelMsg::Data { data } = message {
                output.extend_from_slice(&data);
                if String::from_utf8_lossy(&output).contains(text) {
                    return true;
                }
            }
        }
        false
    };
    tokio::time::timeout(Duration::from_secs(10), wait).await.unwrap_or(false)
}

/// Real OpenSSH refusing a second session (`MaxSessions 1`), the same refusal
/// the switch gives: the feature is off for this connection, nothing asks
/// again, and the shell and the connection carry on.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_host_with_one_session_keeps_its_terminal() {
    use crate::ssh_connect::{open_terminal_channel, probe_alive, ChannelGate, TerminalOnly};
    let handle = crate::ssh_connect::Conn::new(logged_in(ONE_SESSION, false).await);
    let gate = ChannelGate::default();
    let mut shell = open_terminal_channel(&handle, &gate).await.unwrap();
    shell.request_pty(false, "xterm-256color", 80, 24, 0, 0, &[]).await.unwrap();
    shell.request_shell(true).await.unwrap();

    let refused = crate::info_script_on(&handle, &gate, crate::monitor::BUILTIN_PROBE, 10).await;
    assert_eq!(refused.err().as_deref(), Some(TerminalOnly::RefusedChannel.refusal()));
    assert_eq!(gate.limit(), Some(TerminalOnly::RefusedChannel));
    assert!(crate::open_sftp_on(&handle, &gate).await.is_err());

    assert!(probe_alive(&handle, Duration::from_secs(5)).await);
    assert!(!handle.is_closed());
    shell.data(&b"echo alive-$((40+2))\n"[..]).await.unwrap();
    assert!(shell_prints(&mut shell, "alive-42").await, "the shell still answers");
}

/// N-028: what OpenSSH does when a shell exits. It closes that channel and
/// keeps the connection, which is why Solanum closes the connection itself
/// once the session's last terminal has ended.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_shell_that_exits_ends_its_terminal_and_leaves_the_connection() {
    use crate::terminal_io::{pump, Ended, SshTerminal};
    let handle = crate::ssh_connect::Conn::new(logged_in(MODERN, false).await);
    let shell = crate::ssh_connect::open_session_channel(&handle).await.unwrap();
    shell.request_pty(false, "xterm-256color", 80, 24, 0, 0, &[]).await.unwrap();
    shell.request_shell(true).await.unwrap();
    let (keys, input) = tokio::sync::mpsc::channel(32);
    let (_sizes, sizes) = tokio::sync::watch::channel(crate::ssh_manager::PtySize { cols: 80, rows: 24 });
    let running = tokio::spawn(pump(SshTerminal::new(shell), input, sizes, None, |_: &[u8]| {}));
    keys.send(crate::ssh_manager::TerminalCommand::Data(b"exit\n".to_vec())).await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(10), running).await.expect("the shell did not end").unwrap();
    assert_eq!(ended, Ended::ByPeer, "the server closed the shell's channel");
    assert!(!handle.is_closed(), "OpenSSH keeps the connection: closing it is the client's job");
    assert!(crate::ssh_connect::probe_alive(&handle, Duration::from_secs(5)).await);
}

/// A normal host changes nothing: the terminal and every feature beside it
/// run at once, and the connection is not marked.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_normal_host_keeps_every_feature() {
    use crate::ssh_connect::{open_terminal_channel, ChannelGate};
    let handle = crate::ssh_connect::Conn::new(logged_in(MODERN, false).await);
    let gate = ChannelGate::default();
    let mut shell = open_terminal_channel(&handle, &gate).await.unwrap();
    shell.request_pty(false, "xterm-256color", 80, 24, 0, 0, &[]).await.unwrap();
    shell.request_shell(true).await.unwrap();

    let live = crate::info_script_on(&handle, &gate, crate::monitor::BUILTIN_PROBE, 20).await.expect("live info");
    assert!(!live.data.is_empty());
    let docker = crate::docker::run_capture_on(&handle, &gate, "echo docker-ok", 20, crate::docker::Keep::Head).await.expect("Docker helper");
    assert!(docker.text.contains("docker-ok"));
    let sftp = crate::open_sftp_on(&handle, &gate).await.expect("SFTP browser");
    assert!(sftp.canonicalize(".").await.is_ok());
    assert_eq!(gate.limit(), None);

    shell.data(&b"echo alive-$((40+2))\n"[..]).await.unwrap();
    assert!(shell_prints(&mut shell, "alive-42").await);
}

/// BACKLOG 31: a file changed, created, renamed or deleted here while the
/// first sync runs reaches the server once the mirror watches, with soft
/// delete on and off. The versions replaced were the user's own: no copy.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_catches_up_with_its_first_sync() {
    let (_handle, sftp) = sftp_session().await;
    for soft_delete in [true, false] {
        let remote = fresh_dir(&sftp, "mirror-catch-up").await;
        let local = local_dir("catch-up");
        std::fs::create_dir_all(local.join("dir/sub")).unwrap();
        for file in ["same.txt", "gone.txt", "old-name.txt", "dir/sub/x.txt"] {
            std::fs::write(local.join(file), file).unwrap();
            sftp.create_dir(format!("{remote}/dir")).await.ok();
            sftp.create_dir(format!("{remote}/dir/sub")).await.ok();
            put(&sftp, &format!("{remote}/{file}"), file.as_bytes()).await;
        }
        std::fs::write(local.join("sent.txt"), b"first").unwrap();
        std::fs::write(local.join("waiting.txt"), b"first").unwrap();
        let mut spec = mirror_spec(&local, &remote);
        spec.soft_delete = soft_delete;
        let l = local.clone();
        let (map, id, seen) = hooked_mirror(MODERN, spec, move |event, path| match (event, path) {
            ("scan-done", _) => {
                std::fs::write(l.join("same.txt"), b"edited").unwrap();
                std::fs::write(l.join("waiting.txt"), b"edited before its turn").unwrap();
                std::fs::write(l.join("new.txt"), b"new").unwrap();
                std::fs::remove_file(l.join("gone.txt")).unwrap();
                std::fs::rename(l.join("old-name.txt"), l.join("new-name.txt")).unwrap();
                std::fs::rename(l.join("dir"), l.join("moved")).unwrap();
            }
            ("upload", Some("sent.txt")) if std::fs::read(l.join("sent.txt")).unwrap() == b"first" => {
                std::fs::write(l.join("sent.txt"), b"edited after it went up").unwrap();
            }
            _ => {}
        })
        .await;
        assert!(
            remote_becomes(&sftp, &format!("{remote}/gone.txt"), None, WATCHER_WAIT).await,
            "the deletion arrives: {:?}",
            seen.lock().unwrap().logs
        );
        let done = ["moved/sub/x.txt", "new-name.txt", "new.txt", "same.txt", "sent.txt", "waiting.txt"];
        for _ in 0..100 {
            if mirrored(&sftp, &remote).await == done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(mirrored(&sftp, &remote).await, done, "{:?}", seen.lock().unwrap().logs);
        for file in done {
            assert_eq!(remote_content(&sftp, &format!("{remote}/{file}")).await, Some(std::fs::read(local.join(file)).unwrap()), "{file}");
        }
        assert_eq!(logged_paths(&seen, "upload").iter().filter(|p| *p == "waiting.txt").count(), 1, "sent once, as it was by then");
        assert!(logged_paths(&seen, "upload-fail").is_empty(), "{:?}", seen.lock().unwrap().logs);
        let kept: &[&str] = if soft_delete { &["dir/sub/x.txt", "gone.txt", "old-name.txt"] } else { &[] };
        assert_eq!(trashed(&sftp, &remote).await, kept, "deleted files only");
        crate::mirror::stop(&map, &id).await.unwrap();
        let _ = std::fs::remove_dir_all(&local);
    }
}

/// BACKLOG 31: a first sync nobody disturbs has nothing to catch up with.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_an_undisturbed_first_sync_is_not_done_twice() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-undisturbed").await;
    let local = local_dir("undisturbed");
    for i in 0..20 {
        std::fs::write(local.join(format!("up{i}.txt")), format!("{i}")).unwrap();
        put(&sftp, &format!("{remote}/down{i}.txt"), format!("{i}").as_bytes()).await;
    }
    let mut spec = mirror_spec(&local, &remote);
    spec.conflict_resolution = "remote".into();
    std::fs::write(local.join("both.txt"), b"mine").unwrap();
    put(&sftp, &format!("{remote}/both.txt"), b"the server's").await;
    let (map, id, seen) = running_mirror(spec).await;
    let (_, compared) = logged(&seen, "compared").unwrap();
    assert!(compared.contains("0 files changed, 0 new, 0 deleted, 0 left alone"), "{compared}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (uploaded, downloaded, deleted) =
        seen.lock().unwrap().last.as_ref().map(|s| (s.uploaded, s.downloaded, s.deleted)).unwrap();
    // The watcher was armed after the last download: it reports none of them.
    assert_eq!((downloaded, deleted), (21, 0));
    assert_eq!(uploaded, 20, "{:?}", seen.lock().unwrap().logs);
    assert_eq!(trashed(&sftp, &remote).await, Vec::<String>::new());
    assert_eq!(std::fs::read(local.join("both.txt")).unwrap(), b"the server's");
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// BACKLOG 31: what the first sync left alone (a server file it could not
/// check, a name taken on the server meanwhile) is not touched by a change
/// made during it. The user's next save while it watches replaces it, and
/// then the version the user never had goes to the trash, once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_leaves_alone_what_its_first_sync_did() {
    let (_handle, sftp) = sftp_session().await;
    let sftp = Arc::new(sftp);
    for soft_delete in [true, false] {
        let _ = sftp.set_metadata("/tmp/solanum-live-mirror-left-alone/locked", crate::mode_change(0o755)).await;
        let remote = fresh_dir(&sftp, "mirror-left-alone").await;
        let locked = format!("{remote}/locked");
        sftp.create_dir(&locked).await.unwrap();
        put(&sftp, &format!("{locked}/x.txt"), b"never checked").await;
        sftp.set_metadata(&locked, crate::mode_change(0o000)).await.unwrap();
        let local = local_dir("left-alone");
        std::fs::create_dir_all(local.join("locked")).unwrap();
        std::fs::write(local.join("locked/x.txt"), b"mine").unwrap();
        std::fs::write(local.join("locked/y.txt"), b"mine").unwrap();
        std::fs::write(local.join("taken.txt"), b"mine").unwrap();

        let mut spec = mirror_spec(&local, &remote);
        spec.soft_delete = soft_delete;
        let (l, r, s) = (local.clone(), remote.clone(), Arc::clone(&sftp));
        let (map, id, seen) = hooked_mirror(MODERN, spec, move |event, _| {
            if event == "scan-done" {
                now(async {
                    s.set_metadata(format!("{r}/locked"), crate::mode_change(0o755)).await.unwrap();
                    put(&s, &format!("{r}/taken.txt"), b"somebody else's").await;
                });
                std::fs::write(l.join("locked/x.txt"), b"saved meanwhile").unwrap();
                std::fs::remove_file(l.join("locked/y.txt")).unwrap();
                std::fs::write(l.join("taken.txt"), b"saved meanwhile").unwrap();
            }
        })
        .await;
        assert!(within(WATCHER_WAIT, || logged(&seen, "compared").is_some()).await, "{:?}", seen.lock().unwrap().logs);
        tokio::time::sleep(Duration::from_secs(4)).await;
        let logs = || seen.lock().unwrap().logs.clone();
        assert_eq!(remote_content(&sftp, &format!("{locked}/x.txt")).await.as_deref(), Some(&b"never checked"[..]), "{:?}", logs());
        assert_eq!(remote_content(&sftp, &format!("{remote}/taken.txt")).await.as_deref(), Some(&b"somebody else's"[..]), "{:?}", logs());
        assert_eq!(trashed(&sftp, &remote).await, Vec::<String>::new());

        for save in ["another save", "and another"] {
            for file in ["locked/x.txt", "taken.txt"] {
                std::fs::write(local.join(file), save).unwrap();
                assert!(remote_becomes(&sftp, &format!("{remote}/{file}"), Some(save.as_bytes()), WATCHER_WAIT).await, "{file}: {:?}", logs());
            }
        }
        let kept: &[&str] = if soft_delete { &["locked/x.txt", "taken.txt"] } else { &[] };
        assert_eq!(trashed(&sftp, &remote).await, kept, "the first save alone keeps a copy: {:?}", logs());
        crate::mirror::stop(&map, &id).await.unwrap();
        let _ = std::fs::remove_dir_all(&local);
    }
}

/// BACKLOG 31, the data loss: a file saved here after the first sync decided
/// to download over it is not replaced. "Server wins": both versions stay, and
/// the next save keeps the server's in the trash. "Newer wins": the save is
/// the newer one now, and goes up the same way. One deleted here meanwhile
/// does not come back, and stays on the server.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_never_downloads_over_a_save() {
    let (_handle, sftp) = sftp_session().await;
    for mode in ["remote", "newer"] {
        let remote = fresh_dir(&sftp, "mirror-over-a-save").await;
        let local = local_dir("over-a-save");
        for file in ["saved.txt", "deleted.txt", "plain.txt"] {
            std::fs::write(local.join(file), b"from 2001").unwrap();
            filetime::set_file_mtime(local.join(file), filetime::FileTime::from_unix_time(1_000_000_000, 0)).unwrap();
            put(&sftp, &format!("{remote}/{file}"), b"the server's version").await;
        }
        let mut spec = mirror_spec(&local, &remote);
        spec.conflict_resolution = mode.into();
        let l = local.clone();
        let (map, id, seen) = hooked_mirror(MODERN, spec, move |event, _| {
            if event == "scan-done" {
                std::fs::write(l.join("saved.txt"), b"an hour of work").unwrap();
                std::fs::remove_file(l.join("deleted.txt")).unwrap();
            }
        })
        .await;
        assert!(within(WATCHER_WAIT, || logged(&seen, "compared").is_some()).await, "{:?}", seen.lock().unwrap().logs);
        let logs = || seen.lock().unwrap().logs.clone();
        assert_eq!(std::fs::read(local.join("saved.txt")).unwrap(), b"an hour of work");
        assert_eq!(std::fs::read(local.join("plain.txt")).unwrap(), b"the server's version", "one nobody touched is replaced");
        let saved = format!("{remote}/saved.txt");
        if mode == "remote" {
            tokio::time::sleep(Duration::from_secs(4)).await;
            assert_eq!(remote_content(&sftp, &saved).await.as_deref(), Some(&b"the server's version"[..]), "{:?}", logs());
            assert_eq!(logged_paths(&seen, "conflict"), vec!["deleted.txt", "saved.txt", "saved.txt"], "named again at the end");
            std::fs::write(local.join("saved.txt"), b"an hour of work, again").unwrap();
        }
        let mine = std::fs::read(local.join("saved.txt")).unwrap();
        assert!(remote_becomes(&sftp, &saved, Some(&mine), WATCHER_WAIT).await, "{mode}: {:?}", logs());
        // Twice if the debouncer reports one save twice: when it wakes for the
        // first of a write's events before the last one has settled.
        let only_the_save = |uploads: Vec<String>| !uploads.is_empty() && uploads.iter().all(|path| path == "saved.txt");
        assert!(within(WATCHER_WAIT, || only_the_save(logged_paths(&seen, "upload"))).await, "{mode}: {:?}", logs());
        assert_eq!(trashed(&sftp, &remote).await, vec!["saved.txt"], "{mode}: {:?}", logs());
        assert!(!local.join("deleted.txt").exists());
        assert_eq!(remote_content(&sftp, &format!("{remote}/deleted.txt")).await.as_deref(), Some(&b"the server's version"[..]));
        assert_eq!(local_files(&local), vec!["plain.txt", "saved.txt"], "no part file left");
        crate::mirror::stop(&map, &id).await.unwrap();
        let _ = std::fs::remove_dir_all(&local);
    }
}

/// BACKLOG 31: a file edited right after the first sync downloaded it goes
/// up; one that is gone by the comparison stays on the server, and the log says
/// so. Also when the watcher reports that deletion after it (review round 1),
/// or the one of its folder.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_a_download_that_is_gone_at_once_stays_on_the_server() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-came-and-went").await;
    sftp.create_dir(format!("{remote}/sub")).await.unwrap();
    for file in ["edited.txt", "quarantined.txt", "late.txt", "sub/only.txt"] {
        put(&sftp, &format!("{remote}/{file}"), b"the only copy").await;
    }
    let local = local_dir("came-and-went");
    let l = local.clone();
    let (map, id, seen) = hooked_mirror(MODERN, mirror_spec(&local, &remote), move |event, path| match (event, path) {
        ("download", Some("edited.txt")) => std::fs::write(l.join("edited.txt"), b"edited").unwrap(),
        ("download", Some("quarantined.txt")) => std::fs::remove_file(l.join("quarantined.txt")).unwrap(),
        // The watcher is armed: it sees these.
        ("state:watching", _) => {
            std::fs::remove_file(l.join("late.txt")).unwrap();
            std::fs::remove_dir_all(l.join("sub")).unwrap();
        }
        _ => {}
    })
    .await;
    assert!(remote_becomes(&sftp, &format!("{remote}/edited.txt"), Some(b"edited"), WATCHER_WAIT).await, "{:?}", seen.lock().unwrap().logs);
    tokio::time::sleep(Duration::from_secs(4)).await;
    let logs = || seen.lock().unwrap().logs.clone();
    assert_eq!(mirrored(&sftp, &remote).await, vec!["edited.txt", "late.txt", "quarantined.txt", "sub/only.txt"], "{:?}", logs());
    assert_eq!(logged_paths(&seen, "kept"), vec!["late.txt", "quarantined.txt", "sub", "sub/only.txt"]);
    assert_eq!(trashed(&sftp, &remote).await, Vec::<String>::new());
    // Once it was here again, deleting it is a deletion like any other.
    std::fs::write(local.join("late.txt"), b"back").unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/late.txt"), Some(b"back"), WATCHER_WAIT).await, "{:?}", logs());
    std::fs::remove_file(local.join("late.txt")).unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/late.txt"), None, WATCHER_WAIT).await, "{:?}", logs());
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// BACKLOG 31: a folder that became a link during the first sync is not a
/// deletion of what was in it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_a_folder_that_became_a_link_deletes_nothing() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-became-a-link").await;
    let local = local_dir("became-a-link");
    std::fs::create_dir_all(local.join("dir")).unwrap();
    std::fs::write(local.join("dir/x.txt"), b"x").unwrap();
    let l = local.clone();
    let (map, id, seen) = hooked_mirror(MODERN, mirror_spec(&local, &remote), move |event, path| {
        if (event, path) == ("upload", Some("dir/x.txt")) {
            std::fs::remove_dir_all(l.join("dir")).unwrap();
            std::os::unix::fs::symlink("/nowhere/at/all", l.join("dir")).unwrap();
        }
    })
    .await;
    assert!(within(WATCHER_WAIT, || logged(&seen, "compared").is_some()).await, "{:?}", seen.lock().unwrap().logs);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(mirrored(&sftp, &remote).await, vec!["dir/x.txt"], "{:?}", seen.lock().unwrap().logs);
    assert_eq!(logged_paths(&seen, "kept"), vec!["dir/x.txt"], "and the log says so");
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// Review round 1: a folder swapped for a link once it was walked (by the
/// scan, then by the comparison at the end) sends nothing through the link.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_sends_nothing_through_a_folder_swapped_for_a_link() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-swapped").await;
    let (local, outside) = (local_dir("swapped"), local_dir("swapped-outside"));
    for folder in ["first", "second"] {
        std::fs::create_dir_all(local.join(folder)).unwrap();
        std::fs::create_dir_all(outside.join(folder)).unwrap();
        std::fs::write(outside.join(folder).join("x.txt"), b"a secret").unwrap();
    }
    std::fs::write(local.join("first/x.txt"), b"x").unwrap();
    std::fs::write(local.join("plain.txt"), b"plain").unwrap();
    let (l, o) = (local.clone(), outside.clone());
    let swap = move |folder: &str| {
        std::fs::remove_dir_all(l.join(folder)).unwrap();
        std::os::unix::fs::symlink(o.join(folder), l.join(folder)).unwrap();
    };
    let l = local.clone();
    let (map, id, seen) = hooked_mirror(MODERN, mirror_spec(&local, &remote), move |event, _| match event {
        "scan-done" => {
            swap("first");
            std::fs::write(l.join("second/x.txt"), b"new").unwrap();
        }
        "compared" => swap("second"),
        _ => {}
    })
    .await;
    assert!(within(WATCHER_WAIT, || logged_paths(&seen, "upload-fail").len() == 2).await, "{:?}", seen.lock().unwrap().logs);
    tokio::time::sleep(Duration::from_secs(4)).await;
    let logs = seen.lock().unwrap().logs.clone();
    assert_eq!(logged_paths(&seen, "upload-fail"), vec!["first/x.txt", "second/x.txt"], "{logs:?}");
    assert_eq!(mirrored(&sftp, &remote).await, vec!["plain.txt"], "{logs:?}");
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
    let _ = std::fs::remove_dir_all(&outside);
}

/// Review round 2: a file to send is checked when it is opened, however long the
/// server's answers take until then: a folder swapped for a link meanwhile, by
/// another user of a shared folder, sends nothing of what is behind the link.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_a_folder_swapped_while_the_server_answers_sends_nothing() {
    use std::sync::atomic::Ordering::SeqCst;
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-swapped-late").await;
    let (local, outside) = (local_dir("swapped-late"), local_dir("swapped-late-outside"));
    std::fs::create_dir_all(local.join("dir")).unwrap();
    std::fs::write(local.join("dir/x.txt"), b"mine").unwrap();
    std::fs::write(outside.join("x.txt"), b"a secret").unwrap();
    let link = freezable_link_to(MODERN).await;
    let frozen = Arc::clone(&link.frozen);
    let (map, id, seen) = hooked_mirror(link.port, mirror_spec(&local, &remote), move |event, _| {
        if event == "scan-done" {
            frozen.store(true, SeqCst);
        }
    })
    .await;
    assert!(within(WATCHER_WAIT, || seen.lock().unwrap().states.iter().any(|s| s == "initial-sync")).await);
    // Its first question to the server waits for an answer.
    tokio::time::sleep(Duration::from_secs(1)).await;
    std::fs::rename(local.join("dir"), outside.join("moved")).unwrap();
    std::os::unix::fs::symlink(&outside, local.join("dir")).unwrap();
    link.frozen.store(false, SeqCst);
    assert!(within(WATCHER_WAIT, || logged(&seen, "compared").is_some()).await, "{:?}", seen.lock().unwrap().logs);
    let logs = seen.lock().unwrap().logs.clone();
    assert_eq!(mirrored(&sftp, &remote).await, Vec::<String>::new(), "{logs:?}");
    assert_eq!(logged_paths(&seen, "upload-fail"), vec!["dir/x.txt"], "{logs:?}");
    assert!(!listing(&sftp, &format!("{remote}/dir")).await.iter().any(|n| n.contains(".solanum-part")));
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
    let _ = std::fs::remove_dir_all(&outside);
}

/// Review rounds 1 and 3: "Remote wins" replaces the files the preview said it
/// would, as they were then, whatever their length and time say. A file saved
/// or put there since, before the start or while it scans, stays, and so does
/// one the preview did not list; the server keeps its version of each, and the
/// next save keeps that one in the trash.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_remote_wins_only_over_what_the_preview_saw() {
    let (handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-since-preview").await;
    let local = local_dir("since-preview");
    let mtime = |file: &str, secs: i64| {
        filetime::set_file_mtime(local.join(file), filetime::FileTime::from_unix_time(secs, 0)).unwrap();
    };
    let theirs = b"the server's version";
    let replaced = ["future.txt", "plain.txt", "same-length.txt"];
    let listed = ["after-preview.txt", "during-scan.txt", "moved-over.txt"];
    let unlisted = ["edited.txt", "new-there.txt"];
    for file in replaced.iter().chain(&listed) {
        std::fs::write(local.join(file), b"mine").unwrap();
        put(&sftp, &format!("{remote}/{file}"), theirs).await;
    }
    std::fs::write(local.join("same-length.txt"), b"THE SERVER'S VERSION").unwrap();
    mtime("same-length.txt", 1_000_000_000);
    mtime("moved-over.txt", 1_000_000_000);
    mtime("future.txt", 4_000_000_000);
    // The same on both sides while it looks.
    for file in unlisted {
        std::fs::write(local.join(file), theirs).unwrap();
        put(&sftp, &format!("{remote}/{file}"), theirs).await;
    }
    let mut spec = mirror_spec(&local, &remote);
    spec.conflict_resolution = "remote".into();
    let (report, preview) = crate::mirror::dry_run(Arc::new(crate::ssh_connect::Conn::new(handle)), spec).await.unwrap();
    assert_eq!((report.entry_count, report.download_modified), (6, 6), "{:?}", report.entries);

    std::fs::write(local.join("after-preview.txt"), b"an hour of work").unwrap();
    std::fs::write(local.join("moving.tmp"), b"MINE").unwrap();
    mtime("moving.tmp", 1_000_000_000);
    std::fs::rename(local.join("moving.tmp"), local.join("moved-over.txt")).unwrap();
    std::fs::write(local.join("edited.txt"), b"edited since").unwrap();
    put(&sftp, &format!("{remote}/new-there.txt"), b"another version there").await;
    let l = local.clone();
    let (map, id, seen) = hooked_mirror_after(MODERN, preview.spec, Some(preview.seen), move |event, _| {
        if event == "scan-start" {
            std::fs::write(l.join("during-scan.txt"), b"another hour").unwrap();
        }
    })
    .await;
    assert!(within(WATCHER_WAIT, || logged(&seen, "compared").is_some()).await, "{:?}", seen.lock().unwrap().logs);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let logs = || seen.lock().unwrap().logs.clone();
    for file in replaced {
        assert_eq!(std::fs::read(local.join(file)).unwrap(), theirs, "{file}: {:?}", logs());
    }
    let kept: [(&str, &[u8], &[u8]); 5] = [
        ("after-preview.txt", b"an hour of work", theirs),
        ("during-scan.txt", b"another hour", theirs),
        ("edited.txt", b"edited since", theirs),
        ("moved-over.txt", b"MINE", theirs),
        ("new-there.txt", theirs, b"another version there"),
    ];
    for (file, here, there) in kept {
        assert_eq!(std::fs::read(local.join(file)).unwrap(), here, "{file}: {:?}", logs());
        assert_eq!(remote_content(&sftp, &format!("{remote}/{file}")).await.as_deref(), Some(there), "{file}: {:?}", logs());
    }
    let left_alone: Vec<&str> = kept.iter().map(|(file, ..)| *file).collect();
    for event in ["scan-skip", "conflict"] {
        assert_eq!(logged_paths(&seen, event), left_alone, "{event}");
    }
    std::fs::write(local.join("during-scan.txt"), b"saved again").unwrap();
    assert!(remote_becomes(&sftp, &format!("{remote}/during-scan.txt"), Some(b"saved again"), WATCHER_WAIT).await, "{:?}", logs());
    assert_eq!(trashed(&sftp, &remote).await, vec!["during-scan.txt"], "{:?}", logs());
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// Review round 1: a version the trash cannot take stays beside the file, and
/// the log says where; a name with a backslash, which would be read as another
/// file's, is left alone on both sides, under its own name in the log.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_keeps_a_version_the_trash_cannot_take() {
    let (_handle, sftp) = sftp_session().await;
    let trash = "/tmp/solanum-live-mirror-no-trash/.solanum-trash";
    let _ = sftp.set_metadata(trash, crate::mode_change(0o755)).await;
    let remote = fresh_dir(&sftp, "mirror-no-trash").await;
    sftp.create_dir(trash).await.expect("the folder fresh_dir makes");
    sftp.set_metadata(trash, crate::mode_change(0o555)).await.unwrap();
    put(&sftp, &format!("{remote}/both.txt"), b"never seen here").await;
    put(&sftp, &format!("{remote}/odd\\name.txt"), b"odd").await;
    let local = local_dir("no-trash");
    std::fs::write(local.join("both.txt"), b"mine").unwrap();
    std::fs::write(local.join("here\\name.txt"), b"odd").unwrap();
    let (map, id, seen) = running_mirror(mirror_spec(&local, &remote)).await;
    let logs = seen.lock().unwrap().logs.clone();
    assert_eq!(remote_content(&sftp, &format!("{remote}/both.txt")).await.as_deref(), Some(&b"mine"[..]), "{logs:?}");
    let names = listing(&sftp, &remote).await;
    let aside: Vec<&String> = names.iter().filter(|n| n.starts_with(".both.txt.") && n.ends_with(".solanum-old")).collect();
    assert_eq!(aside.len(), 1, "{names:?}");
    assert_eq!(remote_content(&sftp, &format!("{remote}/{}", aside[0])).await.as_deref(), Some(&b"never seen here"[..]));
    let (_, message) = logged(&seen, "upload").unwrap();
    assert!(message.contains("the trash cannot take it") && message.contains(aside[0].as_str()), "{message}");
    assert_eq!(logged_paths(&seen, "scan-skip"), vec!["here\\name.txt", "odd\\name.txt"], "{logs:?}");
    assert_eq!(local_files(&local), vec!["both.txt", "here\\name.txt"]);
    assert!(!listing(&sftp, &remote).await.iter().any(|n| n.starts_with("here")));
    crate::mirror::stop(&map, &id).await.unwrap();
    sftp.set_metadata(trash, crate::mode_change(0o755)).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// Review round 1: a folder made as the mirror starts to watch, whose files the
/// watcher misses (it sees the folder, and begins to watch inside only then).
/// The end of the first sync meets it first and sends what is in it, so the
/// server has the folder when its event comes: it is walked all the same.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_a_folder_made_as_it_starts_to_watch_arrives_whole() {
    use std::os::unix::fs::PermissionsExt;
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-made-meanwhile").await;
    let local = local_dir("made-meanwhile");
    std::fs::write(local.join("keep.txt"), b"keep").unwrap();
    let l = local.clone();
    let (map, id, seen) = hooked_mirror(MODERN, mirror_spec(&local, &remote), move |event, path| match (event, path) {
        ("state:watching", _) => {
            // Not readable while the watcher meets it: it cannot watch inside.
            let dir = l.join("new");
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(dir.join("first.txt"), b"first").unwrap();
        }
        ("upload", Some("new/first.txt")) if !l.join("new/second.txt").exists() => {
            std::fs::write(l.join("new/second.txt"), b"second").unwrap();
        }
        _ => {}
    })
    .await;
    let arrived = remote_becomes(&sftp, &format!("{remote}/new/second.txt"), Some(b"second"), WATCHER_WAIT).await;
    assert!(arrived, "{:?}", seen.lock().unwrap().logs);
    assert_eq!(mirrored(&sftp, &remote).await, vec!["keep.txt", "new/first.txt", "new/second.txt"]);
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// BACKLOG 31: deletions made during the first sync meet the same guard, and
/// are counted with the watcher's: 30 and 30 more are held together. A folder
/// emptied meanwhile is held too; one removed, or swapped for a link to another
/// one, ends the mirror, and the server keeps everything and gets nothing.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_deletions_during_the_first_sync_meet_the_guard() {
    let (_handle, sftp) = sftp_session().await;
    for case in ["half and half", "emptied", "removed", "swapped"] {
        let remote = fresh_dir(&sftp, "mirror-first-deletions").await;
        let local = local_dir("first-deletions");
        let files: usize = if case == "half and half" { 60 } else { 5 };
        for i in 0..files {
            std::fs::write(local.join(format!("f{i:02}.txt")), format!("{i}")).unwrap();
        }
        std::fs::write(local.join("keep.txt"), b"keep").unwrap();
        let l = local.clone();
        let remove = move |range: std::ops::Range<usize>| {
            for i in range {
                std::fs::remove_file(l.join(format!("f{i:02}.txt"))).unwrap();
            }
        };
        let (aside, private) = (local.with_extension("aside"), local_dir("first-deletions-private"));
        std::fs::write(private.join("key"), b"a secret").unwrap();
        let (l, a, p) = (local.clone(), aside.clone(), private.clone());
        // After the last upload: nothing is left to fail on.
        let left = std::sync::atomic::AtomicUsize::new(files + 1);
        let (map, id, seen) = hooked_mirror(MODERN, mirror_spec(&local, &remote), move |event, _| {
            let last_upload = event == "upload" && left.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1;
            match (case, event) {
                ("half and half", "upload") if last_upload => remove(0..30),
                ("half and half", "compared") => remove(30..60),
                ("emptied", "upload") if last_upload => {
                    remove(0..5);
                    std::fs::remove_file(l.join("keep.txt")).unwrap();
                }
                ("removed", "upload") if last_upload => std::fs::remove_dir_all(&l).unwrap(),
                ("swapped", "upload") if last_upload => {
                    std::fs::rename(&l, &a).unwrap();
                    std::os::unix::fs::symlink(&p, &l).unwrap();
                }
                _ => {}
            }
        })
        .await;
        let state = || seen.lock().unwrap().last.as_ref().map(|s| (s.state.clone(), s.held_deletes)).unwrap();
        let expected = match case {
            "half and half" => ("paused".to_string(), 60),
            "emptied" => ("paused".to_string(), 6),
            _ => ("error".to_string(), 0),
        };
        assert!(within(WATCHER_WAIT, || state() == expected).await, "{case}: {:?} {:?}", state(), seen.lock().unwrap().logs);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let there = mirrored(&sftp, &remote).await;
        assert!(there.len() == files + 1 && !there.contains(&"key".to_string()), "{case}: nothing is deleted on the server, or sent: {there:?}");
        if state().0 == "paused" {
            crate::mirror::stop(&map, &id).await.unwrap();
            assert!(logged(&seen, "held-discarded").is_some(), "{case}");
        }
        if case == "swapped" {
            std::fs::remove_file(&local).unwrap();
        }
        for dir in [&local, &aside, &private] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// F-009 for the uploads that follow the first sync: Stop returns on a dead
/// link, what was under way cleans up after itself, and a deletion found with
/// them is said not to have been applied.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_stop_returns_while_it_catches_up_on_a_frozen_link() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-frozen-catch-up").await;
    let local = local_dir("frozen-catch-up");
    std::fs::write(local.join("first.txt"), b"first").unwrap();
    std::fs::write(local.join("gone.txt"), b"gone").unwrap();
    put(&sftp, &format!("{remote}/gone.txt"), b"gone").await;
    let link = freezable_link_to(MODERN).await;
    let (l, frozen) = (local.clone(), Arc::clone(&link.frozen));
    let (map, id, seen) = hooked_mirror(link.port, mirror_spec(&local, &remote), move |event, _| match event {
        "scan-done" => {
            std::fs::remove_file(l.join("gone.txt")).unwrap();
            for i in 0..3 {
                std::fs::write(l.join(format!("queued{i}.txt")), b"queued").unwrap();
            }
        }
        "compared" => frozen.store(true, std::sync::atomic::Ordering::SeqCst),
        _ => {}
    })
    .await;
    let busy = || seen.lock().unwrap().last.as_ref().is_some_and(|s| s.queue_depth == 3);
    assert!(within(WATCHER_WAIT, busy).await, "its uploads are queued: {:?}", seen.lock().unwrap().logs);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(90), crate::mirror::stop(&map, &id)).await.expect("stop returns").unwrap();
    assert!(started.elapsed() < Duration::from_secs(6), "stop took {:?}", started.elapsed());
    let (_, discarded) = logged(&seen, "held-discarded").expect("a line about the deletion");
    assert!(discarded.starts_with("1 local deletion"), "{discarded}");

    link.frozen.store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let names = listing(&sftp, &remote).await;
    assert!(names.contains(&"gone.txt".to_string()), "{names:?}");
    assert!(!names.iter().any(|n| n.contains(".solanum-part") || n.contains(".solanum-old")), "{names:?}");
    assert!(names.iter().filter(|n| n.starts_with("queued")).count() <= 1, "the queued ones never start: {names:?}");
    let _ = std::fs::remove_dir_all(&local);
}

/// N-022: with soft delete off, a folder deleted locally goes on the server
/// too. OpenSSH answers `remove` on a folder with a bare "Failure".
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_hard_delete_removes_a_folder() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-harddel").await;
    let local = local_dir("harddel");
    std::fs::create_dir_all(local.join("gone/inner")).unwrap();
    std::fs::write(local.join("gone/a.txt"), b"a").unwrap();
    std::fs::write(local.join("gone/inner/b.txt"), b"b").unwrap();
    std::fs::write(local.join("keep.txt"), b"keep").unwrap();
    let mut spec = mirror_spec(&local, &remote);
    spec.soft_delete = false;
    let (map, id, seen) = running_mirror(spec).await;
    assert_eq!(remote_files(&sftp, &remote).await, vec!["gone/a.txt", "gone/inner/b.txt", "keep.txt"]);

    std::fs::remove_dir_all(local.join("gone")).unwrap();
    let gone = format!("{remote}/gone");
    let mut removed = false;
    for _ in 0..200 {
        if sftp.symlink_metadata(&gone).await.is_err() {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(removed, "the folder is removed on the server: {:?}", seen.lock().unwrap().logs);
    assert_eq!(listing(&sftp, &remote).await, vec!["keep.txt"], "and nothing goes to a trash");
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

/// A name the server has a file of its own by, used here for a moment: nothing of
/// the mirror's was deleted, and the server keeps its file.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_mirror_a_name_used_here_for_a_moment_deletes_nothing() {
    let (_handle, sftp) = sftp_session().await;
    let remote = fresh_dir(&sftp, "mirror-moment").await;
    let local = local_dir("moment");
    std::fs::write(local.join("mine.txt"), b"mine").unwrap();
    // Stays: from an empty folder nothing would be deleted at all.
    std::fs::write(local.join("other.txt"), b"other").unwrap();
    let (map, id, seen) = running_mirror(mirror_spec(&local, &remote)).await;
    put(&sftp, &format!("{remote}/a-theirs.txt"), b"the only copy").await;
    std::fs::write(local.join("a-theirs.txt"), b"").unwrap();
    std::fs::remove_file(local.join("a-theirs.txt")).unwrap();
    std::fs::remove_file(local.join("mine.txt")).unwrap();
    // Both are judged at once, the other one first.
    assert!(within(WATCHER_WAIT, || logged(&seen, "soft-delete").is_some()).await, "{:?}", seen.lock().unwrap().logs);
    assert_eq!(logged_paths(&seen, "soft-delete"), ["mine.txt"]);
    assert_eq!(sftp.read(format!("{remote}/a-theirs.txt")).await.unwrap(), b"the only copy");
    crate::mirror::stop(&map, &id).await.unwrap();
    let _ = std::fs::remove_dir_all(&local);
}

// ---------------------------------------------------------------------------
// Remote scripts (F-071, F-072)
// ---------------------------------------------------------------------------

/// Login shells of the fixture's users: bash, tcsh and fish.
const SHELL_USERS: [&str; 3] = [USER, "cshuser", "fishuser"];

async fn logged_in_as(port: u16, user: &str) -> client::Handle<Probe> {
    let (mut handle, _) = connect_with(port, false).await;
    assert!(handle.authenticate_password(user, PASSWORD).await.unwrap().success(), "{user} logs in");
    handle
}

/// F-071: the probes, Info scripts, Docker commands and service actions are
/// POSIX sh scripts; they must give the same results whatever the account's
/// login shell is (sshd runs an `exec` request through it).
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_scripts_run_in_sh_whatever_the_login_shell() {
    use crate::monitor::{parse_probe, poll_once, CustomMetric, BUILTIN_PROBE};
    for user in SHELL_USERS {
        let handle = logged_in_as(MODERN, user).await;
        let custom = CustomMetric {
            id: "m".into(),
            name: "m".into(),
            command: "echo 42".into(),
            parse: "number".into(),
            regex: None,
            display: "sparkline".into(),
            unit: None,
        };
        let snap = poll_once(&handle, &[custom], Duration::from_secs(20)).await.expect("monitor probe");
        assert!(snap.mem_total_kb > 0 && snap.disk_total_kb > 0, "{user}: monitor probe {snap:?}");
        assert_eq!(snap.custom_text.get("m").map(String::as_str), Some("42"), "{user}: custom metric");

        let shared = crate::ssh_connect::Conn::new(handle);
        let live = crate::info_script_on(&shared, &Default::default(), BUILTIN_PROBE, 20).await.expect("live strip");
        let live = parse_probe(&live.data).unwrap();
        assert!(live.mem_total_kb > 0, "{user}: live strip");
        let overview = crate::info_script_on(&shared, &Default::default(), crate::INFO_SCRIPT_OVERVIEW, 20).await.expect("overview");
        assert!(overview.data.contains("MEMFMT:") && overview.data.contains("DFFMT:"), "{user}: overview {:?}", overview.data);

        let docker = crate::docker::run_capture_on(&shared, &Default::default(), "x=$(echo hello); echo \"$x\"; (exit 3)", 20, crate::docker::Keep::Head)
            .await
            .expect("docker-style command");
        assert_eq!((docker.code, docker.text.as_str()), (3, "hello"), "{user}: docker-style command");

        let action = crate::exec_capture_on(&shared, &Default::default(), "OUT=$(echo fw); printf '%s' \"$OUT\"; echo __SUB_EXITCODE:$?", 20, Some(crate::EXIT_MARKER))
            .await
            .expect("service-style command");
        assert_eq!((action.exit, action.text.as_str()), (Some(0), "fw"), "{user}: service-style command");
    }
}

/// F-072: an output over the cap keeps its exit code, says it was cut, and
/// keeps the end that matters (the newest lines of a log).
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_long_output_keeps_its_exit_code_and_the_right_end() {
    use crate::docker::{run_capture_on, Keep};
    let shared = crate::ssh_connect::Conn::new(logged_in(MODERN, false).await);
    let tail = run_capture_on(&shared, &Default::default(), "seq 1 1000000", 60, Keep::Tail).await.unwrap();
    assert_eq!(tail.code, 0, "exit status kept");
    assert!(tail.truncated, "cut");
    assert!(tail.text.ends_with("\n1000000"), "newest lines kept: ...{:?}", &tail.text[tail.text.len().saturating_sub(40)..]);
    let head = run_capture_on(&shared, &Default::default(), "seq 1 1000000", 60, Keep::Head).await.unwrap();
    assert_eq!((head.code, head.truncated), (0, true));
    assert!(head.text.starts_with("1\n2\n3\n"));

    let action = crate::exec_capture_on(&shared, &Default::default(), "seq 1 100000; echo __SUB_EXITCODE:$?", 60, Some(crate::EXIT_MARKER)).await.unwrap();
    assert_eq!((action.exit, action.truncated), (Some(0), true), "a long service action is not a failure");
    assert!(crate::action_outcome(action).1.ends_with("(output cut at 64 KiB)"));
}

/// Not published: only reachable from inside the fixture container, i.e.
/// through a jump host.
const INTERNAL_ONLY: u16 = 2299;

/// F-062: a monitor for a server behind a jump host goes through the jump
/// host, as a session does (resolved from the vault, the real connector).
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_monitor_reaches_a_server_behind_its_jump_host() {
    let conn = crate::open_vault_memory_db().unwrap();
    crate::create_vault_schema(&conn).unwrap();
    conn.execute_batch(&format!(
        "INSERT INTO servers(id,name,host,port,username,password,auth_type) VALUES (1,'bastion','127.0.0.1',{MODERN},'{USER}','{PASSWORD}','custom_password');
         INSERT INTO servers(id,name,host,port,username,password,auth_type,jump_host_id) VALUES (2,'inner','127.0.0.1',{INTERNAL_ONLY},'{USER}','{PASSWORD}','custom_password',1);"
    ))
    .unwrap();
    for (label, fp) in server_host_keys() {
        for port in [MODERN, INTERNAL_ONLY] {
            conn.execute(
                "INSERT INTO known_hosts (host, port, fingerprint, key_type) VALUES ('127.0.0.1', ?1, ?2, ?3)",
                rusqlite::params![port, fp, label],
            )
            .unwrap();
        }
    }
    let auth = crate::resolve_node_auth_for_monitor(&conn, 2).expect("resolves");
    let db = Arc::new(std::sync::Mutex::new(Some(conn)));
    let connect = crate::monitor::network_connector(db);
    let link = match connect(auth, Duration::from_secs(10)).await {
        Ok(link) => link,
        Err(e) => panic!("the monitor connects through the jump host: {e:?}"),
    };
    let snap = crate::monitor::poll_once(link.session(), &[], Duration::from_secs(20)).await.expect("polls");
    assert!(snap.mem_total_kb > 0, "{snap:?}");
}

/// F-071 with F-041: a live log started the way `ssh_docker_logs_start` starts
/// it (a script under `remote_exec`'s sh, so the command is not the session's
/// own process) is still ended on the server by its Stop, for a bash and a
/// tcsh login shell: sshd signals the session's whole process group.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_log_stream_started_as_a_script_is_ended_by_stop() {
    use rand::Rng;
    for user in [USER, "cshuser"] {
        let control = logged_in(MODERN, false).await;
        let handle = Arc::new(crate::ssh_connect::Conn::new(logged_in_as(MODERN, user).await));
        let m = format!("/tmp/solanum-f071-{:012x}", rand::thread_rng().gen::<u64>() & 0xffff_ffff_ffff);
        let (head, tail) = m.split_at(1);
        let running = format!("grep -l '[{head}]{tail}' /proc/[0-9]*/cmdline 2>/dev/null; true");

        let channel = crate::ssh_connect::open_session_channel(&handle).await.unwrap();
        crate::remote_exec::send_script(&channel, &format!("touch {m}; tail -f {m} 2>&1")).await.unwrap();
        let streams = crate::docker::DockerStreams::new();
        let sink = crate::docker::LogSink { text: Box::new(|_| {}), closed: Box::new(|| {}) };
        streams.start("logs".into(), "session-1".into(), channel, sink).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!exec_output(&control, &running).await.trim().is_empty(), "{user}: the command runs");

        streams.stop_session("session-1").await;
        let mut gone = false;
        for _ in 0..25 {
            if exec_output(&control, &running).await.trim().is_empty() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let cleanup = format!(
            "for f in $({}); do p=${{f#/proc/}}; kill ${{p%/cmdline}}; done; rm -f {m}",
            running.trim_end_matches("; true")
        );
        exec_output(&control, &cleanup).await;
        assert!(gone, "{user}: a stopped log stream's command is ended on the server");
    }
}

/// F-017: a key the server accepts as one step of two (`publickey,
/// keyboard-interactive`) is a login a monitor cannot finish: it stops at
/// once instead of counting three refusals.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_monitor_stops_at_once_when_the_server_wants_a_second_step() {
    use crate::monitor::{establish, prepare_login, ConnectError, NodeAuth};
    let conn = crate::open_vault_memory_db().unwrap();
    crate::create_vault_schema(&conn).unwrap();
    for (label, fp) in server_host_keys() {
        conn.execute(
            "INSERT INTO known_hosts (host, port, fingerprint, key_type) VALUES ('127.0.0.1', ?1, ?2, ?3)",
            rusqlite::params![KEY_THEN_KBI, fp, label],
        )
        .unwrap();
    }
    let db = Arc::new(std::sync::Mutex::new(Some(conn)));
    let auth = NodeAuth {
        host: "127.0.0.1".into(),
        port: KEY_THEN_KBI,
        username: USER.into(),
        password: None,
        private_key: Some(std::fs::read_to_string(fixtures().join("keys/ed25519")).unwrap()),
        passphrase: None,
        proxy_type: "none".into(),
        proxy_host: None,
        proxy_port: None,
        policy: AlgorithmPolicy::default(),
        jump: None,
    };
    let login = prepare_login(&auth).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", KEY_THEN_KBI)).await.unwrap();
    match establish(tcp, &db, &auth, login, Duration::from_secs(10)).await {
        Err(ConnectError::NeedsUser(reason)) => assert!(reason.contains("asks for more"), "{reason}"),
        Err(other) => panic!("expected a stop at once, got {other:?}"),
        Ok(_) => panic!("a monitor cannot answer keyboard-interactive"),
    }
}

/// F-031: a terminal whose window acknowledges nothing while its program
/// floods it keeps reading (the window gets its 2 MiB, 4 MiB more are held,
/// the rest is dropped with a notice), so the same SSH connection stays
/// usable: russh tops the window up as data arrives, and a channel nobody
/// reads would stall every other channel on the connection behind it.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_flooded_terminal_keeps_its_connection_usable() {
    use crate::ssh_manager::PtySize;
    let handle = logged_in(MODERN, false).await;
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_pty(false, "xterm-256color", 80, 24, 0, 0, &[]).await.unwrap();
    channel.exec(true, "head -c 24000000 /dev/zero | tr '\\0' a; echo; echo flood-done").await.unwrap();
    let (_input, input_rx) = tokio::sync::mpsc::channel(32);
    let (_sizes, sizes_rx) = tokio::sync::watch::channel(PtySize { cols: 80, rows: 24 });
    let shown = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = Arc::clone(&shown);
    let pump = tokio::spawn(crate::terminal_io::pump(crate::terminal_io::SshTerminal::new(channel), input_rx, sizes_rx, None, move |b: &[u8]| {
        sink.lock().unwrap().extend_from_slice(b)
    }));
    let started = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let answer = tokio::time::timeout(Duration::from_secs(60), exec_output(&handle, "echo still-here"))
        .await
        .expect("the connection waited on the flooded terminal");
    let answered = started.elapsed();
    assert_eq!(answer.trim(), "still-here");
    tokio::time::timeout(Duration::from_secs(120), pump).await.expect("the flood did not end").unwrap();
    eprintln!("second command answered after {answered:?}, flood over after {:?}", started.elapsed());
    let shown = shown.lock().unwrap();
    let limit = crate::terminal_io::MAX_UNACKED + crate::terminal_io::FLUSH_CAP + crate::terminal_io::BACKLOG_CAP + 4096;
    assert!(shown.len() <= limit, "{} bytes shown", shown.len());
    let text = String::from_utf8_lossy(&shown);
    assert!(text.contains("of output not shown"), "no notice");
    assert!(text.trim_end().ends_with("flood-done"), "the newest output is kept");
}

/// Review of F-031: a big paste into a program that echoes it. While the
/// terminal waits for the server to take more input it must keep reading the
/// echo: otherwise russh's queue for the channel fills, its session loop
/// waits, the server's window adjustment is never read, and the connection
/// stops for good.
#[tokio::test]
#[ignore = "needs the Docker sshd fixtures"]
async fn live_a_big_paste_into_an_echoing_program_does_not_freeze_the_connection() {
    use crate::ssh_manager::{PtySize, TerminalCommand};
    let handle = logged_in(MODERN, false).await;
    let channel = handle.channel_open_session().await.unwrap();
    channel.request_pty(false, "xterm-256color", 80, 24, 0, 0, &[]).await.unwrap();
    channel.exec(true, "cat > /dev/null").await.unwrap();
    let (input, input_rx) = tokio::sync::mpsc::channel(32);
    let (_sizes, sizes_rx) = tokio::sync::watch::channel(PtySize { cols: 80, rows: 24 });
    let shown = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sink = Arc::clone(&shown);
    let pump = tokio::spawn(crate::terminal_io::pump(crate::terminal_io::SshTerminal::new(channel), input_rx, sizes_rx, None, move |b: &[u8]| {
        sink.fetch_add(b.len(), std::sync::atomic::Ordering::SeqCst);
    }));
    let line = [vec![b'x'; 79], vec![b'\n']].concat();
    let mut paste: Vec<u8> = line.iter().copied().cycle().take(80 * 80_000).collect();
    // One write, as the window sends a paste (xterm's paste is one input
    // event), with the end of input after it: keys sent while more than
    // INPUT_QUEUE_CAP waits for the server are refused (R-002).
    paste.push(0x04);
    let sent = tokio::time::timeout(Duration::from_secs(60), input.send(TerminalCommand::Data(paste))).await;
    assert!(matches!(sent, Ok(Ok(()))), "the terminal stopped taking input");
    tokio::time::timeout(Duration::from_secs(60), pump).await.expect("the program never got all of it").unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(10), exec_output(&handle, "echo still-here")).await.expect("the connection is frozen");
    assert_eq!(answer.trim(), "still-here");
    assert!(shown.load(std::sync::atomic::Ordering::SeqCst) > 0);
}
