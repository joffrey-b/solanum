//! The parts of connecting to a server that do not need the app window: which
//! algorithms a connection offers, the handshake deadline, authentication,
//! reaching the host over TCP, and the bounded channel opens and liveness
//! probe an established connection relies on. `lib.rs` wires them to the UI
//! (events, the vault, the nonce maps); keeping them here lets the tests drive
//! them against an SSH server running inside the test process
//! (`ssh_test_server.rs`).
//!
//! Every wait on the server has a bound, and the waits on the user (a host-key
//! prompt, a keyboard-interactive question) have their own, separate bounds,
//! so a slow human never trips a network deadline and a stalled server never
//! hangs a connection attempt (F-026, F-028).

use russh::client;
use russh::keys::{Algorithm, PrivateKey};
use russh::{MethodKind, MethodSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex, Semaphore};

/// The network part of the SSH handshake. Paused while a host-key prompt is open.
pub(crate) const HANDSHAKE_BUDGET: Duration = Duration::from_secs(15);
/// What is left at least to finish the handshake once the user answered.
pub(crate) const AFTER_PROMPT_GRACE: Duration = Duration::from_secs(10);
/// Each server round trip during authentication.
pub(crate) const AUTH_REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// The user's answer to a keyboard-interactive question (codes often mean
/// reaching for a phone).
pub(crate) const KBI_ANSWER_TIMEOUT: Duration = Duration::from_secs(120);
/// Keyboard-interactive rounds in one login, and rounds in a row without a
/// question. A server that keeps going past these is not logging anyone in.
pub(crate) const KBI_MAX_ROUNDS: usize = 8;
pub(crate) const KBI_MAX_EMPTY_ROUNDS: usize = 3;
/// Method attempts in one login (key, password and keyboard-interactive,
/// each at most once per step of a multi-step login).
pub(crate) const AUTH_MAX_ATTEMPTS: usize = 6;
/// The server's time in one login, all round trips together (the user's
/// answers not counted): a hostile server answering each round trip just in
/// time cannot keep "connecting..." going for minutes.
pub(crate) const AUTH_SERVER_BUDGET: Duration = Duration::from_secs(90);
/// Opening a session channel (a terminal, an exec, SFTP) or a ProxyJump
/// `direct-tcpip` channel. One round trip on a healthy link.
pub(crate) const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// The liveness probe's wait for the server's reply.
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Name resolution, then the TCP connect over every address it gave.
pub(crate) const DNS_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const CONNECT_BUDGET: Duration = Duration::from_secs(20);
/// One address's share while more addresses are left to try.
pub(crate) const PER_ADDRESS_TIMEOUT: Duration = Duration::from_secs(6);

// ---------------------------------------------------------------------------
// Algorithms (F-076, F-029)
// ---------------------------------------------------------------------------

/// What a connection may negotiate, per server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AlgorithmPolicy {
    /// The server's "Allow legacy algorithms" setting: SHA-1 key exchange and
    /// MACs, `ssh-rsa` (SHA-1) host-key signatures and SHA-1 signatures with an
    /// RSA user key. Off unless the user turned it on for that server.
    pub legacy: bool,
    /// The server's "Compress" setting. Off, `none` is all Solanum offers, so
    /// a server cannot have its data go through zlib either.
    pub compress: bool,
    /// Host-key types already trusted for this host and port. They go first,
    /// as OpenSSH does, so a server that still has the key on file is asked for
    /// it, and only a server that no longer has it shows a different type.
    pub known_key_types: Vec<String>,
}

impl AlgorithmPolicy {
    /// A jump host's. Its connection carries only the target's, already
    /// encrypted, which does not get smaller: never compressed, whatever the
    /// jump host's own setting says.
    pub(crate) fn of_hop(legacy: bool, known_key_types: Vec<String>) -> Self {
        Self { legacy, compress: false, known_key_types }
    }
}

/// ECDH on the NIST curves. russh's default list leaves them out, so a server
/// offering only these and SHA-1 DH (Cisco IOS) was left with SHA-1 or nothing.
pub(crate) const ECDH_KEX: [russh::kex::Name; 3] =
    [russh::kex::ECDH_SHA2_NISTP256, russh::kex::ECDH_SHA2_NISTP384, russh::kex::ECDH_SHA2_NISTP521];
pub(crate) const LEGACY_KEX: [russh::kex::Name; 2] = [russh::kex::DH_G14_SHA1, russh::kex::DH_G1_SHA1];
pub(crate) const LEGACY_MAC: [russh::mac::Name; 2] = [russh::mac::HMAC_SHA1_ETM, russh::mac::HMAC_SHA1];
/// The host-key signature name that means SHA-1 with an RSA key.
pub(crate) const LEGACY_HOST_KEY: &str = "ssh-rsa";

fn is_legacy_name(name: &str) -> bool {
    name == LEGACY_HOST_KEY
        || LEGACY_KEX.iter().any(|k| k.as_ref() == name)
        || LEGACY_MAC.iter().any(|m| m.as_ref() == name)
}

/// Host-key algorithms to offer: russh's strong-first list without SHA-1
/// `ssh-rsa` (appended last when legacy is allowed), with the types already on
/// file moved to the front in their usual relative order.
pub(crate) fn host_key_order(policy: &AlgorithmPolicy) -> Vec<Algorithm> {
    let mut keys: Vec<Algorithm> = russh::Preferred::DEFAULT
        .key
        .iter()
        .filter(|a| !matches!(a, Algorithm::Rsa { hash: None }))
        .cloned()
        .collect();
    if policy.legacy {
        keys.push(Algorithm::Rsa { hash: None });
    }
    let known = |a: &Algorithm| {
        let label = crate::ssh_manager::normalize_host_key_label(a.as_str());
        policy
            .known_key_types
            .iter()
            .any(|t| crate::ssh_manager::normalize_host_key_label(t) == label)
    };
    let (mut first, rest): (Vec<Algorithm>, Vec<Algorithm>) = keys.into_iter().partition(known);
    first.extend(rest);
    first
}

/// The russh client config of a `ConnectionKind::Shared` connection: a
/// session's own, `::fwd`, a monitor, RDP's jump link.
pub(crate) fn build_ssh_client_config(policy: &AlgorithmPolicy) -> client::Config {
    build_ssh_client_config_for(policy, ConnectionKind::Shared)
}

/// What a connection carries, which decides its receive window. Since russh
/// 0.67 a channel's data waits in its queue until it is read, up to that
/// window, instead of stopping the connection. In memory that is at most
/// about twice the window plus 1.6 MiB for a hostile server's 1-byte packets
/// of alternating kinds (the vendored russh's third change; 0.67.1 alone kept
/// 33 times the window).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectionKind {
    /// A session's own connection, `::fwd`, a monitor, RDP's jump link:
    /// channels a program on this computer may stop reading (a paused
    /// download through a tunnel), 512 of them per listener. `SHARED_WINDOW`.
    Shared,
    /// The dedicated `::sftp` connection: SFTP channels only, always read.
    /// `WIDE_WINDOW` (russh-sftp keeps about 4 MiB in flight).
    Sftp,
    /// A jump hop: its one channel carries the whole target connection and
    /// is read by the target's transport (which stops while the target's
    /// host-key question is open, or while its writes wait on the jump host:
    /// about 18 MiB at most then). `WIDE_WINDOW`, so a dedicated SFTP
    /// connection through it is not capped below its own.
    JumpHop,
}

/// The receive window of a `ConnectionKind::Shared` connection: russh's
/// default and OpenSSH's session window. 512 stopped tunnel connections of
/// one listener or remote forward hold 1 GiB of ordinary data, and up to
/// about 3 GiB (twice the window plus 1.6 MiB each) if a hostile server sends
/// tiny packets of alternating kinds.
pub(crate) const SHARED_WINDOW: u32 = 2 * 1024 * 1024;
/// The receive window of a connection whose channels are always read.
pub(crate) const WIDE_WINDOW: u32 = 8 * 1024 * 1024;
/// The channels russh lets a connection have before it refuses the
/// server's opens itself (russh's default, set so it shows): it counts the
/// server's opens and Solanum's own channels. Above one listener's tunnel cap
/// (512) plus terminals, SFTP and probes.
pub(crate) const MAX_CHANNELS: usize = 1024;

/// The russh client config for one connection of `kind` (which picks its
/// receive window); everything else is the same for every connection.
///
/// Starts from russh's strong-first defaults (modern key exchange including
/// the strict-KEX marker, AEAD/CTR ciphers, SHA-2 MACs), with ECDH on the NIST
/// curves right after curve25519, OpenSSH's order. The client's order decides
/// what a negotiation settles on, not the server's. Only with `policy.legacy`
/// are the SHA-1 key exchanges and MACs and `ssh-rsa` host keys added, and then
/// last, so a server that offers anything better still gets it. Compression only
/// with `policy.compress`: it costs a fast link most of its speed, and what it
/// saves says something about the data. Then it is `zlib@openssh.com`, which
/// starts after login, or at a key exchange the server begins during the login
/// (russh starts it at every one but the first), so only once its host key was
/// accepted; plain `zlib` would run the decompressor on its data before that.
pub(crate) fn build_ssh_client_config_for(policy: &AlgorithmPolicy, kind: ConnectionKind) -> client::Config {
    let mut preferred = russh::Preferred::DEFAULT;
    let mut kex = preferred.kex.to_vec();
    let after_curve25519 = kex
        .iter()
        .rposition(|k| [russh::kex::CURVE25519, russh::kex::CURVE25519_PRE_RFC_8731].contains(k))
        .map_or(0, |at| at + 1);
    kex.splice(after_curve25519..after_curve25519, ECDH_KEX);
    // russh 0.67 dropped DH groups 15 to 18 from its defaults; OpenSSH's
    // client still offers 16 and 18, after group exchange and before
    // group14-sha256 (group exchange already allows 8192-bit groups, so they
    // add no new cost a server could choose).
    if let Some(at) = kex.iter().position(|k| *k == russh::kex::DH_G14_SHA256) {
        kex.splice(at..at, [russh::kex::DH_G16_SHA512, russh::kex::DH_G18_SHA512]);
    }
    if policy.legacy {
        for legacy in LEGACY_KEX {
            if !kex.contains(&legacy) {
                kex.push(legacy);
            }
        }
        let mut mac = preferred.mac.to_vec();
        for legacy in LEGACY_MAC {
            if !mac.contains(&legacy) {
                mac.push(legacy);
            }
        }
        preferred.mac = std::borrow::Cow::Owned(mac);
    }
    preferred.kex = std::borrow::Cow::Owned(kex);
    preferred.key = std::borrow::Cow::Owned(host_key_order(policy));
    preferred.compression = std::borrow::Cow::Borrowed(if policy.compress {
        &[russh::compression::ZLIB_LEGACY, russh::compression::NONE]
    } else {
        &[russh::compression::NONE]
    });
    // `client::Config` is non-exhaustive since russh 0.67.
    let mut config = client::Config::default();
    // SSH keepalive every 20s. The shorter interval matters because most
    // consumer routers drop idle NAT mappings around the 2-minute mark, and
    // many corporate firewalls are stricter still. russh also closes the
    // connection after `keepalive_max` unanswered keepalives; the watcher
    // loop additionally relies on `is_closed()` to surface drops within a
    // couple of seconds.
    config.keepalive_interval = Some(Duration::from_secs(20));
    config.window_size = match kind {
        ConnectionKind::Shared => SHARED_WINDOW,
        ConnectionKind::Sftp | ConnectionKind::JumpHop => WIDE_WINDOW,
    };
    config.maximum_packet_size = 65535;
    config.max_channels = MAX_CHANNELS;
    config.preferred = preferred;
    config
}

/// The legacy algorithms among those a key exchange settled on, for the
/// "weak algorithms in use" line (`ClientHandler::kex_done`).
pub(crate) fn weak_algorithms(kex: &str, host_key: &str, macs: [&str; 2]) -> Vec<String> {
    let mut weak = Vec::new();
    for name in [kex, host_key, macs[0], macs[1]] {
        if is_legacy_name(name) && !weak.iter().any(|w| w == name) {
            weak.push(name.to_string());
        }
    }
    weak
}

/// When a negotiation failed because the server offers only legacy
/// algorithms, which ones, so the message can point to the per-server setting.
pub(crate) fn legacy_only_offer(e: &russh::Error) -> Option<Vec<String>> {
    match e {
        russh::Error::NoCommonAlgo { theirs, .. } => {
            let legacy: Vec<String> = theirs.iter().filter(|n| is_legacy_name(n)).cloned().collect();
            (!legacy.is_empty()).then_some(legacy)
        }
        _ => None,
    }
}

/// Whether a negotiation failed because the server takes only compressed
/// connections, so the message can point to the per-server setting. Not for a
/// server that has nothing but `zlib` before login: the setting offers no such.
pub(crate) fn takes_only_compressed(e: &russh::Error) -> bool {
    matches!(e, russh::Error::NoCommonAlgo { kind: russh::AlgorithmKind::Compression, theirs, .. }
        if theirs.iter().any(|n| n == russh::compression::ZLIB_LEGACY.as_ref()))
}

// ---------------------------------------------------------------------------
// Handshake (F-026)
// ---------------------------------------------------------------------------

/// Marks the host-key prompt as open for as long as it lives, also when the
/// waiting future is dropped half-way.
pub(crate) struct PromptOpen<'a>(&'a watch::Sender<bool>);

impl<'a> PromptOpen<'a> {
    pub(crate) fn new(flag: &'a watch::Sender<bool>) -> Self {
        flag.send_replace(true);
        PromptOpen(flag)
    }
}

impl Drop for PromptOpen<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HandshakeTimedOut;

/// Runs the handshake future with `budget` for the network, not counting the
/// time a host-key prompt is open (`prompt` true): the prompt has its own 90 s
/// bound in `check_server_key`, and a user checking a fingerprint out of band
/// must never see it expire under them. Once the prompt closes at least
/// `grace` is left to finish.
pub(crate) async fn handshake_within<F: Future>(
    fut: F,
    budget: Duration,
    grace: Duration,
    mut prompt: watch::Receiver<bool>,
) -> Result<F::Output, HandshakeTimedOut> {
    let mut fut = std::pin::pin!(fut);
    let mut left = budget;
    // False once the flag's sender is gone (the handler ended): no prompt can
    // open any more, and `changed()` would return at once forever.
    let mut watching = true;
    loop {
        let open = watching && *prompt.borrow_and_update();
        if open {
            tokio::select! {
                out = &mut fut => return Ok(out),
                changed = prompt.changed() => {
                    watching = changed.is_ok();
                    left = left.max(grace);
                }
            }
        } else {
            let started = tokio::time::Instant::now();
            tokio::select! {
                out = &mut fut => return Ok(out),
                _ = tokio::time::sleep(left) => return Err(HandshakeTimedOut),
                changed = prompt.changed(), if watching => {
                    watching = changed.is_ok();
                    left = left.saturating_sub(started.elapsed());
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Authentication (F-028, C4)
// ---------------------------------------------------------------------------

/// Bounds for one login: the constants above in the app, shorter in tests.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AuthLimits {
    /// One server round trip.
    pub reply: Duration,
    /// The user's answer to one keyboard-interactive round.
    pub answer: Duration,
    pub kbi_rounds: usize,
    pub kbi_empty_rounds: usize,
    pub attempts: usize,
    /// All server round trips together.
    pub server_total: Duration,
}

impl Default for AuthLimits {
    fn default() -> Self {
        AuthLimits {
            reply: AUTH_REPLY_TIMEOUT,
            answer: KBI_ANSWER_TIMEOUT,
            kbi_rounds: KBI_MAX_ROUNDS,
            kbi_empty_rounds: KBI_MAX_EMPTY_ROUNDS,
            attempts: AUTH_MAX_ATTEMPTS,
            server_total: AUTH_SERVER_BUDGET,
        }
    }
}

/// What this side can log in with.
pub(crate) struct Credentials {
    /// The server is set to log in with a key (whether or not it could be read).
    pub key_login: bool,
    pub key: Option<Arc<PrivateKey>>,
    /// Why the configured key could not be used, for the final message.
    pub key_problem: Option<String>,
    /// In a password login, the password. In a key login, only a password the
    /// user typed after a failed attempt, sent after the key, as far as the
    /// server asks for one; a stored password is never sent instead of a key.
    pub password: Option<String>,
    /// Whether the user can type a password for a retry (the target's
    /// failed-connection box), which decides how a missing one is reported.
    pub password_can_be_typed: bool,
    /// The server's legacy setting (SHA-1 signatures with an RSA key).
    pub allow_sha1_rsa: bool,
}

/// One keyboard-interactive round as the server sent it: (prompt, echo).
pub(crate) struct KbiRound {
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<(String, bool)>,
}

/// Asks the user one keyboard-interactive round. `None` means cancelled.
/// Dropping the future withdraws the question.
pub(crate) trait KbiPrompter: Sync {
    fn ask(&self, round: KbiRound) -> impl Future<Output = Option<Vec<String>>> + Send;
}

/// How a login failed.
#[derive(Debug)]
pub(crate) enum AuthFailure {
    /// Refused: wrong credentials, a cancelled or unanswered prompt, a
    /// server that loops. Auto-reconnect stops and the password box appears.
    Refused(String),
    /// It cannot go on without something this side does not have: the
    /// server accepted a step and asks for another this connection cannot
    /// provide, or the configured key could not be used at all (unreadable,
    /// or RSA needing SHA-1 without the legacy setting) and the server
    /// refused nothing. A session treats it as `Refused`; a monitor stops at
    /// once instead of trying again (F-017).
    Unanswerable(String),
    /// The server stopped answering.
    TimedOut(String),
    /// The connection broke (also when it reads as a refusal, N-013), or
    /// russh failed.
    Ssh(russh::Error),
}

enum Step {
    Success,
    Failure { remaining: MethodSet, partial: bool },
}

fn method_names(methods: &[MethodKind]) -> String {
    methods.iter().map(<&str>::from).collect::<Vec<_>>().join(", ")
}

/// The server's time left in one login: every round trip draws on it, the
/// user's answers do not.
struct ServerClock {
    left: Duration,
    total: Duration,
}

impl ServerClock {
    async fn reply<T>(&mut self, limit: Duration, fut: impl Future<Output = Result<T, russh::Error>>) -> Result<T, AuthFailure> {
        let started = tokio::time::Instant::now();
        let out = tokio::time::timeout(limit.min(self.left), fut).await;
        self.left = self.left.saturating_sub(started.elapsed());
        match out {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(AuthFailure::Ssh(e)),
            Err(_) if self.left.is_zero() => Err(AuthFailure::TimedOut(format!(
                "The server took too long over the login (more than {} seconds of its own time).",
                self.total.as_secs()
            ))),
            Err(_) => Err(AuthFailure::TimedOut(format!(
                "The server stopped answering during login (no reply within {} seconds).",
                limit.as_secs()
            ))),
        }
    }
}

/// Logs in: public key, then password, then keyboard-interactive, each tried
/// only while the server still lists it, and at most once per step. When the
/// server accepts a method as one step of several (`partial_success`, an
/// OpenSSH `AuthenticationMethods publickey,password` setup), the login goes
/// on with the methods it asks for next instead of reading that as a
/// refusal (C4). Every server round trip is bounded by `limits.reply`, the
/// user's answers by `limits.answer`, keyboard-interactive by its round caps
/// (F-028).
pub(crate) async fn authenticate<H: client::Handler, P: KbiPrompter>(
    session: &mut client::Handle<H>,
    user: &str,
    creds: Credentials,
    prompter: Option<&P>,
    limits: AuthLimits,
    log: &(dyn Fn(&str, &str) + Sync),
) -> Result<(), AuthFailure> {
    let mut remaining: Option<MethodSet> = None;
    // Methods tried since the last partial success, and the steps passed.
    let mut tried: Vec<MethodKind> = Vec::new();
    let mut passed: Vec<MethodKind> = Vec::new();
    let mut notes: Vec<String> = creds.key_problem.iter().cloned().collect();
    // The server turned down a credential this side sent.
    let mut refused_by_server = false;
    let mut attempts = 0;
    let mut clock = ServerClock { left: limits.server_total, total: limits.server_total };
    if creds.key.is_none() && creds.password.is_none() && prompter.is_none() {
        log("Neither private key nor password auth credentials provided.", "error");
    }
    loop {
        let fresh = |m: MethodKind, tried: &[MethodKind]| {
            !tried.contains(&m) && !passed.contains(&m) && remaining.as_ref().is_none_or(|r| r.contains(&m))
        };
        let key_had_its_turn = creds.key.is_none() || tried.contains(&MethodKind::PublicKey) || passed.contains(&MethodKind::PublicKey);
        let next = if creds.key.is_some() && fresh(MethodKind::PublicKey, &tried) {
            MethodKind::PublicKey
        } else if creds.password.is_some() && fresh(MethodKind::Password, &tried) && (!creds.key_login || key_had_its_turn) {
            MethodKind::Password
        } else if prompter.is_some() && fresh(MethodKind::KeyboardInteractive, &tried) {
            MethodKind::KeyboardInteractive
        } else {
            break;
        };
        if attempts == limits.attempts {
            return Err(AuthFailure::Refused(format!("The login was stopped after {} attempts.", limits.attempts)));
        }
        attempts += 1;
        let step = match next {
            MethodKind::PublicKey => {
                log("Attempting Private Key Authentication...", "info");
                let key = Arc::clone(creds.key.as_ref().expect("checked above"));
                match clock
                    .reply(limits.reply, crate::ssh_manager::authenticate_with_key(session, user, key, creds.allow_sha1_rsa))
                    .await?
                {
                    crate::ssh_manager::KeyAttempt::NeedsSha1 => {
                        log(crate::ssh_manager::NEEDS_SHA1_RSA, "error");
                        notes.push(crate::ssh_manager::NEEDS_SHA1_RSA.to_string());
                        tried.push(MethodKind::PublicKey);
                        continue;
                    }
                    crate::ssh_manager::KeyAttempt::Answered(result) => result.into(),
                }
            }
            MethodKind::Password => {
                log("Attempting Password Authentication...", "info");
                let password = creds.password.clone().expect("checked above");
                clock.reply(limits.reply, session.authenticate_password(user, password)).await?.into()
            }
            _ => keyboard_interactive(session, user, prompter.expect("checked above"), limits, &mut clock, log).await?,
        };
        match step {
            Step::Success => return Ok(()),
            Step::Failure { remaining: methods, partial } => {
                // russh reports a connection that ended while it waited for
                // the answer as a refusal listing no methods (N-013).
                if methods.is_empty() && !partial {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                if session.is_closed() {
                    return Err(AuthFailure::Ssh(russh::Error::Disconnect));
                }
                if partial {
                    log(
                        &format!(
                            "The server accepted {} and asks for more: {}.",
                            <&str>::from(&next),
                            method_names(&methods)
                        ),
                        "info",
                    );
                    passed.push(next);
                    tried.clear();
                } else {
                    refused_by_server = true;
                    tried.push(next);
                }
                remaining = Some(methods);
            }
        }
    }
    let wants: Vec<MethodKind> = remaining.as_deref().unwrap_or(&[]).to_vec();
    if !passed.is_empty() {
        return Err(AuthFailure::Unanswerable(
            if wants.contains(&MethodKind::Password) && creds.password.is_none() && creds.password_can_be_typed {
                format!(
                    "The server accepted {} and also asks for a password. Type it below and reconnect.",
                    method_names(&passed)
                )
            } else {
                format!(
                    "The server accepted {} but asks for more ({}), which this connection cannot provide.",
                    method_names(&passed),
                    if wants.is_empty() { "nothing it named".to_string() } else { method_names(&wants) }
                )
            },
        ));
    }
    if !notes.is_empty() && !refused_by_server {
        return Err(AuthFailure::Unanswerable(notes.join(" ")));
    }
    let reason = if !notes.is_empty() {
        notes.join(" ")
    } else {
        "Authentication rejected by server (wrong password, missing key, or account locked).".to_string()
    };
    Err(AuthFailure::Refused(reason))
}

impl From<client::AuthResult> for Step {
    fn from(r: client::AuthResult) -> Self {
        match r {
            client::AuthResult::Success => Step::Success,
            client::AuthResult::Failure { remaining_methods, partial_success } => {
                Step::Failure { remaining: remaining_methods, partial: partial_success }
            }
        }
    }
}

/// One keyboard-interactive exchange (RFC 4256): relays each round with
/// questions to the prompter and answers rounds without questions itself,
/// within the round caps.
async fn keyboard_interactive<H: client::Handler, P: KbiPrompter>(
    session: &mut client::Handle<H>,
    user: &str,
    prompter: &P,
    limits: AuthLimits,
    clock: &mut ServerClock,
    log: &(dyn Fn(&str, &str) + Sync),
) -> Result<Step, AuthFailure> {
    use client::KeyboardInteractiveAuthResponse as Kbi;
    log("Attempting Keyboard-Interactive (verification code) authentication...", "info");
    let mut resp = clock.reply(limits.reply, session.authenticate_keyboard_interactive_start(user.to_string(), None)).await?;
    let (mut rounds, mut empty_in_a_row, mut asked) = (0, 0, false);
    loop {
        match resp {
            Kbi::Success => return Ok(Step::Success),
            Kbi::Failure { remaining_methods, partial_success } => {
                if asked && !partial_success {
                    log("Verification code rejected by server.", "error");
                }
                return Ok(Step::Failure { remaining: remaining_methods, partial: partial_success });
            }
            Kbi::InfoRequest { name, instructions, prompts } => {
                rounds += 1;
                if rounds > limits.kbi_rounds {
                    return Err(AuthFailure::Refused(format!(
                        "The server kept asking keyboard-interactive questions (more than {} rounds), so the login was stopped.",
                        limits.kbi_rounds
                    )));
                }
                let answers = if prompts.is_empty() {
                    // A banner-only round needs an empty answer to move on.
                    empty_in_a_row += 1;
                    if empty_in_a_row > limits.kbi_empty_rounds {
                        return Err(AuthFailure::Refused(format!(
                            "The server sent more than {} keyboard-interactive rounds in a row without a question, so the login was stopped.",
                            limits.kbi_empty_rounds
                        )));
                    }
                    Vec::new()
                } else {
                    empty_in_a_row = 0;
                    asked = true;
                    let count = prompts.len();
                    let round = KbiRound {
                        name,
                        instructions,
                        prompts: prompts.into_iter().map(|p| (p.prompt, p.echo)).collect(),
                    };
                    match tokio::time::timeout(limits.answer, prompter.ask(round)).await {
                        Ok(Some(mut answers)) => {
                            // Exactly one answer per prompt, or the server's
                            // state machine and ours disagree.
                            answers.resize(count, String::new());
                            answers
                        }
                        Ok(None) => return Err(AuthFailure::Refused("The verification prompt was cancelled.".into())),
                        Err(_) => {
                            return Err(AuthFailure::Refused(format!(
                                "The verification prompt was not answered within {} seconds.",
                                limits.answer.as_secs()
                            )))
                        }
                    }
                };
                resp = clock.reply(limits.reply, session.authenticate_keyboard_interactive_respond(answers)).await?;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Channels a server opens towards Solanum (A-001)
// ---------------------------------------------------------------------------

/// How many channels a server may open towards Solanum unasked, on one
/// connection, before Solanum ends that connection (A-001). A server Solanum
/// asks for nothing never opens one; ending the connection stops a server
/// that keeps going at once, even in the middle of a key exchange it holds
/// up, when russh would neither send the refusals nor a disconnect (the
/// transport's `KillGuard` ends such a connection later: A-018).
pub(crate) const UNREQUESTED_CHANNEL_BUDGET: u32 = 64;

/// The channels a server opened towards Solanum unasked, on one connection
/// (a field of every `client::Handler`, used by `refuse_unrequested_channels!`).
#[derive(Debug, Default)]
pub(crate) struct UnrequestedChannels {
    refused: u32,
}

impl UnrequestedChannels {
    /// One more channel Solanum did not ask for; the caller refuses it. Past
    /// the budget, the error that ends the connection.
    pub(crate) fn refuse(&mut self) -> Result<(), russh::Error> {
        self.refused = self.refused.saturating_add(1);
        if self.refused > UNREQUESTED_CHANNEL_BUDGET {
            return Err(too_many_unrequested_channels());
        }
        Ok(())
    }
}

fn too_many_unrequested_channels() -> russh::Error {
    russh::Error::IO(std::io::Error::other(format!(
        "the server opened more than {UNREQUESTED_CHANNEL_BUDGET} channels Solanum did not ask for"
    )))
}

/// Refuses every channel a server may open towards Solanum that Solanum never
/// asks for: `session`, `x11`, `auth-agent`, `direct-tcpip`,
/// `direct-streamlocal`, `forwarded-streamlocal`, `forwarded-tcpip` and types
/// russh does not know (A-001). russh's `client::Handler` accepts all of these
/// by default but the last, and keeps a few KiB for each until the server
/// closes it, so a server could open them without end until memory runs out.
/// Each refusal is counted in the handler's `unrequested` field
/// (`UnrequestedChannels`): past `UNREQUESTED_CHANNEL_BUDGET` the error ends
/// the connection. A refused channel leaves the connection up otherwise.
/// OpenSSH's client refuses them too.
///
/// Every `client::Handler` of the crate invokes it inside its impl (a test
/// reads the source to check): `refuse_unrequested_channels!()` refuses all of
/// them; `refuse_unrequested_channels!(except forwarded_tcpip)` leaves that
/// type to a handler with remote tunnels, which hands it to
/// `tunnel::accept_forwarded_channel` (it checks the port) after counting it
/// against what the transport wrote (`StalledForwards`, A-018: an honest
/// connection answers each one, a stalled one writes nothing; a jump hop
/// refuses them through this budget). After a russh update, check its
/// `client::Handler` for a new `server_channel_open_*` default that accepts.
macro_rules! refuse_unrequested_channels {
    () => {
        $crate::ssh_connect::refuse_unrequested_channels!(except forwarded_tcpip);

        async fn server_channel_open_forwarded_tcpip(
            &mut self,
            _channel: ::russh::Channel<::russh::client::Msg>,
            _connected_address: &str,
            _connected_port: u32,
            _originator_address: &str,
            _originator_port: u32,
            _reply: ::russh::client::ChannelOpenHandle,
            _session: &mut ::russh::client::Session,
        ) -> Result<(), Self::Error> {
            self.unrequested.refuse().map_err(Into::into)
        }
    };
    (except forwarded_tcpip) => {
        async fn server_channel_open_session(
            &mut self,
            _channel: ::russh::Channel<::russh::client::Msg>,
            _reply: ::russh::client::ChannelOpenHandle,
            _session: &mut ::russh::client::Session,
        ) -> Result<(), Self::Error> {
            self.unrequested.refuse().map_err(Into::into)
        }

        async fn server_channel_open_x11(
            &mut self,
            _channel: ::russh::Channel<::russh::client::Msg>,
            _originator_address: &str,
            _originator_port: u32,
            _reply: ::russh::client::ChannelOpenHandle,
            _session: &mut ::russh::client::Session,
        ) -> Result<(), Self::Error> {
            self.unrequested.refuse().map_err(Into::into)
        }

        async fn server_channel_open_agent_forward(
            &mut self,
            _channel: ::russh::Channel<::russh::client::Msg>,
            _reply: ::russh::client::ChannelOpenHandle,
            _session: &mut ::russh::client::Session,
        ) -> Result<(), Self::Error> {
            self.unrequested.refuse().map_err(Into::into)
        }

        async fn server_channel_open_direct_tcpip(
            &mut self,
            _channel: ::russh::Channel<::russh::client::Msg>,
            _host_to_connect: &str,
            _port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            _reply: ::russh::client::ChannelOpenHandle,
            _session: &mut ::russh::client::Session,
        ) -> Result<(), Self::Error> {
            self.unrequested.refuse().map_err(Into::into)
        }

        async fn server_channel_open_direct_streamlocal(
            &mut self,
            _channel: ::russh::Channel<::russh::client::Msg>,
            _socket_path: &str,
            _reply: ::russh::client::ChannelOpenHandle,
            _session: &mut ::russh::client::Session,
        ) -> Result<(), Self::Error> {
            self.unrequested.refuse().map_err(Into::into)
        }

        async fn server_channel_open_forwarded_streamlocal(
            &mut self,
            _channel: ::russh::Channel<::russh::client::Msg>,
            _socket_path: &str,
            _reply: ::russh::client::ChannelOpenHandle,
            _session: &mut ::russh::client::Session,
        ) -> Result<(), Self::Error> {
            self.unrequested.refuse().map_err(Into::into)
        }

        /// `true`, so that `server_channel_open_unknown` counts and refuses
        /// it: with `false` russh refuses it itself, uncounted, and queues a
        /// second refusal for it from the dropped handle.
        async fn should_accept_unknown_server_channel(&mut self, _id: ::russh::ChannelId, _channel_type: &str) -> bool {
            true
        }

        async fn server_channel_open_unknown(
            &mut self,
            _channel: ::russh::Channel<::russh::client::Msg>,
            reply: ::russh::client::ChannelOpenHandle,
            _session: &mut ::russh::client::Session,
        ) -> Result<(), Self::Error> {
            reply.reject(::russh::ChannelOpenFailure::UnknownChannelType).await;
            self.unrequested.refuse().map_err(Into::into)
        }
    };
}
pub(crate) use refuse_unrequested_channels;

// ---------------------------------------------------------------------------
// The kill switch on every SSH transport (A-018)
// ---------------------------------------------------------------------------

/// How long a watcher that stopped watching (Disconnect, a lock, a reconnect)
/// waits for its connection's transport to end on its own, its goodbye sent,
/// before it ends it: longer than `end_session`'s whole chain (tunnels 15 s,
/// mirrors 5 s, Docker 3 s, for the primary and each dedicated connection).
/// Only a connection the server holds in a key exchange waits that long.
pub(crate) const AFTER_WATCH_BOUND: Duration = Duration::from_secs(120);

/// How long a goodbye may take to go out before what it rides on goes: a
/// monitor link's transport, a jump host under the connection it carries, a
/// lost session's jump host.
pub(crate) const GOODBYE_BOUND: Duration = Duration::from_secs(1);

/// A server can hold a key exchange open without end (russh has no key
/// exchange timeout, and `SSH_MSG_IGNORE` resets its timers); russh's loop
/// then sends nothing, not even a disconnect, and dropping its `Handle` does
/// not stop it. Every SSH transport is therefore wrapped in a `Killable`, and
/// its `KillGuard` ends it: a killed transport fails every read, so russh's
/// loop, which always reads, ends and frees what it held. The guard is held
/// from before the transport exists by whoever owns the connection's life
/// (the connect attempt, then its health watcher; a monitor's `Link`), and
/// kills when dropped, so an attempt given up anywhere ends its transport.
pub(crate) struct KillGuard {
    shared: Arc<KillShared>,
    wrapped: bool,
}

struct KillShared {
    state: std::sync::Mutex<KillState>,
    written: std::sync::atomic::AtomicU64,
    dropped: tokio::sync::watch::Sender<bool>,
}

#[derive(Default)]
struct KillState {
    killed: bool,
    read: Option<std::task::Waker>,
    write: Option<std::task::Waker>,
}

/// The bytes a transport has written so far (for `StalledForwards`).
#[derive(Clone)]
pub(crate) struct WriteCount(Arc<KillShared>);

impl WriteCount {
    pub(crate) fn bytes(&self) -> u64 {
        self.0.written.load(Ordering::SeqCst)
    }
}

impl KillGuard {
    pub(crate) fn new() -> KillGuard {
        KillGuard {
            shared: Arc::new(KillShared {
                state: std::sync::Mutex::new(KillState::default()),
                written: std::sync::atomic::AtomicU64::new(0),
                dropped: tokio::sync::watch::Sender::new(false),
            }),
            wrapped: false,
        }
    }

    /// What the transport this guard wraps has written.
    pub(crate) fn writes(&self) -> WriteCount {
        WriteCount(Arc::clone(&self.shared))
    }

    /// Wraps the transport this guard ends.
    pub(crate) fn wrap<S>(&mut self, inner: S) -> Killable<S> {
        self.wrapped = true;
        Killable { inner, shared: Arc::clone(&self.shared) }
    }

    /// Ends the transport now: its reads and writes fail from here on.
    pub(crate) fn kill(&self) {
        let (read, write) = {
            let mut state = self.shared.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            state.killed = true;
            (state.read.take(), state.write.take())
        };
        if let Some(w) = read {
            w.wake();
        }
        if let Some(w) = write {
            w.wake();
        }
    }
}

impl Drop for KillGuard {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Waits until the guard's transport has ended on its own (russh's task is
/// gone: a goodbye sent, or the server closed it), or `bound` has passed, then
/// ends it. A guard that never wrapped a transport does not wait.
pub(crate) async fn after_watching(guard: KillGuard, bound: Duration) {
    if guard.wrapped {
        let mut dropped = guard.shared.dropped.subscribe();
        let _ = tokio::time::timeout(bound, dropped.wait_for(|gone| *gone)).await;
    }
    drop(guard);
}

/// How long a connection found lost that still writes may go without
/// writing anything before Solanum ends it (`end_when_quiet`).
pub(crate) const QUIET_BOUND: Duration = Duration::from_secs(10);

/// Waits until the guard's transport has ended on its own, or has written
/// nothing during one `quiet` interval (so between one and two of them after
/// its last write), or `bound` has passed, then ends it. For a connection
/// found lost that still writes (A-018): a busy link the liveness check
/// misjudged keeps writing and keeps its transfers; a dead network goes quiet
/// once its socket is full, and a server that holds up a key exchange after
/// getting Solanum to write a message of it gets nothing more.
pub(crate) async fn end_when_quiet(guard: KillGuard, quiet: Duration, bound: Duration) {
    if guard.wrapped {
        let mut dropped = guard.shared.dropped.subscribe();
        let deadline = tokio::time::Instant::now() + bound;
        let mut last = guard.shared.written.load(Ordering::SeqCst);
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let step = quiet.min(deadline - now);
            if tokio::time::timeout(step, dropped.wait_for(|gone| *gone)).await.is_ok() {
                break;
            }
            let written = guard.shared.written.load(Ordering::SeqCst);
            if written == last {
                break;
            }
            last = written;
        }
    }
    drop(guard);
}

/// A transport its `KillGuard` can end (see `KillGuard`).
pub(crate) struct Killable<S> {
    inner: S,
    shared: Arc<KillShared>,
}

impl<S> Drop for Killable<S> {
    fn drop(&mut self) {
        self.shared.dropped.send_replace(true);
    }
}

fn killed() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "Solanum ended this connection")
}

/// Under the lock: refuses once killed, else keeps the task's waker, so a
/// kill that comes after this check wakes it.
fn register(shared: &KillShared, cx: &std::task::Context<'_>, read: bool) -> bool {
    let mut state = shared.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.killed {
        return false;
    }
    let slot = if read { &mut state.read } else { &mut state.write };
    if !slot.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
        *slot = Some(cx.waker().clone());
    }
    true
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Killable<S> {
    fn poll_read(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !register(&this.shared, cx, true) {
            return std::task::Poll::Ready(Err(killed()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Killable<S> {
    fn poll_write(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if !register(&this.shared, cx, false) {
            return std::task::Poll::Ready(Err(killed()));
        }
        let written = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &written {
            this.shared.written.fetch_add(*n as u64, Ordering::SeqCst);
        }
        written
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !register(&this.shared, cx, false) {
            return std::task::Poll::Ready(Err(killed()));
        }
        std::pin::Pin::new(&mut this.inner).poll_flush(cx)
    }

    /// Done at once once killed: russh awaits it before it drops its session,
    /// and through a jump host it is a send on a channel that can wait.
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !register(&this.shared, cx, false) {
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// How many `forwarded-tcpip` opens a session connection may get with not a
/// byte written meanwhile before Solanum ends it (A-018). An honest connection
/// writes each open's answer soon after (russh alternates its reads and its
/// queue of answers), so a flood of a busy remote tunnel never comes close;
/// during a key exchange the server holds up, russh writes nothing and keeps
/// every open's state, a few KiB each. An honest re-key brings about one
/// round trip of opens with nothing written: room enough here.
///
/// Below `MAX_CHANNELS` (russh 0.67): past that many channels russh refuses
/// the server's opens itself, before the handler sees them. During a held key
/// exchange its refusals wait unsent with everything else, and the connection
/// ends only once what the server sent meanwhile passes russh's limit
/// (`Error::Pending`: twice the larger of one window and what the open
/// channels may still receive) or the liveness check gives up. At 512,
/// Solanum's own check, with its own reason, cuts first while Solanum has
/// fewer than 512 channels of its own (`MAX_CHANNELS` counts those too).
pub(crate) const STALLED_FORWARD_LIMIT: u32 = 512;

/// Counts a session connection's `forwarded-tcpip` opens since its transport
/// last wrote anything.
pub(crate) struct StalledForwards {
    writes: WriteCount,
    seen: u64,
    count: u32,
    limit: u32,
}

impl StalledForwards {
    pub(crate) fn new(writes: WriteCount) -> Self {
        Self::with_limit(writes, STALLED_FORWARD_LIMIT)
    }

    pub(crate) fn with_limit(writes: WriteCount, limit: u32) -> Self {
        StalledForwards { writes, seen: 0, count: 0, limit }
    }

    /// One more `forwarded-tcpip`, whatever is done with it. Past the limit
    /// with nothing written, the error that ends the connection.
    pub(crate) fn note(&mut self) -> Result<(), russh::Error> {
        let now = self.writes.bytes();
        if now != self.seen {
            self.seen = now;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        if self.count > self.limit {
            return Err(russh::Error::IO(std::io::Error::other(format!(
                "the server sent {} forwarded connections while the connection could send nothing",
                self.limit
            ))));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Channels on an established connection (F-028)
// ---------------------------------------------------------------------------

/// Why a connection runs a plain terminal and nothing beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TerminalOnly {
    /// The server's "Terminal only" setting.
    Setting,
    /// Its identification string names a device with one channel per connection.
    ServerIdent,
    /// It refused a channel while it had given this connection only one.
    RefusedChannel,
}

impl TerminalOnly {
    /// What a feature beside the terminal answers on such a connection.
    pub(crate) fn refusal(self) -> &'static str {
        match self {
            TerminalOnly::Setting => "This server is set to terminal only: SFTP, live info and Docker are off for it.",
            TerminalOnly::ServerIdent | TerminalOnly::RefusedChannel => {
                "This host allows one channel per connection, and the terminal uses it: SFTP, live info and Docker are unavailable on it."
            }
        }
    }
}

/// The software names, in the identification string (RFC 4253 section 4.2,
/// `SSH-<protocol>-<software>`), of devices known to give one channel per
/// connection. Any other such device is found by its first refusal instead.
const ONE_CHANNEL_SOFTWARE: &[&str] = &["Cisco"];

/// Whether a server's identification string names such a device. IOS sends
/// `SSH-2.0-Cisco-1.25`, or `SSH-1.99-Cisco-1.25` with SSH 1 still enabled.
pub(crate) fn is_one_channel_server(ident: &[u8]) -> bool {
    let ident = String::from_utf8_lossy(ident);
    let mut parts = ident.trim_end().splitn(3, '-');
    let (Some("SSH"), Some(_protocol), Some(software)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let name = software.split(['-', '_', ' ']).next().unwrap_or_default();
    ONE_CHANNEL_SOFTWARE.contains(&name)
}

/// What one connection's server allows beside the terminal. Every channel for
/// a feature goes through `open_feature_channel`, so once this says terminal
/// only, nothing asks the server again: a refused channel disables the feature
/// for this connection and touches nothing else.
pub(crate) struct ChannelGate {
    /// Session channels the server has accepted on this connection.
    accepted: AtomicU32,
    limit: watch::Sender<Option<TerminalOnly>>,
}

impl Default for ChannelGate {
    fn default() -> Self {
        ChannelGate::new(false)
    }
}

impl ChannelGate {
    /// `terminal_only`: the server's setting.
    pub(crate) fn new(terminal_only: bool) -> Self {
        let limit = terminal_only.then_some(TerminalOnly::Setting);
        ChannelGate { accepted: AtomicU32::new(0), limit: watch::channel(limit).0 }
    }

    pub(crate) fn limit(&self) -> Option<TerminalOnly> {
        *self.limit.borrow()
    }

    /// Told when the limit is set, for a window to hear about it.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<TerminalOnly>> {
        self.limit.subscribe()
    }

    /// The first reason found stays. True when this call set it.
    fn set_limit(&self, why: TerminalOnly) -> bool {
        self.limit.send_if_modified(|limit| {
            let unset = limit.is_none();
            if unset {
                *limit = Some(why);
            }
            unset
        })
    }

    /// The identification string, known once the key exchange is done. True
    /// when it just made this connection terminal only.
    pub(crate) fn note_server_ident(&self, ident: &[u8]) -> bool {
        is_one_channel_server(ident) && self.set_limit(TerminalOnly::ServerIdent)
    }

    /// A refusal says "one channel per connection" only while the server has
    /// accepted exactly one. With none, there is no channel a limit could be
    /// counting. With more, the server has shown it can do better: this is
    /// `MaxSessions` or a passing shortage on a normal host, whose features
    /// must keep working once it has passed.
    fn note_refused(&self) {
        if self.accepted.load(Ordering::SeqCst) == 1 {
            self.set_limit(TerminalOnly::RefusedChannel);
        }
    }
}

/// One SSH connection after its login, as everything that uses it shares it
/// (A-004). Every russh method from here on takes `&self` and queues a message
/// for the connection's own task, so nothing waits for another caller's round
/// trip to the server: a tunnel's opens, a remote forward's request, the
/// liveness probe and the goodbye go out whatever else is waiting on it (all
/// still pass through russh's own queue). The one thing that still goes one at
/// a time is opening a session channel (`open_counted`): the channel gate
/// reads "the server had accepted exactly one" from the order of the answers.
/// The handle stays private, so nothing can hold the connection across a
/// server's round trip.
pub struct Conn<H: client::Handler> {
    handle: client::Handle<H>,
    session_opens: Mutex<()>,
    /// One permit per `direct-tcpip` open the server has not answered yet.
    direct_waiting: Arc<Semaphore>,
}

/// `direct-tcpip` opens of one connection that may wait on the server at
/// once. russh keeps each until the server answers it or the connection ends,
/// even once nobody waits for it, so without a limit a server that never
/// answers would have every tunnel connection made through it kept for the
/// rest of the session (one at a time they came one per 10 s at most). Past
/// it an open is refused at once. Far above honest use: an open is answered
/// in a round trip, or when the server's own connect to the target fails
/// (about two minutes for a host that does not answer).
pub(crate) const MAX_WAITING_DIRECT_OPENS: usize = 1024;

/// Why a `direct-tcpip` open gave no channel.
#[derive(Debug)]
pub(crate) enum DirectOpenError {
    /// The server refused it, or the connection ended.
    Failed(russh::Error),
    /// No answer within the caller's wait (the open goes on: `Conn::open_direct_tcpip`).
    TimedOut(Duration),
    /// `MAX_WAITING_DIRECT_OPENS` opens wait on the server already.
    TooMany,
}

impl std::fmt::Display for DirectOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DirectOpenError::Failed(e) => write!(f, "{e}"),
            DirectOpenError::TimedOut(limit) => write!(f, "channel open timed out after {limit:?}"),
            DirectOpenError::TooMany => write!(f, "{MAX_WAITING_DIRECT_OPENS} tunnel connections are already waiting for the server to answer"),
        }
    }
}

impl<H: client::Handler> Conn<H> {
    pub(crate) fn new(handle: client::Handle<H>) -> Self {
        Self::with_direct_limit(handle, MAX_WAITING_DIRECT_OPENS)
    }

    fn with_direct_limit(handle: client::Handle<H>, waiting: usize) -> Self {
        Conn { handle, session_opens: Mutex::new(()), direct_waiting: Arc::new(Semaphore::new(waiting)) }
    }

    /// Whether the connection has ended (its russh task stopped).
    pub(crate) fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Asks the server to listen for a remote forward. Unbounded: the caller
    /// bounds it. russh matches the replies to global requests in the order
    /// it sent them, so requests may wait side by side.
    pub(crate) async fn tcpip_forward(&self, bind: &str, port: u32) -> Result<u32, russh::Error> {
        self.handle.tcpip_forward(bind, port).await
    }

    pub(crate) async fn cancel_tcpip_forward(&self, bind: &str, port: u32) -> Result<(), russh::Error> {
        self.handle.cancel_tcpip_forward(bind, port).await
    }

    /// A `keepalive@openssh.com` request that wants a reply (`probe_alive`).
    pub(crate) async fn ping(&self) -> Result<(), russh::Error> {
        self.handle.send_ping().await
    }

    /// Queues the goodbye (`SSH_MSG_DISCONNECT`); russh's task writes it and ends.
    pub(crate) async fn disconnect(&self) -> Result<(), russh::Error> {
        self.handle.disconnect(russh::Disconnect::ByApplication, "", "").await
    }

    /// The handle itself, for tests that look at what russh does.
    #[cfg(test)]
    pub(crate) fn raw(&self) -> &client::Handle<H> {
        &self.handle
    }
}

impl<H: client::Handler + 'static> Conn<H> {
    /// A `direct-tcpip` channel (a tunnel's connection), waited for `limit`.
    /// The open itself goes on in a task of its own until the server answers
    /// it or the connection ends, holding one of `MAX_WAITING_DIRECT_OPENS`
    /// permits while russh keeps it, and closes a channel confirmed after the
    /// caller stopped waiting: neither the server nor the target keeps that
    /// connection for the rest of the session.
    pub(crate) async fn open_direct_tcpip(
        self: &Arc<Self>,
        target: (&str, u32),
        peer: (&str, u32),
        limit: Duration,
    ) -> Result<russh::Channel<client::Msg>, DirectOpenError> {
        let Ok(waiting) = Arc::clone(&self.direct_waiting).try_acquire_owned() else {
            return Err(DirectOpenError::TooMany);
        };
        let (answer_tx, answer_rx) = tokio::sync::oneshot::channel();
        let conn = Arc::clone(self);
        let (host, port, from, from_port) = (target.0.to_string(), target.1, peer.0.to_string(), peer.1);
        tokio::spawn(async move {
            let opened = conn.handle.channel_open_direct_tcpip(host, port, from, from_port).await;
            drop((waiting, conn));
            if let Err(Ok(late)) = answer_tx.send(opened) {
                close_unread(late);
            }
        });
        let mut answer = Answer(answer_rx);
        match tokio::time::timeout(limit, &mut answer.0).await {
            Ok(Ok(Ok(channel))) => Ok(channel),
            Ok(Ok(Err(e))) => Err(DirectOpenError::Failed(e)),
            // No answer in time (or the task ended without one: a panic).
            // `answer` closes a channel that came just now or comes later.
            Ok(Err(_)) | Err(_) => Err(DirectOpenError::TimedOut(limit)),
        }
    }
}

/// The caller's end of a `direct-tcpip` open. However its wait ends (the
/// answer, the timeout, or the caller's future dropped, as a tunnel's Stop
/// drops it), a channel the open's task sent and nobody took is closed, not
/// left open on the server. Once closed here, the task's own send fails and
/// it closes a later channel itself.
struct Answer(tokio::sync::oneshot::Receiver<Result<russh::Channel<client::Msg>, russh::Error>>);

impl Drop for Answer {
    fn drop(&mut self) {
        self.0.close();
        if let Ok(Ok(channel)) = self.0.try_recv() {
            close_unread(channel);
        }
    }
}

/// Closes a channel nobody will read. Its reader goes first: russh's task hands
/// each message that is not data (an end of file, an exit status, a reply;
/// since 0.67 data joins what waits, up to the window) to its channel and
/// waits for room there, so a reader kept but not read while the close waits
/// for room in russh's queue (which only that task empties) would stop the
/// whole connection, where even the kill guard cannot reach it (it ends only a
/// transport that is being read). Dropping the reader also frees what it left
/// unread (the vendored russh's first change).
fn close_unread(channel: russh::Channel<client::Msg>) {
    let (read, write) = channel.split();
    drop(read);
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            let _ = write.close().await;
        });
    }
}

/// Opens a session channel on a shared connection and records the answer.
/// Session channels open one at a time (`Conn`), and each open is bounded: a
/// server that never confirms must not keep the others waiting for long.
/// Nothing else waits for it.
async fn open_counted<H: client::Handler>(
    conn: &Conn<H>,
    gate: &ChannelGate,
    limit: Duration,
) -> Result<russh::Channel<client::Msg>, String> {
    let _turn = conn.session_opens.lock().await;
    match tokio::time::timeout(limit, conn.handle.channel_open_session()).await {
        Ok(Ok(channel)) => {
            gate.accepted.fetch_add(1, Ordering::SeqCst);
            Ok(channel)
        }
        Ok(Err(e)) => {
            if matches!(e, russh::Error::ChannelOpenFailure(_)) {
                gate.note_refused();
                if let Some(why @ (TerminalOnly::ServerIdent | TerminalOnly::RefusedChannel)) = gate.limit() {
                    return Err(why.refusal().to_string());
                }
            }
            Err(e.to_string())
        }
        Err(_) => Err(format!("the server did not open a session channel within {} seconds", limit.as_secs())),
    }
}

/// The channel of a terminal tab. It is asked for whatever the gate says: the
/// terminal is the one thing a limited host does, and a refusal only fails this
/// tab.
pub(crate) async fn open_terminal_channel<H: client::Handler>(
    conn: &Conn<H>,
    gate: &ChannelGate,
) -> Result<russh::Channel<client::Msg>, String> {
    open_counted(conn, gate, CHANNEL_OPEN_TIMEOUT).await
}

/// The channel of a feature beside the terminal (SFTP, an Info probe, a Docker
/// command). A connection known to be terminal only gets its refusal here,
/// without asking the server.
pub(crate) async fn open_feature_channel<H: client::Handler>(
    conn: &Conn<H>,
    gate: &ChannelGate,
) -> Result<russh::Channel<client::Msg>, String> {
    if let Some(why) = gate.limit() {
        return Err(why.refusal().to_string());
    }
    open_counted(conn, gate, CHANNEL_OPEN_TIMEOUT).await
}

/// A channel for a test that is not about the gate.
#[cfg(test)]
pub(crate) async fn open_session_channel<H: client::Handler>(
    conn: &Conn<H>,
) -> Result<russh::Channel<client::Msg>, String> {
    open_session_channel_within(conn, CHANNEL_OPEN_TIMEOUT).await
}

#[cfg(test)]
pub(crate) async fn open_session_channel_within<H: client::Handler>(
    conn: &Conn<H>,
    limit: Duration,
) -> Result<russh::Channel<client::Msg>, String> {
    open_counted(conn, &ChannelGate::default(), limit).await
}

/// How a connection ended, as its handler saw it (`ClientHandler::disconnected`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConnectionEnd {
    /// The server said goodbye (`SSH_MSG_DISCONNECT`): its reason code and its
    /// own text, made visible.
    Goodbye { code: String, message: String },
    /// The other end closed the network connection without a goodbye: what a
    /// Cisco switch does after `exit` ("early eof").
    Closed,
    /// The server presented another host key at a re-key, and russh ended the
    /// connection (`Handler::check_server_key_rekey`'s verdict: `Error::UnknownKey`,
    /// which an established connection gets from nothing else: Solanum's
    /// handlers advertise no certificates). The server's end: no reconnect by
    /// itself, so the "key CHANGED" question comes only when the user asks.
    HostKeyChangedAtRekey,
    /// Anything else (a reset, a keepalive timeout, a protocol error), in words.
    Failed(String),
}

/// Whether the host key a server presents at a re-key is the one this
/// connection trusted: the same key, compared by its data. russh's own rule
/// (the default `check_server_key_rekey`); never a question in the middle
/// of a session.
pub(crate) fn rekey_key_verdict(presented: &russh::keys::PublicKeyOrCertificate, previous: &russh::keys::PublicKeyOrCertificate) -> bool {
    presented == previous
}

impl ConnectionEnd {
    pub(crate) fn from_reason(reason: &client::DisconnectReason<russh::Error>) -> Self {
        use client::DisconnectReason::{Error, ReceivedDisconnect};
        match reason {
            ReceivedDisconnect(info) => ConnectionEnd::Goodbye {
                code: format!("{:?}", info.reason_code),
                message: crate::open_guard::visible_text(&info.message),
            },
            Error(russh::Error::Disconnect) => ConnectionEnd::Closed,
            Error(russh::Error::IO(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => ConnectionEnd::Closed,
            Error(russh::Error::KeepaliveTimeout) => ConnectionEnd::Failed("the server stopped answering keepalives".to_string()),
            Error(russh::Error::UnknownKey) => ConnectionEnd::HostKeyChangedAtRekey,
            Error(e) => ConnectionEnd::Failed(format!("the connection failed: {e}")),
        }
    }

    /// Whether the server ended the session rather than the network losing
    /// it (N-028). A goodbye is always the server's. A plain close is too on a
    /// direct connection: a link that dies gives a reset or silence, not an
    /// orderly close. Through a proxy or a jump host the close may come from
    /// the hop when the path behind it breaks, so there it is a network problem.
    pub(crate) fn by_server(&self, direct: bool) -> bool {
        match self {
            ConnectionEnd::Goodbye { .. } => true,
            ConnectionEnd::Closed => direct,
            ConnectionEnd::HostKeyChangedAtRekey => true,
            ConnectionEnd::Failed(_) => false,
        }
    }

    /// In words, for the log and the banner.
    pub(crate) fn describe(&self, direct: bool) -> String {
        match self {
            ConnectionEnd::Goodbye { code, message } if message.is_empty() => format!("the server ended the connection ({code})"),
            ConnectionEnd::Goodbye { code, message } => format!("the server ended the connection ({code}: {message})"),
            ConnectionEnd::Closed if direct => "the server closed the connection".to_string(),
            ConnectionEnd::Closed => "the connection was closed at the other end".to_string(),
            ConnectionEnd::HostKeyChangedAtRekey => "the server presented a different host key during a key re-exchange, and Solanum ended the connection; check the server's key before reconnecting".to_string(),
            ConnectionEnd::Failed(why) => why.clone(),
        }
    }
}

/// What the health watcher reports when a connection ended: the reason, and
/// whether the server ended the session (no auto-reconnect; R logs in again)
/// rather than the network losing it. `transport_closed`: the connection ended
/// (otherwise the liveness probes gave up on it); `direct`: no proxy or jump
/// host in between.
pub(crate) fn connection_end_report(transport_closed: bool, end: Option<&ConnectionEnd>, direct: bool) -> (String, bool) {
    if !transport_closed {
        return (
            "Connection lost: the server did not answer two liveness probes in a row, so Solanum gave up on this connection".to_string(),
            false,
        );
    }
    match end {
        Some(end) if end.by_server(direct) => (end.describe(direct), true),
        Some(end) => (format!("Connection lost: {}", end.describe(direct)), false),
        None => ("Connection lost: the connection closed".to_string(), false),
    }
}

/// Whether an established connection still answers (F-027). It sends a
/// `keepalive@openssh.com` global request asking for a reply, as OpenSSH's
/// `ServerAliveInterval` does: any reply, success or failure, proves the
/// link. Only silence within `limit` or a closed connection counts against
/// it. The old probe opened a session channel, which used up one of the
/// server's `MaxSessions` slots and read a "too many sessions" refusal as a
/// dead link. (A connection that ends while the request waits also returns
/// here as answered; the watcher's `is_closed()` check sees it next.) It waits
/// for nothing but the reply: not for a channel open on its way (A-004).
pub(crate) async fn probe_alive<H: client::Handler>(conn: &Conn<H>, limit: Duration) -> bool {
    matches!(tokio::time::timeout(limit, conn.ping()).await, Ok(Ok(())))
}

/// How long ending one connection may take when the profile is closed.
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Ends connections with an explicit SSH disconnect, all at once, each within
/// `limit`. Dropping our handle is not
/// enough: anything still holding one of its channels (a transfer, a log
/// stream) would keep the transport up until it lets go (F-013, F-041).
/// The connections of `SshState`, generic over the handler so tests can use
/// their own.
type Connections<H> = Mutex<std::collections::HashMap<String, Arc<Conn<H>>>>;
type JumpConnections<H> = Mutex<std::collections::HashMap<String, client::Handle<H>>>;

/// What the health watcher's "connection lost" took out of the maps.
pub(crate) enum Lost<H: client::Handler> {
    /// A reconnect registered another connection meanwhile: everything is
    /// left to that one.
    Superseded,
    /// Removed, with the jump host's connection that carried it, if any, for
    /// the caller to close.
    Removed(Option<client::Handle<H>>),
}

/// Removes `id`'s connection if it is still `ours`, and in the same locked
/// step the jump host's connection that carried it, so the bastion does not
/// stay logged in after its session (R-004). `also` runs there too, for the
/// maps kept beside it (server identity, channel gate). The jump handle is
/// registered under the same lock (`initiate_connection`), so the one found
/// here is always the lost connection's.
pub(crate) async fn take_lost_connection<H: client::Handler>(
    connections: &Connections<H>,
    jumps: &JumpConnections<H>,
    id: &str,
    ours: &Arc<Conn<H>>,
    also: impl FnOnce(),
) -> Lost<H> {
    let mut conns = connections.lock().await;
    match conns.get(id) {
        Some(current) if Arc::ptr_eq(current, ours) => {
            conns.remove(id);
            also();
            Lost::Removed(jumps.lock().await.remove(id))
        }
        _ => Lost::Superseded,
    }
}

pub(crate) async fn close_handles<H: client::Handler + 'static>(handles: Vec<Arc<Conn<H>>>, limit: Duration) {
    let mut closing = tokio::task::JoinSet::new();
    for conn in handles {
        closing.spawn(async move {
            let _ = tokio::time::timeout(limit, conn.disconnect()).await;
        });
    }
    while closing.join_next().await.is_some() {}
}

/// Ends connections, then the jump hosts they ride on. A goodbye is only
/// queued, and a target's goes out through its jump host: closed together,
/// the hop could end first, and the target's server saw its connection cut
/// instead of a disconnect. So the hops wait until every target's russh loop
/// has written its goodbye (into the hop's channel, ahead of the hop's own)
/// and ended, `GOODBYE_BOUND` at most.
pub(crate) async fn close_targets_then_hops<H: client::Handler + 'static>(
    targets: Vec<Arc<Conn<H>>>,
    hops: Vec<Arc<Conn<H>>>,
    limit: Duration,
) {
    if hops.is_empty() {
        return close_handles(targets, limit).await;
    }
    let watched: Vec<_> = targets.iter().map(Arc::clone).collect();
    close_handles(targets, limit).await;
    let _ = tokio::time::timeout(GOODBYE_BOUND, async {
        for conn in &watched {
            while !conn.is_closed() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    })
    .await;
    close_handles(hops, limit).await;
}

// ---------------------------------------------------------------------------
// TCP (F-077)
// ---------------------------------------------------------------------------

/// Why reaching a host over TCP failed.
#[derive(Debug)]
pub(crate) enum TcpConnectError {
    /// The name did not resolve, or not in time.
    Resolve(String),
    /// The last address tried refused or failed.
    Failed(std::io::Error),
    /// No address answered in time.
    TimedOut { tried: usize, budget: Duration },
}

/// Puts the resolver's addresses in the order to try them: families taking
/// turns, starting with the resolver's first choice (RFC 8305), so one family
/// that black-holes cannot use up the whole budget.
pub(crate) fn interleave_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = addrs.first().copied() else {
        return addrs;
    };
    let (mut lead, mut other): (std::collections::VecDeque<SocketAddr>, std::collections::VecDeque<SocketAddr>) =
        addrs.into_iter().partition(|a| a.is_ipv6() == first.is_ipv6());
    let mut out = Vec::with_capacity(lead.len() + other.len());
    loop {
        match (lead.pop_front(), other.pop_front()) {
            (None, None) => return out,
            (a, b) => out.extend(a.into_iter().chain(b)),
        }
    }
}

/// Tries `addrs` in order within `budget`. Each address gets at most
/// `per_address` while others are left; the last one gets what remains.
pub(crate) async fn try_addresses<T, F, Fut>(
    addrs: &[SocketAddr],
    budget: Duration,
    per_address: Duration,
    connect: F,
) -> Result<T, TcpConnectError>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = std::io::Result<T>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    let (mut tried, mut last_error, mut last_timed_out) = (0, None, false);
    for (i, addr) in addrs.iter().enumerate() {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            last_timed_out = true;
            break;
        }
        let limit = if i + 1 == addrs.len() { left } else { left.min(per_address) };
        tried += 1;
        match tokio::time::timeout(limit, connect(*addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => {
                last_error = Some(e);
                last_timed_out = false;
            }
            Err(_) => last_timed_out = true,
        }
    }
    match last_error {
        Some(e) if !last_timed_out => Err(TcpConnectError::Failed(e)),
        _ => Err(TcpConnectError::TimedOut { tried, budget }),
    }
}

/// Resolves `host`, then connects to its addresses one after the other
/// (families interleaved), each with its own timeout inside one overall
/// budget (F-077): a broken IPv6 route no longer uses up the time an IPv4
/// address would have answered in.
pub(crate) async fn connect_tcp(host: &str, port: u16) -> Result<tokio::net::TcpStream, TcpConnectError> {
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(found)) => found.collect(),
        Ok(Err(e)) => return Err(TcpConnectError::Resolve(e.to_string())),
        Err(_) => return Err(TcpConnectError::Resolve(format!("no answer within {} seconds", DNS_TIMEOUT.as_secs()))),
    };
    if addrs.is_empty() {
        return Err(TcpConnectError::Resolve("no address found".into()));
    }
    try_addresses(&interleave_families(addrs), CONNECT_BUDGET, PER_ADDRESS_TIMEOUT, tokio::net::TcpStream::connect).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_test_server::*;
    use std::sync::Arc;

    fn plain_config() -> Arc<client::Config> {
        Arc::new(build_ssh_client_config(&AlgorithmPolicy::default()))
    }

    /// R-004: when the watcher finds a connection lost, the jump host's
    /// connection that carried it goes too (it stayed logged in until the tab
    /// closed), and a connection a reconnect registered meanwhile is left
    /// alone, with its jump host.
    #[tokio::test]
    async fn a_lost_connection_takes_its_jump_host_with_it() {
        // An async fn, not a closure: a russh Handle is itself a future (it
        // ends with the session), which clippy's async_yields_async flags in
        // an async block.
        async fn bastion() -> client::Handle<TestClient> {
            let (mut handle, _) = handshaken(Script::default()).await;
            assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
            handle
        }
        let (primary, _) = logged_in(Script::default()).await;
        let (newer, _) = logged_in(Script::default()).await;
        let conns: Connections<TestClient> = Mutex::new(Default::default());
        let jumps: JumpConnections<TestClient> = Mutex::new(Default::default());

        conns.lock().await.insert("s1".into(), Arc::clone(&newer));
        jumps.lock().await.insert("s1".into(), bastion().await);
        let mut touched = false;
        let lost = take_lost_connection(&conns, &jumps, "s1", &primary, || touched = true).await;
        assert!(matches!(lost, Lost::Superseded) && !touched, "a newer connection is not ours to remove");
        assert!(conns.lock().await.contains_key("s1") && jumps.lock().await.contains_key("s1"));

        conns.lock().await.insert("s1".into(), Arc::clone(&primary));
        let lost = take_lost_connection(&conns, &jumps, "s1", &primary, || touched = true).await;
        assert!(touched);
        assert!(conns.lock().await.is_empty(), "the lost connection stays registered");
        assert!(jumps.lock().await.is_empty(), "the jump host's connection outlives its session");
        let Lost::Removed(Some(jump)) = lost else { panic!("the jump host's connection was not handed back to be closed") };
        let jump = Arc::new(Conn::new(jump));
        close_handles(vec![Arc::clone(&jump)], CLOSE_TIMEOUT).await;
        assert!(jump.is_closed());
    }

    fn names(keys: &[Algorithm]) -> Vec<String> {
        keys.iter().map(|a| a.to_string()).collect()
    }

    /// F-029/F-076: trusted key types first, in their usual order; SHA-1
    /// `ssh-rsa` only with the legacy setting, and then last.
    #[test]
    fn host_key_types_on_file_are_asked_for_first() {
        let default = names(&host_key_order(&AlgorithmPolicy::default()));
        assert_eq!(default[0], "ssh-ed25519");
        assert!(!default.contains(&"ssh-rsa".to_string()));

        let ecdsa = names(&host_key_order(&AlgorithmPolicy {
            known_key_types: vec!["ecdsa-sha2-nistp256".into()],
            ..AlgorithmPolicy::default()
        }));
        assert_eq!(ecdsa[0], "ecdsa-sha2-nistp256");
        assert_eq!(ecdsa[1], "ssh-ed25519");
        assert_eq!(ecdsa.len(), default.len());

        let rsa = AlgorithmPolicy { known_key_types: vec!["ssh-rsa".into()], ..AlgorithmPolicy::default() };
        assert_eq!(names(&host_key_order(&rsa))[..2], ["rsa-sha2-512", "rsa-sha2-256"]);
        let rsa_legacy = AlgorithmPolicy { legacy: true, ..rsa };
        assert_eq!(names(&host_key_order(&rsa_legacy))[..3], ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]);
        assert_eq!(names(&host_key_order(&AlgorithmPolicy { legacy: true, ..AlgorithmPolicy::default() })).last().unwrap(), "ssh-rsa");
    }

    #[test]
    fn negotiated_legacy_algorithms_are_named() {
        assert!(weak_algorithms("curve25519-sha256", "ssh-ed25519", ["hmac-sha2-256", "hmac-sha2-256"]).is_empty());
        assert!(weak_algorithms("curve25519-sha256", "rsa-sha2-512", ["none", "none"]).is_empty());
        assert_eq!(
            weak_algorithms("diffie-hellman-group14-sha1", "ssh-rsa", ["hmac-sha1", "hmac-sha1"]),
            ["diffie-hellman-group14-sha1", "ssh-rsa", "hmac-sha1"]
        );
    }

    #[test]
    fn a_server_offering_only_legacy_algorithms_is_recognised() {
        let no_common = |theirs: &[&str]| russh::Error::NoCommonAlgo {
            kind: russh::AlgorithmKind::Kex,
            ours: vec!["curve25519-sha256".into()],
            theirs: theirs.iter().map(|s| s.to_string()).collect(),
        };
        assert_eq!(
            legacy_only_offer(&no_common(&["diffie-hellman-group1-sha1", "kex-strict-s-v00@openssh.com"])),
            Some(vec!["diffie-hellman-group1-sha1".to_string()])
        );
        assert_eq!(legacy_only_offer(&no_common(&["sntrup761x25519-sha512"])), None);
        assert_eq!(legacy_only_offer(&russh::Error::UnknownKey), None);
    }

    /// F-029: a host trusted with its ECDSA key is asked for that key, not
    /// for the ed25519 key it also has.
    #[tokio::test]
    async fn the_trusted_key_type_is_negotiated() {
        for (known, expected) in [(vec![], "ssh-ed25519"), (vec!["ecdsa-sha2-nistp256".to_string()], "ecdsa-sha2-nistp256")] {
            let served = serve(Script::default(), vec![ed25519_key(1), ecdsa_key()]);
            let (handler, offered) = TestClient::new();
            let policy = AlgorithmPolicy { known_key_types: known, ..AlgorithmPolicy::default() };
            let _handle = client::connect_stream(Arc::new(build_ssh_client_config(&policy)), served.stream, handler)
                .await
                .expect("handshake");
            assert_eq!(offered.lock().unwrap().as_slice(), [expected]);
        }
    }

    /// F-026: a user who takes three times the budget to approve the host key
    /// still gets connected; the budget only counts network time. On tokio's
    /// paused clock (A-010): the handshake's own work costs no time, so a
    /// loaded machine cannot use up the budget before the prompt opens.
    #[tokio::test(start_paused = true)]
    async fn a_slow_answer_to_the_host_key_prompt_does_not_expire_the_handshake() {
        let budget = Duration::from_millis(300);
        let served = serve(Script::default(), vec![ed25519_key(1)]);
        let (mut handler, _) = TestClient::new();
        let (prompt_tx, prompt_rx) = watch::channel(false);
        handler.answer_after = Some((budget * 3, Arc::new(prompt_tx)));
        let res = handshake_within(
            client::connect_stream(plain_config(), served.stream, handler),
            budget,
            Duration::from_millis(500),
            prompt_rx,
        )
        .await;
        let mut handle = res.expect("not cut off while the prompt was open").expect("handshake");
        assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
    }

    /// A server that never gets going still runs into the budget.
    #[tokio::test]
    async fn a_silent_server_still_times_out() {
        let (handler, _) = TestClient::new();
        let (_prompt_tx, prompt_rx) = watch::channel(false);
        let started = std::time::Instant::now();
        let res = handshake_within(
            client::connect_stream(plain_config(), serve_silence(), handler),
            Duration::from_millis(300),
            Duration::from_millis(300),
            prompt_rx,
        )
        .await;
        assert_eq!(res.err(), Some(HandshakeTimedOut));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// The clock stops while the prompt is open and resumes with what was
    /// left, but never with less than the grace. On tokio's paused clock, so
    /// that a loaded machine cannot make both deadlines due at once (A-010).
    #[tokio::test(start_paused = true)]
    async fn the_clock_resumes_after_the_prompt_with_at_least_the_grace() {
        for (grace_ms, finishes) in [(400, true), (50, false)] {
            let (prompt_tx, prompt_rx) = watch::channel(false);
            let prompt_tx = Arc::new(prompt_tx);
            let flag = Arc::clone(&prompt_tx);
            // Opens the prompt at once for 600 ms, then needs 200 ms more.
            let work = async move {
                {
                    let _open = PromptOpen::new(&flag);
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            };
            let res = handshake_within(work, Duration::from_millis(100), Duration::from_millis(grace_ms), prompt_rx).await;
            assert_eq!(res.is_ok(), finishes, "grace {grace_ms} ms");
        }
    }

    // --- authentication (F-028, C4, N-013) ---

    /// Answers every keyboard-interactive round the same way (or never).
    struct Prompter {
        answer: Option<Vec<String>>,
        never: bool,
        asked: std::sync::atomic::AtomicUsize,
    }

    impl Prompter {
        fn answering(answer: Option<&str>) -> Self {
            Prompter { answer: answer.map(|a| vec![a.to_string()]), never: false, asked: Default::default() }
        }
        fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl KbiPrompter for Prompter {
        fn ask(&self, _round: KbiRound) -> impl Future<Output = Option<Vec<String>>> + Send {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (answer, never) = (self.answer.clone(), self.never);
            async move {
                if never {
                    std::future::pending::<()>().await;
                }
                answer
            }
        }
    }

    async fn handshaken(script: Script) -> (client::Handle<TestClient>, Arc<std::sync::Mutex<Seen>>) {
        let served = serve(script, vec![ed25519_key(1)]);
        let (handler, _) = TestClient::new();
        let handle = client::connect_stream(plain_config(), served.stream, handler).await.expect("handshake");
        (handle, served.seen)
    }

    fn creds(key: Option<PrivateKey>, password: Option<&str>) -> Credentials {
        Credentials {
            key_login: key.is_some(),
            key: key.map(Arc::new),
            key_problem: None,
            password: password.map(str::to_string),
            password_can_be_typed: true,
            allow_sha1_rsa: false,
        }
    }

    fn quick() -> AuthLimits {
        AuthLimits { reply: Duration::from_secs(2), answer: Duration::from_secs(2), ..AuthLimits::default() }
    }

    const NO_LOG: &(dyn Fn(&str, &str) + Sync) = &|_: &str, _: &str| {};

    async fn login(script: Script, creds: Credentials, prompter: Option<&Prompter>) -> (Result<(), AuthFailure>, Arc<std::sync::Mutex<Seen>>) {
        let (mut handle, seen) = handshaken(script).await;
        let res = tokio::time::timeout(
            Duration::from_secs(20),
            authenticate(&mut handle, USER, creds, prompter, quick(), NO_LOG),
        )
        .await
        .expect("the login itself must end");
        (res, seen)
    }

    /// The reason of a login that ended without success through no fault of
    /// the link: refused, or not answerable by this side.
    fn refused(res: Result<(), AuthFailure>) -> String {
        match res {
            Err(AuthFailure::Refused(reason) | AuthFailure::Unanswerable(reason)) => reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_password_login_succeeds_and_a_wrong_password_is_refused() {
        let (res, _) = login(Script::default(), creds(None, Some(PASSWORD)), None).await;
        assert!(res.is_ok());
        let (res, seen) = login(Script::default(), creds(None, Some("wrong")), None).await;
        assert!(refused(res).contains("Authentication rejected"));
        assert_eq!(seen.lock().unwrap().passwords, ["wrong"]);
    }

    /// F-028: a server that answers every round with another empty round is
    /// given up on after three in a row, instead of looping forever.
    #[tokio::test]
    async fn empty_keyboard_interactive_rounds_end_the_login() {
        let script = Script { steps: vec![MethodKind::KeyboardInteractive], kbi: Kbi::EmptyRoundsForever, ..Script::default() };
        let prompter = Prompter::answering(Some("x"));
        let (res, seen) = login(script, creds(None, None), Some(&prompter)).await;
        assert!(refused(res).contains("without a question"));
        assert_eq!(seen.lock().unwrap().kbi_rounds, KBI_MAX_EMPTY_ROUNDS + 1);
        assert_eq!(prompter.asked(), 0, "nothing to ask the user");
    }

    /// F-028: questions without end stop after the round cap.
    #[tokio::test]
    async fn endless_keyboard_interactive_questions_stop_at_the_cap() {
        let script = Script { steps: vec![MethodKind::KeyboardInteractive], kbi: Kbi::PromptsForever, ..Script::default() };
        let prompter = Prompter::answering(Some("123456"));
        let (res, _) = login(script, creds(None, None), Some(&prompter)).await;
        assert!(refused(res).contains("more than 8 rounds"));
        assert_eq!(prompter.asked(), KBI_MAX_ROUNDS);
    }

    /// F-028: a server that never answers the login request is given up on.
    #[tokio::test]
    async fn a_server_that_never_answers_the_login_is_given_up_on() {
        let (mut handle, _) = handshaken(Script { stall_auth: true, ..Script::default() }).await;
        let limits = AuthLimits { reply: Duration::from_millis(300), ..quick() };
        let started = std::time::Instant::now();
        let res = authenticate(&mut handle, USER, creds(None, Some(PASSWORD)), None::<&Prompter>, limits, NO_LOG).await;
        assert!(matches!(res, Err(AuthFailure::TimedOut(_))), "{res:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// N-013: a connection that drops during login is not a wrong password.
    #[tokio::test]
    async fn a_connection_lost_during_login_is_not_a_refusal() {
        let (res, _) = login(Script { drop_on_auth: true, ..Script::default() }, creds(None, Some(PASSWORD)), None).await;
        assert!(matches!(res, Err(AuthFailure::Ssh(_))), "{res:?}");
    }

    // russh's own server reports `partial_success` only after a
    // keyboard-interactive step (it clears the flag after publickey and
    // password), so the key-first multi-step logins are covered against
    // OpenSSH in the live tests (:2205, :2206); here partial success comes
    // from keyboard-interactive.

    /// C4: the key is accepted as one step and the typed password completes
    /// the login (the server lists only `password` after the key).
    #[tokio::test]
    async fn a_key_and_then_a_password_log_in() {
        let user_key = ed25519_key(9);
        let script = Script {
            steps: vec![MethodKind::PublicKey, MethodKind::Password],
            user_key: Some(user_key.public_key().clone()),
            ..Script::default()
        };
        let (res, seen) = login(script, creds(Some(user_key), Some(PASSWORD)), None).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(seen.lock().unwrap().passwords, [PASSWORD]);
    }

    /// C4: `AuthenticationMethods publickey,keyboard-interactive`.
    #[tokio::test]
    async fn a_key_and_then_keyboard_interactive_log_in() {
        let user_key = ed25519_key(9);
        let script = Script {
            steps: vec![MethodKind::PublicKey, MethodKind::KeyboardInteractive],
            user_key: Some(user_key.public_key().clone()),
            ..Script::default()
        };
        let prompter = Prompter::answering(Some(PASSWORD));
        let (res, _) = login(script, creds(Some(user_key), None), Some(&prompter)).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(prompter.asked(), 1);
    }

    /// C4: after a partial success a method refused earlier gets its turn
    /// again (`keyboard-interactive,publickey`: the key goes first and is
    /// refused, keyboard-interactive passes the first step, then the key).
    #[tokio::test]
    async fn a_passed_step_gives_an_earlier_refused_method_another_turn() {
        let user_key = ed25519_key(9);
        let script = Script {
            steps: vec![MethodKind::KeyboardInteractive, MethodKind::PublicKey],
            user_key: Some(user_key.public_key().clone()),
            ..Script::default()
        };
        let prompter = Prompter::answering(Some(PASSWORD));
        let (res, _) = login(script, creds(Some(user_key), None), Some(&prompter)).await;
        assert!(res.is_ok(), "{res:?}");
    }

    /// C4: a passed step followed by a password this side does not have is
    /// reported as exactly that, so the user knows to type it.
    #[tokio::test]
    async fn a_missing_second_step_password_is_named() {
        let script = Script { steps: vec![MethodKind::KeyboardInteractive, MethodKind::Password], ..Script::default() };
        let prompter = Prompter::answering(Some(PASSWORD));
        let (res, _) = login(script, creds(None, None), Some(&prompter)).await;
        assert!(matches!(&res, Err(AuthFailure::Unanswerable(_))), "a step this side cannot answer: {res:?}");
        assert!(refused(res).contains("also asks for a password"));
    }

    /// F-017: a configured key this side cannot use, and nothing refused by
    /// the server, is unanswerable (a monitor stops at once); a wrong
    /// password is a refusal.
    #[tokio::test]
    async fn an_unusable_key_is_unanswerable_and_a_wrong_password_refused() {
        let unusable = Credentials { key_login: true, key_problem: Some("The private key could not be read.".into()), ..creds(None, None) };
        let (res, seen) = login(Script::default(), unusable, None).await;
        assert!(matches!(&res, Err(AuthFailure::Unanswerable(r)) if r.contains("could not be read")), "{res:?}");
        assert!(seen.lock().unwrap().passwords.is_empty());
        let (res, _) = login(Script::default(), creds(None, Some("wrong")), None).await;
        assert!(matches!(&res, Err(AuthFailure::Refused(_))), "{res:?}");
    }

    /// Where no password can be typed (a jump host), the message does not ask
    /// for one.
    #[tokio::test]
    async fn a_missing_password_that_cannot_be_typed_is_not_asked_for() {
        let script = Script { steps: vec![MethodKind::KeyboardInteractive, MethodKind::Password], ..Script::default() };
        let prompter = Prompter::answering(Some(PASSWORD));
        let creds = Credentials { password_can_be_typed: false, ..creds(None, None) };
        let (res, _) = login(script, creds, Some(&prompter)).await;
        let reason = refused(res);
        assert!(reason.contains("cannot provide") && !reason.contains("Type it"), "{reason}");
    }

    /// F-028 (review): the server's time over all round trips is capped too.
    #[tokio::test]
    async fn the_server_s_total_login_time_is_capped() {
        let (mut handle, _) = handshaken(Script { stall_auth: true, ..Script::default() }).await;
        let limits = AuthLimits { reply: Duration::from_secs(5), server_total: Duration::from_millis(300), ..quick() };
        let started = std::time::Instant::now();
        let res = authenticate(&mut handle, USER, creds(None, Some(PASSWORD)), None::<&Prompter>, limits, NO_LOG).await;
        match res {
            Err(AuthFailure::TimedOut(reason)) => assert!(reason.contains("took too long"), "{reason}"),
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// A key login never sends a password the user did not type for it.
    #[tokio::test]
    async fn a_refused_key_does_not_fall_back_to_a_stored_password() {
        let script = Script { steps: vec![MethodKind::Password], ..Script::default() };
        // The caller passes no password in a key login unless one was typed.
        let (res, seen) = login(script, creds(Some(ed25519_key(9)), None), None).await;
        refused(res);
        assert!(seen.lock().unwrap().passwords.is_empty());
    }

    #[tokio::test]
    async fn a_cancelled_or_unanswered_question_ends_the_login() {
        let script = Script { steps: vec![MethodKind::KeyboardInteractive], ..Script::default() };
        let cancel = Prompter::answering(None);
        let (res, _) = login(script.clone(), creds(None, None), Some(&cancel)).await;
        assert!(refused(res).contains("cancelled"));

        let silent = Prompter { never: true, ..Prompter::answering(None) };
        let (mut handle, _) = handshaken(script).await;
        let limits = AuthLimits { answer: Duration::from_millis(300), ..quick() };
        let res = authenticate(&mut handle, USER, creds(None, None), Some(&silent), limits, NO_LOG).await;
        assert!(refused(res).contains("not answered"));
    }

    /// F-028: an open the server never confirms ends within the bound and
    /// leaves the next session open its turn.
    #[tokio::test]
    async fn an_unconfirmed_channel_open_is_bounded_and_releases_the_connection() {
        let (mut handle, _) = handshaken(Script { sessions: Sessions::Stall, ..Script::default() }).await;
        assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
        let handle = Conn::new(handle);
        let started = std::time::Instant::now();
        let res = open_session_channel_within(&handle, Duration::from_millis(300)).await;
        assert!(res.is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(handle.session_opens.try_lock().is_ok(), "the next session open may go");

        let (mut handle, _) = handshaken(Script::default()).await;
        assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
        assert!(open_session_channel(&Conn::new(handle)).await.is_ok());
    }

    // --- liveness probe (F-027) ---

    /// A server that refuses every session channel (its MaxSessions is used
    /// up) is alive, and probing it opens nothing.
    #[tokio::test]
    async fn a_server_refusing_channels_is_alive() {
        let (mut handle, seen) = handshaken(Script { sessions: Sessions::Refuse, ..Script::default() }).await;
        assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
        let handle = Conn::new(handle);
        for _ in 0..3 {
            assert!(probe_alive(&handle, Duration::from_secs(2)).await);
        }
        assert_eq!(seen.lock().unwrap().session_opens, 0);
    }

    #[test]
    fn network_devices_are_recognised_by_their_identification_string() {
        for ident in ["SSH-2.0-Cisco-1.25", "SSH-1.99-Cisco-1.25", "SSH-2.0-Cisco-2.0\r\n", "SSH-2.0-Cisco"] {
            assert!(is_one_channel_server(ident.as_bytes()), "{ident}");
        }
        for ident in ["SSH-2.0-OpenSSH_9.6p1 Ubuntu", "SSH-2.0-dropbear_2022.83", "SSH-2.0-CiscoLike-1", "SSH-2.0-NotCisco", "Cisco", "", "SSH-2.0-"] {
            assert!(!is_one_channel_server(ident.as_bytes()), "{ident}");
        }
        assert!(!is_one_channel_server(&[0xFF, 0xFE, b'-', 0x00]));
    }

    /// The first reason stays: a server set to terminal only keeps saying so,
    /// and is not offered a setting it already has.
    #[test]
    fn the_gate_keeps_the_first_reason() {
        let set = ChannelGate::new(true);
        assert_eq!(set.limit(), Some(TerminalOnly::Setting));
        assert!(!set.note_server_ident(b"SSH-2.0-Cisco-1.25"));
        assert_eq!(set.limit(), Some(TerminalOnly::Setting));

        let open = ChannelGate::default();
        assert_eq!(open.limit(), None);
        assert!(!open.note_server_ident(b"SSH-2.0-OpenSSH_9.6"));
        assert_eq!(open.limit(), None);
        assert!(open.note_server_ident(b"SSH-2.0-Cisco-1.25"));
        assert!(!open.note_server_ident(b"SSH-2.0-Cisco-1.25"), "said once");
        assert_eq!(open.limit(), Some(TerminalOnly::ServerIdent));
    }

    /// A normal host at `MaxSessions` is not a one-channel host: it has shown
    /// it can do better, so its features keep working. Neither is a server
    /// that refuses the very first channel.
    #[tokio::test]
    async fn only_a_refusal_after_exactly_one_channel_marks_the_connection() {
        let refused_first = ChannelGate::default();
        let (handle, _) = logged_in(Script { sessions: Sessions::Refuse, ..Script::default() }).await;
        assert!(open_terminal_channel(&handle, &refused_first).await.is_err());
        assert_eq!(refused_first.limit(), None, "nothing was open for a limit to count");

        // Accepted twice, then at its limit.
        let at_max_sessions = ChannelGate::default();
        at_max_sessions.accepted.store(2, Ordering::SeqCst);
        assert!(open_feature_channel(&handle, &at_max_sessions).await.is_err());
        assert_eq!(at_max_sessions.limit(), None, "its features stay on");
        assert!(open_feature_channel(&handle, &at_max_sessions).await.is_err(), "and are asked for again");

        let (handle, seen) = logged_in(Script { sessions: Sessions::FirstOnly, ..Script::default() }).await;
        let one_channel = ChannelGate::default();
        let _terminal = open_terminal_channel(&handle, &one_channel).await.unwrap();
        let refused = open_feature_channel(&handle, &one_channel).await.err().unwrap();
        assert_eq!(one_channel.limit(), Some(TerminalOnly::RefusedChannel));
        assert_eq!(refused, TerminalOnly::RefusedChannel.refusal());
        assert_eq!(seen.lock().unwrap().session_opens, 2);
        // Features do not ask any more; a terminal tab the user opens does.
        assert_eq!(open_feature_channel(&handle, &one_channel).await.err().unwrap(), TerminalOnly::RefusedChannel.refusal());
        assert_eq!(seen.lock().unwrap().session_opens, 2);
        assert!(open_terminal_channel(&handle, &one_channel).await.is_err());
        assert_eq!(seen.lock().unwrap().session_opens, 3);
    }

    /// A connection known to be terminal only never asks for a feature's
    /// channel, and still gets its terminal.
    #[tokio::test]
    async fn a_terminal_only_connection_asks_only_for_its_terminal() {
        let (handle, seen) = logged_in(Script::default()).await;
        for gate in [ChannelGate::new(true), { let g = ChannelGate::default(); g.note_server_ident(b"SSH-2.0-Cisco-1.25"); g }] {
            let before = seen.lock().unwrap().session_opens;
            assert!(open_feature_channel(&handle, &gate).await.is_err());
            assert_eq!(seen.lock().unwrap().session_opens, before);
            assert!(open_terminal_channel(&handle, &gate).await.is_ok());
            assert_eq!(seen.lock().unwrap().session_opens, before + 1);
        }
    }

    #[test]
    fn a_disconnect_is_described_in_words() {
        use client::DisconnectReason::{Error, ReceivedDisconnect};
        let received = |message: &str| {
            ConnectionEnd::from_reason(&ReceivedDisconnect(client::RemoteDisconnectInfo {
                reason_code: russh::Disconnect::ByApplication,
                message: message.to_string(),
                lang_tag: String::new(),
            }))
        };
        assert_eq!(received("").describe(true), "the server ended the connection (ByApplication)");
        assert_eq!(
            received("bye\u{202E}now\n").describe(true),
            "the server ended the connection (ByApplication: bye\\u202enow\\u000a)"
        );
        let early_eof = ConnectionEnd::from_reason(&Error(russh::Error::IO(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "early eof"))));
        assert_eq!(early_eof, ConnectionEnd::Closed);
        assert_eq!(early_eof.describe(true), "the server closed the connection");
        assert_eq!(ConnectionEnd::from_reason(&Error(russh::Error::Disconnect)), ConnectionEnd::Closed);
        assert!(ConnectionEnd::from_reason(&Error(russh::Error::KeepaliveTimeout)).describe(true).contains("keepalives"));
        let reset = ConnectionEnd::from_reason(&Error(russh::Error::IO(std::io::Error::from(std::io::ErrorKind::ConnectionReset))));
        assert!(matches!(reset, ConnectionEnd::Failed(_)), "{reset:?}");
    }

    /// N-028: the server ending a session is not auto-reconnected; a network
    /// failure still is.
    #[test]
    fn only_the_server_ending_a_session_stops_auto_reconnect() {
        let goodbye = ConnectionEnd::Goodbye { code: "ByApplication".into(), message: "Reload requested".into() };
        let failed = ConnectionEnd::Failed("the connection failed: Connection reset by peer".into());
        for direct in [true, false] {
            assert!(goodbye.by_server(direct), "a goodbye comes from the server, whatever is in between");
            assert!(!failed.by_server(direct));
        }
        assert!(ConnectionEnd::Closed.by_server(true), "a switch closing the link after exit");
        assert!(!ConnectionEnd::Closed.by_server(false), "through a hop the close may be the hop's");

        let (reason, ended) = connection_end_report(true, Some(&ConnectionEnd::Closed), true);
        assert_eq!((reason.as_str(), ended), ("the server closed the connection", true));
        let (reason, ended) = connection_end_report(true, Some(&failed), true);
        assert!(reason.starts_with("Connection lost: ") && !ended, "{reason}");
        let (reason, ended) = connection_end_report(false, Some(&ConnectionEnd::Closed), true);
        assert!(reason.contains("liveness probes") && !ended, "silence is the network's, whatever came before");
        assert!(!connection_end_report(true, None, true).1);
    }


    /// A server that stopped answering is a strike within the bound.
    #[tokio::test]
    async fn a_server_that_stopped_answering_is_not_alive() {
        let (mut handle, _) = handshaken(Script { stall_cancel_forward: true, ..Script::default() }).await;
        assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
        handle.tcpip_forward("127.0.0.1", 4000).await.unwrap();
        let handle = Arc::new(Conn::new(handle));
        // The server's session now hangs in a request it never answers.
        let wedge = Arc::clone(&handle);
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_millis(100), wedge.cancel_tcpip_forward("127.0.0.1", 4000)).await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        assert!(!probe_alive(&handle, Duration::from_millis(300)).await);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    // --- what waits for what on a connection (A-004) ---

    /// While a session open waits on a server that never confirms it, the
    /// liveness probe is answered and the goodbye goes out: neither waits for
    /// the open (each once waited up to its 15 s).
    #[tokio::test]
    async fn a_session_open_on_its_way_holds_up_neither_the_probe_nor_the_goodbye() {
        let (conn, seen) = logged_in(Script { sessions: Sessions::Stall, ..Script::default() }).await;
        let stalled = Arc::clone(&conn);
        tokio::spawn(async move { open_session_channel(&stalled).await });
        assert!(eventually(|| seen.lock().unwrap().session_opens == 1).await);
        let started = std::time::Instant::now();
        assert!(probe_alive(&conn, Duration::from_secs(2)).await, "the probe got no answer");
        assert!(started.elapsed() < Duration::from_secs(2), "the probe waited for the open: {:?}", started.elapsed());
        close_handles(vec![Arc::clone(&conn)], Duration::from_millis(500)).await;
        assert!(eventually(|| seen.lock().unwrap().ended_cleanly == Some(true)).await, "no goodbye reached the server");
    }

    /// Session channels still open one at a time, so that the channel gate
    /// reads the server's answers in order: a second open waits while the
    /// first is on its way.
    #[tokio::test]
    async fn session_opens_still_go_one_at_a_time() {
        let (conn, seen) = logged_in(Script { sessions: Sessions::Stall, ..Script::default() }).await;
        for _ in 0..2 {
            let conn = Arc::clone(&conn);
            tokio::spawn(async move { open_session_channel(&conn).await });
        }
        assert!(eventually(|| seen.lock().unwrap().session_opens >= 1).await);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(seen.lock().unwrap().session_opens, 1, "the second open did not wait its turn");
    }

    /// A `direct-tcpip` open given up on goes on and is closed when the server
    /// confirms it later, so that neither the server nor the target keeps that
    /// connection for the rest of the session; one never answered ends with
    /// the connection, letting go of it.
    #[tokio::test]
    async fn a_channel_confirmed_after_its_open_gave_up_is_closed() {
        let (release, held) = watch::channel(false);
        let (conn, seen) = logged_in(Script { direct_held_until: Some(held), ..Script::default() }).await;
        let late = conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_millis(200)).await;
        assert!(matches!(late, Err(DirectOpenError::TimedOut(_))), "answered in time");
        assert_eq!(seen.lock().unwrap().closes, 0);
        release.send(true).unwrap();
        assert!(eventually(|| seen.lock().unwrap().closes == 1).await, "the channel confirmed late stays open");
        assert!(eventually(|| Arc::strong_count(&conn) == 1).await, "the late open still holds the connection");

        let (_release, held) = watch::channel(false);
        let (conn, _) = logged_in(Script { direct_held_until: Some(held), ..Script::default() }).await;
        let never = conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_millis(100)).await;
        assert!(matches!(never, Err(DirectOpenError::TimedOut(_))));
        assert!(Arc::strong_count(&conn) > 1, "the open goes on past the caller's wait");
        close_handles(vec![Arc::clone(&conn)], CLOSE_TIMEOUT).await;
        assert!(eventually(|| Arc::strong_count(&conn) == 1).await, "the open outlived its connection");
    }

    /// A channel confirmed late that the server floods at once with more
    /// than the 100 messages russh keeps for a channel (exit statuses: each
    /// takes a slot, which data no longer does since russh 0.67) while other
    /// work keeps russh's queue full: its reader is dropped before anything
    /// waits, so russh's task never waits on a channel nobody reads, and the
    /// connection goes on. With russh 0.67 the close goes out before 100 of
    /// them arrive, so this checks the close and the connection; the reader
    /// going first is proven by
    /// `closing_an_unread_channel_frees_the_connection_it_stopped`, which
    /// fails with the reader kept (batch 7B's red run).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_late_channel_the_server_floods_does_not_stop_the_connection() {
        let (release, held) = watch::channel(false);
        let (conn, seen) = logged_in(Script { direct_held_until: Some(held), direct_flood_statuses: 300, ..Script::default() }).await;
        let late = conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_millis(100)).await;
        assert!(matches!(late, Err(DirectOpenError::TimedOut(_))));
        // Messages that want no answer (a keepalive without a reply still
        // takes a place in russh's queue of answers, ahead of the probe's).
        let resized = Arc::new(open_session_channel(&conn).await.expect("a session channel"));
        let busy = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let fillers: Vec<_> = (0..4)
            .map(|_| {
                let (resized, busy) = (Arc::clone(&resized), Arc::clone(&busy));
                tokio::spawn(async move {
                    while busy.load(Ordering::SeqCst) {
                        if resized.window_change(80, 24, 0, 0).await.is_err() {
                            break;
                        }
                    }
                })
            })
            .collect();
        release.send(true).unwrap();
        let closed = eventually(|| seen.lock().unwrap().closes == 1).await;
        busy.store(false, Ordering::SeqCst);
        let alive = tokio::time::timeout(Duration::from_secs(5), probe_alive(&conn, Duration::from_secs(3))).await;
        for filler in fillers {
            filler.abort();
        }
        assert!(closed, "the late channel was not closed");
        assert!(matches!(alive, Ok(true)), "the connection stopped: {alive:?}");
    }

    /// Since russh 0.67, data a channel's reader has not taken joins the
    /// data already waiting and takes no queue slot (up to the window): a
    /// server sending 300 packets on a channel nobody reads no longer stops
    /// the connection.
    #[tokio::test]
    async fn data_on_an_unread_channel_does_not_stop_the_connection() {
        let (_go, held) = watch::channel(true);
        let (conn, seen) = logged_in(Script { direct_held_until: Some(held), direct_flood: 300, ..Script::default() }).await;
        let _unread = conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_secs(2)).await.expect("opened");
        assert!(eventually(|| seen.lock().unwrap().flooded == 300).await, "the server sent its 300 packets");
        // The probe's answer comes after them: the connection read them all.
        assert!(probe_alive(&conn, Duration::from_secs(2)).await, "data on an unread channel stopped the connection");
    }

    /// russh vendored (batch 7), change 1: a channel's reader dropped while
    /// the channel stays open frees what it left unread. 0.67 kept it: the
    /// session keeps the queue's sender as long as the channel is in its map
    /// (for a channel Solanum closed first, the rest of the connection). Here
    /// the server never closes: 1 MiB is waiting, and it must go at once.
    #[tokio::test]
    async fn a_dropped_reader_frees_what_it_left_unread() {
        use crate::alloc_count::live;
        let (_go, held) = watch::channel(true);
        let (conn, seen) = logged_in(Script { direct_held_until: Some(held), direct_flood: 32, direct_flood_chunk: 32 * 1024, ..Script::default() }).await;
        let channel = conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_secs(2)).await.expect("opened");
        assert!(eventually(|| seen.lock().unwrap().flooded == 32).await, "the server sent its 1 MiB");
        // Everything it sent has reached the channel's queue once the probe's
        // answer, which comes after it, has.
        assert!(probe_alive(&conn, Duration::from_secs(5)).await);
        let with_data = live();
        let (reader, writer) = channel.split();
        drop(reader);
        let freed = with_data - live();
        assert!(freed >= 900 * 1024, "dropping the reader freed {freed} bytes of the 1 MiB it left unread");
        drop(writer);
    }

    /// russh vendored (batch 7), change 2: a channel Solanum closes first
    /// leaves nothing once the server's CLOSE answers it. 0.67 kept its
    /// record (a few hundred bytes) for the rest of the connection, so a
    /// session with many short tunnel connections grew without end.
    #[tokio::test]
    async fn channels_closed_first_leave_no_record() {
        use crate::alloc_count::live;
        let (conn, seen) = logged_in(Script::default()).await;
        // The server has seen `n` closes and answered each with its own;
        // the probe's answer, which comes after those, says the client has
        // handled them.
        let closes = |n: usize| {
            let (seen, conn) = (Arc::clone(&seen), &conn);
            async move {
                for _ in 0..500 {
                    if seen.lock().unwrap().closes >= n {
                        return probe_alive(conn, Duration::from_secs(5)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                false
            }
        };
        const WARM: usize = 50;
        const N: usize = 1000;
        for _ in 0..WARM {
            close_unread(conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_secs(2)).await.expect("opened"));
        }
        assert!(closes(WARM).await);
        // The test server's own log of each open is not the client's.
        let forget_log = || drop(std::mem::take(&mut seen.lock().unwrap().direct));
        forget_log();
        let before = live();
        for _ in 0..N {
            close_unread(conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_secs(2)).await.expect("opened"));
        }
        assert!(closes(WARM + N).await, "the server saw every close");
        forget_log();
        let kept = live() - before;
        assert!(kept < 64 * 1024, "{N} channels closed first kept {kept} bytes");
    }

    /// russh vendored (batch 7B's security review), change 3: a server that
    /// sends 1-byte packets of data and extended data in turn on a channel
    /// nobody reads. Each changes the kind of what waits, a 16-byte stretch
    /// apiece: 0.67.1 kept them all, up to 33 times the window. A run now
    /// holds at most 1,024 of them and the next one takes a slot, so a
    /// channel holds at most 100 runs (about 1.6 MiB) beside its data; then
    /// the session waits, as it does for any message past the 100.
    #[tokio::test]
    async fn alternating_packets_on_an_unread_channel_are_bounded() {
        use crate::alloc_count::live;
        const N: usize = 600_000;
        let (_go, held) = watch::channel(true);
        let (conn, seen) = logged_in(Script { direct_held_until: Some(held), direct_flood_alternating: N, ..Script::default() }).await;
        let before = live();
        let _unread = conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_secs(2)).await.expect("opened");
        // Until the flood is sent, or has stood still for half a second
        // where the session waits.
        let (mut last, mut still) = (usize::MAX, 0);
        for _ in 0..1200 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = seen.lock().unwrap().flooded;
            still = if now == last { still + 1 } else { 0 };
            if now == N || still == 5 {
                break;
            }
            last = now;
        }
        let flooded = seen.lock().unwrap().flooded;
        let held = live() - before;
        assert!(flooded > 100 * 1024, "the flood reached past 100 runs: {flooded}");
        assert!(held < 8 * 1024 * 1024, "{flooded} packets of alternating kinds held {held} bytes");
    }

    /// `close_unread` frees a connection that a channel nobody reads has
    /// stopped, step by step: the server floods an open channel with
    /// messages that each take a queue slot (exit-status; data no longer
    /// does since russh 0.67), past the 100 russh keeps for it, so russh's
    /// task waits there and reads nothing else (the probe gets no answer);
    /// its queue then fills and eleven more messages wait. Closing the
    /// channel with its reader kept would wait behind them for good; dropping
    /// the reader first frees it.
    #[tokio::test]
    async fn closing_an_unread_channel_frees_the_connection_it_stopped() {
        let (_go, held) = watch::channel(true);
        let (conn, seen) = logged_in(Script { direct_held_until: Some(held), direct_flood_statuses: 300, ..Script::default() }).await;
        let resized = Arc::new(open_session_channel(&conn).await.expect("a session channel"));
        let flooded = conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_secs(2)).await.expect("opened");
        // Time for the flood to reach its 101st packet; the probe checks it.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!probe_alive(&conn, Duration::from_millis(500)).await, "russh no longer stops at a full channel: see close_unread");
        let sent = Arc::new(AtomicU32::new(0));
        for _ in 0..20 {
            let (resized, sent) = (Arc::clone(&resized), Arc::clone(&sent));
            tokio::spawn(async move {
                if resized.window_change(80, 24, 0, 0).await.is_ok() {
                    sent.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        // The queue holds 10, the probe's ping one of them unless russh took
        // it just before it stopped: 9 or 10 go in, and the rest wait.
        assert!(eventually(|| sent.load(Ordering::SeqCst) >= 9).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let queued = sent.load(Ordering::SeqCst);
        assert!(matches!(queued, 9 | 10), "russh's queue is not full: {queued} went in");
        close_unread(flooded);
        assert!(eventually(|| seen.lock().unwrap().closes == 1).await, "the unread channel was not closed");
        assert!(eventually(|| sent.load(Ordering::SeqCst) == 20).await, "the queue did not move again");
        assert!(probe_alive(&conn, Duration::from_secs(2)).await, "the connection stays stopped");
    }

    /// At most so many `direct-tcpip` opens wait on the server at once (russh
    /// keeps each until it is answered): past that an open is refused without
    /// asking, and the server's answer gives the permit back.
    #[tokio::test]
    async fn direct_opens_waiting_on_the_server_are_bounded() {
        let (release, held) = watch::channel(false);
        let (mut handle, seen) = handshaken(Script { direct_held_until: Some(held), ..Script::default() }).await;
        assert!(handle.authenticate_password(USER, PASSWORD).await.unwrap().success());
        let conn = Arc::new(Conn::with_direct_limit(handle, 2));
        let open = |wait: u64| {
            let conn = Arc::clone(&conn);
            async move { conn.open_direct_tcpip(("intranet", 80), ("127.0.0.1", 50000), Duration::from_millis(wait)).await }
        };
        for _ in 0..2 {
            assert!(matches!(open(100).await, Err(DirectOpenError::TimedOut(_))));
        }
        assert!(matches!(open(2000).await, Err(DirectOpenError::TooMany)), "a third open was let through");
        assert!(eventually(|| seen.lock().unwrap().direct.len() == 2).await, "{:?}", seen.lock().unwrap().direct);
        release.send(true).unwrap();
        assert!(eventually(|| seen.lock().unwrap().closes == 2).await, "the two confirmed late are closed");
        assert!(open(2000).await.is_ok(), "the answers gave the permits back");
    }

    // --- closing (F-013) ---

    /// Locking the profile ends each connection itself, within the bound,
    /// also one with a session open on its way (it once held the connection).
    #[tokio::test]
    async fn closing_ends_connections_within_the_bound() {
        let (mut first, _) = handshaken(Script::default()).await;
        assert!(first.authenticate_password(USER, PASSWORD).await.unwrap().success());
        let (mut second, _) = handshaken(Script::default()).await;
        assert!(second.authenticate_password(USER, PASSWORD).await.unwrap().success());
        let first = Arc::new(Conn::new(first));
        let second = Arc::new(Conn::new(second));
        let held = Arc::clone(&second);
        let (locked, is_locked) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _turn = held.session_opens.lock().await;
            let _ = locked.send(());
            std::future::pending::<()>().await;
        });
        is_locked.await.unwrap();

        let started = std::time::Instant::now();
        close_handles(vec![Arc::clone(&first), Arc::clone(&second)], Duration::from_millis(300)).await;
        assert!(started.elapsed() < Duration::from_secs(2), "closing costs the bound, no more");
        tokio::time::timeout(Duration::from_secs(2), async {
            while !(first.is_closed() && second.is_closed()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the connections are closed");
    }

    // --- TCP connect (F-077) ---

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn address_families_take_turns() {
        let v6a = addr("[2001:db8::1]:22");
        let v6b = addr("[2001:db8::2]:22");
        let v4a = addr("192.0.2.1:22");
        let v4b = addr("192.0.2.2:22");
        assert_eq!(interleave_families(vec![v6a, v6b, v4a, v4b]), [v6a, v4a, v6b, v4b]);
        assert_eq!(interleave_families(vec![v4a, v6a, v4b]), [v4a, v6a, v4b]);
        assert_eq!(interleave_families(vec![v4a]), [v4a]);
        assert!(interleave_families(Vec::new()).is_empty());
    }

    /// An address that never answers costs only its share; the next one is
    /// reached. Nothing here touches the network: the connector is fake.
    #[tokio::test]
    async fn a_black_holed_address_does_not_use_up_the_budget() {
        let dead = addr("[2001:db8::1]:22");
        let alive = addr("192.0.2.1:22");
        let started = std::time::Instant::now();
        let got = try_addresses(&[dead, alive], Duration::from_secs(5), Duration::from_millis(200), |a| async move {
            if a == dead {
                std::future::pending::<std::io::Result<SocketAddr>>().await
            } else {
                Ok(a)
            }
        })
        .await
        .expect("the second address answers");
        assert_eq!(got, alive);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn the_overall_budget_holds_and_the_last_answer_is_reported() {
        let addrs = [addr("192.0.2.1:22"), addr("192.0.2.2:22"), addr("192.0.2.3:22")];
        let started = std::time::Instant::now();
        let res = try_addresses(&addrs, Duration::from_millis(500), Duration::from_millis(300), |_| {
            std::future::pending::<std::io::Result<()>>()
        })
        .await;
        assert!(matches!(res, Err(TcpConnectError::TimedOut { tried: 2, .. })), "{res:?}");
        assert!(started.elapsed() < Duration::from_secs(2));

        let res = try_addresses(&addrs, Duration::from_secs(1), Duration::from_millis(300), |_| async {
            Err::<(), _>(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        })
        .await;
        assert!(matches!(res, Err(TcpConnectError::Failed(ref e)) if e.kind() == std::io::ErrorKind::ConnectionRefused));
    }

    /// Through the real resolver and sockets, on loopback only.
    #[tokio::test]
    async fn connecting_over_loopback_works_and_a_closed_port_is_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(connect_tcp("127.0.0.1", port).await.is_ok());
        drop(listener);
        assert!(matches!(connect_tcp("127.0.0.1", port).await, Err(TcpConnectError::Failed(_))));
    }

    /// A-001: Solanum asks a server for none of the channels a server may open
    /// towards it (a remote tunnel's `forwarded-tcpip` aside, checked per
    /// port by the tunnel code), so every one is refused, and the connection
    /// stays.
    #[tokio::test]
    async fn a_server_cannot_open_channels_towards_solanum() {
        let (handle, seen) = logged_in(Script::default()).await;
        // The client's first request since its login (see `opens_not_refused`).
        let _first = open_session_channel(&handle).await.expect("a session channel");
        let server = seen.lock().unwrap().handle.clone().expect("the server's side");
        // `forwarded-tcpip` too: this client has no remote tunnel.
        assert_eq!(opens_not_refused(&server, true).await, Vec::<(&str, String)>::new());
        assert!(!handle.is_closed(), "the connection stays");
        assert!(open_session_channel(&handle).await.is_ok(), "and still opens channels");
    }

    /// A-001: a server that keeps opening channels is cut off past the
    /// budget: the client ends the connection, which frees what russh holds
    /// for them (in a key exchange the server holds up too, where nothing
    /// else would: that part is russh's code, read, not run here).
    #[tokio::test]
    async fn a_server_that_keeps_opening_channels_is_disconnected() {
        let (handle, seen) = logged_in(Script::default()).await;
        let _first = open_session_channel(&handle).await.expect("a session channel");
        let server = seen.lock().unwrap().handle.clone().expect("the server's side");
        let mut refused = 0;
        let last = loop {
            match tokio::time::timeout(Duration::from_secs(5), server.channel_open_session()).await {
                Ok(Err(russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::AdministrativelyProhibited))) => refused += 1,
                other => break format!("{other:?}"),
            }
            assert!(refused <= UNREQUESTED_CHANNEL_BUDGET, "still refusing politely after {refused}");
        };
        assert_eq!(refused, UNREQUESTED_CHANNEL_BUDGET, "then: {last}");
        assert!(eventually(|| handle.is_closed()).await, "the client ended the connection");
    }

    /// A-001: every `client::Handler` of the crate refuses the channels
    /// Solanum never asks for. `ClientHandler` holds an `AppHandle`, which
    /// code the unit tests reach must not build (CLAUDE.md), so this reads
    /// the source: each impl's block, from its header to the next `impl`,
    /// must invoke `refuse_unrequested_channels!` (on a line of code, not in
    /// a comment), and one that keeps `forwarded-tcpip` for itself must
    /// handle it, through the tunnel code or a counted refusal.
    #[test]
    fn every_client_handler_refuses_unrequested_channels() {
        let header = regex::Regex::new(r"^\s*impl\b[^{]*\bHandler\s+for\s+(\w+)").unwrap();
        let next_impl = regex::Regex::new(r"^\s*impl\b").unwrap();
        let invocation = |l: &&str| {
            let t = l.trim_start();
            t.starts_with("crate::ssh_connect::refuse_unrequested_channels!(") || t.starts_with("refuse_unrequested_channels!(")
        };
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            let lines: Vec<&str> = src.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let Some(name) = header.captures(line).map(|c| c[1].to_string()) else { continue };
                if line.contains("server::Handler") {
                    continue;
                }
                let end = lines[i + 1..].iter().position(|l| next_impl.is_match(l)).map_or(lines.len(), |p| i + 1 + p);
                let block = &lines[i..end];
                let Some(call) = block.iter().find(|l| invocation(l)) else {
                    panic!("{}: `{name}` does not invoke `refuse_unrequested_channels!` (A-001)", path.display());
                };
                if call.contains("except forwarded_tcpip") {
                    assert!(
                        block.iter().any(|l| l.contains("fn server_channel_open_forwarded_tcpip"))
                            && block.iter().any(|l| l.contains("accept_forwarded_channel(") || l.contains("unrequested.refuse")),
                        "{}: `{name}` keeps `forwarded-tcpip` but neither hands it to the tunnel code nor counts its refusal",
                        path.display()
                    );
                }
                found.push(name);
            }
        }
        for name in ["ClientHandler", "MonitorHandler", "TestClient", "Reads", "Probe"] {
            assert!(found.iter().any(|f| f == name), "{name} not found among {found:?}");
        }
    }

    /// A stream that never answers and counts how often it is polled.
    struct Silent(Arc<std::sync::atomic::AtomicU32>);
    impl tokio::io::AsyncRead for Silent {
        fn poll_read(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, _: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Pending
        }
    }
    impl tokio::io::AsyncWrite for Silent {
        fn poll_write(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, _: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Pending
        }
        fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
        fn poll_shutdown(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    /// A-018: a kill wakes a read and a write that wait on a silent peer,
    /// fails them, never polls the stream again, and lets a shutdown finish.
    #[tokio::test]
    async fn killable_wakes_its_reader_and_writer_and_stops_polling() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let polls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mut guard = KillGuard::new();
        let (mut r, mut w) = tokio::io::split(guard.wrap(Silent(Arc::clone(&polls))));
        let reading = tokio::spawn(async move { r.read(&mut [0u8; 8]).await.map_err(|e| e.kind()) });
        let writing = tokio::spawn(async move {
            let first = w.write(b"x").await.map_err(|e| e.kind());
            (first, w.shutdown().await.is_ok())
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!reading.is_finished() && !writing.is_finished(), "both wait on the silent peer");
        guard.kill();
        let read = tokio::time::timeout(Duration::from_secs(1), reading).await.expect("the read is woken").unwrap();
        let (write, shut) = tokio::time::timeout(Duration::from_secs(1), writing).await.expect("the write is woken").unwrap();
        assert_eq!(read, Err(std::io::ErrorKind::ConnectionAborted));
        assert_eq!(write, Err(std::io::ErrorKind::ConnectionAborted));
        assert!(shut, "a shutdown after the kill is done at once");
        let after = polls.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(polls.load(Ordering::SeqCst), after, "the stream is not polled after the kill");
    }

    /// A-018: the bytes written are counted; a dropped guard kills.
    #[tokio::test]
    async fn killable_counts_what_it_wrote_and_its_guard_kills_when_dropped() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, mut b) = tokio::io::duplex(1024);
        let mut guard = KillGuard::new();
        let writes = guard.writes();
        let mut t = guard.wrap(a);
        t.write_all(b"hello").await.unwrap();
        assert_eq!(writes.bytes(), 5);
        let mut got = [0u8; 5];
        b.read_exact(&mut got).await.unwrap();
        drop(guard);
        assert_eq!(t.write(b"x").await.map_err(|e| e.kind()).unwrap_err(), std::io::ErrorKind::ConnectionAborted);
    }

    /// A-018: `after_watching` ends a transport at once when it is already
    /// gone, waits for it otherwise, and ends it at its bound.
    #[tokio::test]
    async fn after_watching_waits_for_the_transport_or_its_bound() {
        // Real time, as the other A-018 tests (their transports and the
        // kill guard), so the bound leaves room for a loaded machine.
        let bound = Duration::from_secs(3);
        let well_before = Duration::from_secs(2);
        // Never wrapped: no wait.
        let started = std::time::Instant::now();
        after_watching(KillGuard::new(), bound).await;
        assert!(started.elapsed() < well_before);
        // Gone on its own before the bound.
        let mut guard = KillGuard::new();
        let t = guard.wrap(tokio::io::duplex(64).0);
        let started = std::time::Instant::now();
        let waiting = tokio::spawn(after_watching(guard, bound));
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(t);
        waiting.await.unwrap();
        assert!(started.elapsed() < well_before, "it returned when the transport went");
        // Still there: ended at the bound (its far end kept open, so only the
        // kill can fail the write).
        let mut guard = KillGuard::new();
        let (near, _far) = tokio::io::duplex(64);
        let mut t = guard.wrap(near);
        let started = std::time::Instant::now();
        after_watching(guard, bound).await;
        assert!(started.elapsed() >= bound);
        use tokio::io::AsyncWriteExt;
        assert!(t.write(b"x").await.is_err(), "and then killed");
    }

    /// A-018: a lost connection that still writes is kept while it writes
    /// (its transfers go on), ended once it has written nothing for the quiet
    /// time, and at the bound in any case; one already gone is not waited for.
    #[tokio::test]
    async fn end_when_quiet_keeps_a_writing_transport_and_ends_a_quiet_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let quiet = Duration::from_millis(500);
        let bound = Duration::from_secs(3);
        // Writing every 100 ms: kept until the bound, then ended.
        let mut guard = KillGuard::new();
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let mut t = guard.wrap(near);
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while matches!(far.read(&mut buf).await, Ok(n) if n > 0) {}
        });
        let writer = tokio::spawn(async move {
            while t.write_all(b"x").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let started = std::time::Instant::now();
        end_when_quiet(guard, quiet, bound).await;
        assert!(started.elapsed() >= bound, "kept while it wrote: {:?}", started.elapsed());
        tokio::time::timeout(Duration::from_secs(2), writer).await.expect("its writes fail once ended").unwrap();
        // Writing nothing: ended after the quiet time, well before the bound.
        let mut guard = KillGuard::new();
        let (near, _far) = tokio::io::duplex(64);
        let mut t = guard.wrap(near);
        let started = std::time::Instant::now();
        end_when_quiet(guard, quiet, bound).await;
        let took = started.elapsed();
        assert!(took >= quiet && took < Duration::from_secs(2), "{took:?}");
        assert!(t.write(b"x").await.is_err(), "and ended");
        // Gone on its own: no wait.
        let mut guard = KillGuard::new();
        drop(guard.wrap(tokio::io::duplex(64).0));
        let started = std::time::Instant::now();
        end_when_quiet(guard, quiet, bound).await;
        assert!(started.elapsed() < quiet);
    }

    /// A connection to a scripted server through `stalling`, logged in, its
    /// first request made, re-keying every `rekey` (short, so that a stall
    /// comes soon after the swallow); its forwarded opens counted up to `limit`.
    async fn stallable_with(limit: u32, rekey: Duration) -> (Arc<Conn<TestClient>>, Arc<std::sync::Mutex<Seen>>, KillGuard, Arc<Stall>) {
        let served = serve(Script::default(), vec![ed25519_key(1)]);
        let (pipe, swallow) = stalling(served.stream);
        let mut guard = KillGuard::new();
        let transport = guard.wrap(pipe);
        let (mut handler, _) = TestClient::new();
        handler.forwarded = Some(Default::default());
        handler.stalled = Some(StalledForwards::with_limit(guard.writes(), limit));
        let mut config = build_ssh_client_config(&AlgorithmPolicy::default());
        config.limits = russh::Limits::new(1 << 30, 1 << 30, rekey);
        let mut h = client::connect_stream(Arc::new(config), transport, handler).await.expect("handshake");
        assert!(h.authenticate_password(USER, PASSWORD).await.unwrap().success());
        let handle = Arc::new(Conn::new(h));
        let _first = open_session_channel(&handle).await.expect("a session channel");
        (handle, served.seen, guard, swallow)
    }

    async fn stallable(limit: u32) -> (Arc<Conn<TestClient>>, Arc<std::sync::Mutex<Seen>>, KillGuard, Arc<Stall>) {
        stallable_with(limit, Duration::from_millis(300)).await
    }

    /// Exactly what Solanum offers, and the config every connection gets,
    /// pinned (russh 0.67 builds only what its features name, and its
    /// defaults change between releases): an algorithm that disappears with
    /// a feature or a russh default fails here, not against a server.
    #[test]
    fn the_offered_algorithms_are_pinned() {
        let names = |legacy: bool| {
            // The legacy setting adds no compression, nor the other way round.
            let p = build_ssh_client_config(&AlgorithmPolicy { legacy, ..AlgorithmPolicy::default() }).preferred;
            (
                p.kex.iter().map(|k| k.as_ref().to_string()).collect::<Vec<_>>(),
                p.cipher.iter().map(|c| c.as_ref().to_string()).collect::<Vec<_>>(),
                p.mac.iter().map(|m| m.as_ref().to_string()).collect::<Vec<_>>(),
                p.key.iter().map(|k| k.as_str().to_string()).collect::<Vec<_>>(),
                p.compression.iter().map(|c| c.as_ref().to_string()).collect::<Vec<_>>(),
            )
        };
        let kex = [
            "mlkem768x25519-sha256",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
            "ext-info-c",
            "ext-info-s",
            "kex-strict-c-v00@openssh.com",
            "kex-strict-s-v00@openssh.com",
        ];
        let ciphers = ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr"];
        let macs = ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256"];
        let keys = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256"];
        let compression = ["none"];
        let (k, c, m, h, z) = names(false);
        assert_eq!(k, kex);
        assert_eq!(c, ciphers);
        assert_eq!(m, macs);
        assert_eq!(h, keys);
        assert_eq!(z, compression);
        let (k, c, m, h, z) = names(true);
        assert_eq!(k, [&kex[..], &["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"]].concat(), "legacy: SHA-1 key exchange last");
        assert_eq!(c, ciphers);
        assert_eq!(m, [&macs[..], &["hmac-sha1-etm@openssh.com", "hmac-sha1"]].concat(), "legacy: SHA-1 MACs last");
        assert_eq!(h, [&keys[..], &["ssh-rsa"]].concat(), "legacy: SHA-1 RSA host keys last");
        assert_eq!(z, compression);
        // The setting: compression after login, for a server that has it.
        let compressed = build_ssh_client_config(&AlgorithmPolicy { compress: true, ..AlgorithmPolicy::default() }).preferred;
        assert_eq!(compressed.compression.iter().map(|c| c.as_ref()).collect::<Vec<_>>(), ["zlib@openssh.com", "none"]);
        assert!(!compressed.kex.iter().any(|k| k.as_ref().ends_with("-sha1")));

        for (kind, window) in [(ConnectionKind::Shared, SHARED_WINDOW), (ConnectionKind::Sftp, WIDE_WINDOW), (ConnectionKind::JumpHop, WIDE_WINDOW)] {
            let config = build_ssh_client_config_for(&AlgorithmPolicy::default(), kind);
            assert_eq!(config.window_size, window, "{kind:?}");
            assert_eq!(config.maximum_packet_size, 65535);
            assert_eq!(config.max_channels, MAX_CHANNELS);
            assert_eq!(config.channel_buffer_size, 100);
            assert_eq!((config.keepalive_interval, config.keepalive_max), (Some(Duration::from_secs(20)), 3));
            assert_eq!(config.inactivity_timeout, None);
            assert_eq!((config.gex.min_group_size(), config.gex.preferred_group_size(), config.gex.max_group_size()), (3072, 8192, 8192));
            assert_eq!(
                (config.limits.rekey_write_limit, config.limits.rekey_read_limit, config.limits.rekey_time_limit),
                (1 << 30, 1 << 30, Duration::from_secs(3600)),
                "re-keys every 1 GiB or hour, as SECURITY.md says"
            );
        }
        assert_eq!(build_ssh_client_config(&AlgorithmPolicy::default()).window_size, SHARED_WINDOW, "the plain call is a shared connection's");
    }

    /// A host key that changes at a re-key: the verdict is russh's rule (the
    /// same key by its data), the end it gives (`Error::UnknownKey`) reads as
    /// `HostKeyChangedAtRekey`, and the watcher reports it as the server's
    /// end, so the session does not reconnect by itself. On russh's real
    /// re-key path: a client whose check refuses, against the in-process
    /// server with a re-key every 300 ms (russh's server cannot switch keys,
    /// so the refusal stands in for a changed one).
    #[tokio::test]
    async fn a_host_key_changed_at_a_re_key_ends_the_connection_for_good() {
        use russh::keys::PublicKeyOrCertificate as Key;
        let key = |seed: u8| Key::PublicKey { key: ed25519_key(seed).public_key().clone(), hash_alg: None };
        assert!(rekey_key_verdict(&key(1), &key(1)));
        assert!(!rekey_key_verdict(&key(2), &key(1)));
        let end = ConnectionEnd::from_reason(&client::DisconnectReason::Error(russh::Error::UnknownKey));
        assert_eq!(end, ConnectionEnd::HostKeyChangedAtRekey);
        for direct in [true, false] {
            let (said, by_server) = connection_end_report(true, Some(&end), direct);
            assert!(by_server, "a changed key must not reconnect by itself (direct {direct})");
            assert!(said.contains("different host key"), "{said}");
        }

        let served = serve(Script::default(), vec![ed25519_key(1)]);
        let (mut handler, _) = TestClient::new();
        handler.refuse_rekey = true;
        let ended = Arc::clone(&handler.ended);
        let mut config = build_ssh_client_config(&AlgorithmPolicy::default());
        config.limits = russh::Limits::new(1 << 30, 1 << 30, Duration::from_millis(300));
        let mut h = client::connect_stream(Arc::new(config), served.stream, handler).await.expect("handshake");
        assert!(h.authenticate_password(USER, PASSWORD).await.unwrap().success());
        let conn = Conn::new(h);
        let _channel = open_session_channel(&conn).await.expect("a session channel");
        assert!(eventually(|| conn.is_closed()).await, "the re-key with a refused key did not end the connection");
        assert!(eventually(|| ended.lock().unwrap().is_some()).await);
        assert_eq!(ended.lock().unwrap().clone(), Some(ConnectionEnd::HostKeyChangedAtRekey));
    }

    /// A-018: a connection the server holds in a key exchange does not end on
    /// a disconnect (russh sends nothing then: the problem), and ends at once
    /// when its transport is killed.
    #[tokio::test]
    async fn killing_the_transport_ends_a_stalled_connection() {
        let (handle, _seen, guard, swallow) = stallable(STALLED_FORWARD_LIMIT).await;
        swallow.begin().await;
        close_handles(vec![Arc::clone(&handle)], CLOSE_TIMEOUT).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!handle.is_closed(), "the disconnect alone does not end a stalled connection");
        guard.kill();
        assert!(eventually(|| handle.is_closed()).await, "the kill ends it");
    }

    /// A-018: a server that got Solanum to write part of a key exchange and
    /// then holds it gets nothing more written, so the connection is ended
    /// once quiet, not at the bound.
    #[tokio::test]
    async fn a_stalled_connection_found_lost_while_writing_ends_once_quiet() {
        let (handle, _seen, guard, swallow) = stallable(STALLED_FORWARD_LIMIT).await;
        swallow.begin().await;
        let started = std::time::Instant::now();
        end_when_quiet(guard, Duration::from_millis(500), Duration::from_secs(30)).await;
        assert!(started.elapsed() < Duration::from_secs(5), "ended once quiet: {:?}", started.elapsed());
        assert!(eventually(|| handle.is_closed()).await, "and the connection with it");
    }

    /// A-018: during a stall, a server that floods forwarded connections is
    /// cut off at the limit; without a stall, many more are only refused.
    #[tokio::test]
    async fn a_server_that_floods_forwarded_connections_during_a_stall_is_cut_off() {
        const LIMIT: u32 = 64;
        // Not stalled (and no re-key meanwhile): a burst of three times the
        // limit at once is refused, and nothing is cut, because russh writes
        // the refusals between its reads.
        let (handle, seen, _guard, _swallow) = stallable_with(LIMIT, Duration::from_secs(3600)).await;
        let server = seen.lock().unwrap().handle.clone().expect("the server's side");
        let mut burst = tokio::task::JoinSet::new();
        for _ in 0..3 * LIMIT {
            let server = server.clone();
            burst.spawn(async move { tokio::time::timeout(Duration::from_secs(10), server.channel_open_forwarded_tcpip("127.0.0.1", 4000, "203.0.113.9", 5555)).await });
        }
        while let Some(refused) = burst.join_next().await {
            let refused = refused.expect("the open's task");
            assert!(matches!(refused, Ok(Err(russh::Error::ChannelOpenFailure(_)))), "{:?}", refused.map(|r| r.map(|_| ())));
        }
        assert!(!handle.is_closed(), "an honest flood is refused, not cut off");

        // Stalled: the opens wait for answers that are never written.
        let (handle, seen, _guard, swallow) = stallable(LIMIT).await;
        let server = seen.lock().unwrap().handle.clone().expect("the server's side");
        swallow.begin().await;
        let mut opens = tokio::task::JoinSet::new();
        for _ in 0..=LIMIT {
            let server = server.clone();
            opens.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(10), server.channel_open_forwarded_tcpip("127.0.0.1", 4000, "203.0.113.9", 5555)).await;
            });
        }
        assert!(eventually(|| handle.is_closed()).await, "cut off at the limit");
        opens.abort_all();
    }

    /// A-018: an attempt given up (here, a handshake past its budget) leaves
    /// russh's task and its transport behind until its guard is dropped.
    #[tokio::test]
    async fn an_abandoned_attempt_ends_when_its_guard_drops() {
        let (pipe, closed) = serve_silence_watching();
        let mut guard = KillGuard::new();
        let transport = guard.wrap(pipe);
        let (handler, _) = TestClient::new();
        let (_prompt_tx, prompt_rx) = watch::channel(false);
        let res = handshake_within(client::connect_stream(plain_config(), transport, handler), Duration::from_millis(300), Duration::from_millis(300), prompt_rx).await;
        assert!(res.is_err(), "past the budget");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!closed.load(Ordering::SeqCst), "russh's task still holds the transport (the problem)");
        drop(guard);
        assert!(eventually(|| closed.load(Ordering::SeqCst)).await, "the guard's drop ends it");
    }

    /// A connection through a jump host says goodbye through it: the hop is
    /// closed only after the connection it carries has ended, so the target's
    /// server sees a disconnect, not its connection cut. Several rounds,
    /// because closing both at once lost the goodbye only some of the time.
    #[tokio::test]
    async fn a_connection_through_a_jump_host_says_goodbye_before_the_hop_closes() {
        for round in 0..8 {
            let target = serve(Script::default(), vec![ed25519_key(2)]);
            let slot = Arc::new(std::sync::Mutex::new(Some(target.stream)));
            let (hop, hop_seen) = logged_in(Script { direct_to: Some(slot), ..Script::default() }).await;
            let channel = hop.open_direct_tcpip(("target", 22), ("127.0.0.1", 0), CHANNEL_OPEN_TIMEOUT).await.expect("direct-tcpip");
            let (handler, _) = TestClient::new();
            let mut handle = client::connect_stream(plain_config(), channel.into_stream(), handler).await.expect("handshake");
            assert!(handle.authenticate_password(USER, PASSWORD).await.expect("login").success());
            let handle = Arc::new(Conn::new(handle));
            close_targets_then_hops(vec![Arc::clone(&handle)], vec![Arc::clone(&hop)], CLOSE_TIMEOUT).await;
            assert!(eventually(|| target.seen.lock().unwrap().ended_cleanly.is_some()).await, "round {round}: the target's session ended");
            assert_eq!(target.seen.lock().unwrap().ended_cleanly, Some(true), "round {round}: the target's server saw its connection cut");
            assert!(eventually(|| hop_seen.lock().unwrap().ended_cleanly == Some(true)).await, "round {round}: the hop said goodbye too");
        }
    }

    /// The hops wait for their targets at most `GOODBYE_BOUND`: a target
    /// that never ends (its server holds a key exchange) does not keep them.
    #[tokio::test]
    async fn the_hops_wait_for_a_target_that_never_ends_only_so_long() {
        let (target, _seen, _guard, swallow) = stallable(STALLED_FORWARD_LIMIT).await;
        let (hop, hop_seen) = logged_in(Script::default()).await;
        swallow.begin().await;
        let started = std::time::Instant::now();
        close_targets_then_hops(vec![Arc::clone(&target)], vec![Arc::clone(&hop)], Duration::from_millis(300)).await;
        let took = started.elapsed();
        assert!(took >= GOODBYE_BOUND && took < GOODBYE_BOUND + Duration::from_secs(2), "{took:?}");
        assert!(eventually(|| hop_seen.lock().unwrap().ended_cleanly == Some(true)).await, "the hop still said goodbye");
    }

    /// With the real limit: a server that floods forwarded connections during
    /// a key exchange it holds up is cut off by Solanum's own check, with its
    /// reason, before `MAX_CHANNELS`, past which russh would refuse the opens
    /// itself and end the connection only at its `Error::Pending` limit.
    #[tokio::test]
    async fn the_stalled_forward_limit_cuts_before_russh_does() {
        assert!((STALLED_FORWARD_LIMIT as usize) < MAX_CHANNELS);
        let served = serve(Script::default(), vec![ed25519_key(1)]);
        let (pipe, swallow) = stalling(served.stream);
        let mut guard = KillGuard::new();
        let transport = guard.wrap(pipe);
        let (mut handler, _) = TestClient::new();
        handler.forwarded = Some(Default::default());
        handler.stalled = Some(StalledForwards::new(guard.writes()));
        let ended = Arc::clone(&handler.ended);
        let mut config = build_ssh_client_config(&AlgorithmPolicy::default());
        config.limits = russh::Limits::new(1 << 30, 1 << 30, Duration::from_millis(300));
        let mut h = client::connect_stream(Arc::new(config), transport, handler).await.expect("handshake");
        assert!(h.authenticate_password(USER, PASSWORD).await.unwrap().success());
        let handle = Arc::new(Conn::new(h));
        let _first = open_session_channel(&handle).await.expect("a session channel");
        let server = served.seen.lock().unwrap().handle.clone().expect("the server's side");
        swallow.begin().await;
        let mut opens = tokio::task::JoinSet::new();
        for _ in 0..STALLED_FORWARD_LIMIT + 64 {
            let server = server.clone();
            opens.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(10), server.channel_open_forwarded_tcpip("127.0.0.1", 4000, "203.0.113.9", 5555)).await;
            });
        }
        assert!(eventually(|| handle.is_closed()).await, "cut off");
        opens.abort_all();
        let end = ended.lock().unwrap().clone();
        assert!(matches!(&end, Some(ConnectionEnd::Failed(why)) if why.contains("forwarded connections while the connection could send nothing")), "{end:?}");
        drop(guard);
    }

    /// A-018: forwarded opens count only while nothing is written.
    #[test]
    fn stalled_forwards_count_only_while_nothing_is_written() {
        let guard = KillGuard::new();
        let mut stalled = StalledForwards::new(guard.writes());
        for _ in 0..STALLED_FORWARD_LIMIT {
            assert!(stalled.note().is_ok());
        }
        guard.shared.written.fetch_add(1, Ordering::SeqCst);
        for _ in 0..STALLED_FORWARD_LIMIT {
            assert!(stalled.note().is_ok(), "a write starts the count again");
        }
        assert!(stalled.note().is_err(), "past the limit with nothing written");
    }

    #[test]
    fn the_prompt_flag_is_cleared_when_the_wait_is_dropped() {
        let (tx, rx) = watch::channel(false);
        {
            let _open = PromptOpen::new(&tx);
            assert!(*rx.borrow());
        }
        assert!(!*rx.borrow());
    }
}
