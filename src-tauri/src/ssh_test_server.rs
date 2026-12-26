//! An SSH server inside the test process: russh's own server over an in-memory
//! pipe, scripted to behave in the ways the connect path has to survive (it
//! stalls, refuses channels, loops keyboard-interactive rounds, wants a second
//! login step). Test-only; nothing here touches the network.

use russh::keys::{Algorithm, EcdsaCurve, PrivateKey, PublicKey, PublicKeyOrCertificate};
use russh::server::{self, Auth, Msg, PublicKeyOffer, Response, Session, VerifiedPublicKey};
use russh::{client, Channel, ChannelId, MethodKind, MethodSet, Sig};
use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) const USER: &str = "tester";
pub(crate) const PASSWORD: &str = "pw";

/// What the keyboard-interactive method does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kbi {
    /// One round asking for the password (what PAM does on most servers).
    PasswordPrompt,
    /// Rounds with no prompt at all, forever.
    EmptyRoundsForever,
    /// Rounds with one prompt, forever, whatever the answer.
    PromptsForever,
}

/// What happens to a session-channel open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sessions {
    Accept,
    Refuse,
    /// The first is accepted and every later one refused, whether the first
    /// is still open or not (a network switch: one channel per connection).
    FirstOnly,
    /// Never answered.
    Stall,
}

#[derive(Clone, Debug)]
pub(crate) struct Script {
    /// The methods a login needs, in order (one OpenSSH `AuthenticationMethods`
    /// list): every step but the last ends in a partial success.
    pub steps: Vec<MethodKind>,
    /// The user key `publickey` accepts.
    pub user_key: Option<PublicKey>,
    pub kbi: Kbi,
    /// Never answer an authentication request.
    pub stall_auth: bool,
    /// Drop the connection when an authentication request arrives.
    pub drop_on_auth: bool,
    pub sessions: Sessions,
    /// Never answer `cancel-tcpip-forward`.
    pub stall_cancel_forward: bool,
    /// Refuse every `tcpip-forward` (a port the server cannot bind).
    pub refuse_forward: bool,
    /// The port a `tcpip-forward` for port 0 is given.
    pub granted_port: u32,
    /// Refuse every `direct-tcpip` open (otherwise the channel echoes).
    pub refuse_direct: bool,
    /// Answer a `tcpip-forward` only after this long.
    pub forward_delay: Option<Duration>,
    /// What an `exec` writes before it ends the channel; `None` stays quiet
    /// and open (a `docker logs -f` of an idle container). A script sent
    /// through `remote_exec` gets it once its stdin has ended, as `sh` would.
    pub exec_output: Option<Vec<u8>>,
    /// The key exchanges the server offers, in its order; `None` is russh's list.
    pub kex: Option<Vec<russh::kex::Name>>,
    /// The ciphers, MACs and host-key algorithms the server offers; `None`
    /// is russh's list (one at a time: `ssh_stack_tests`).
    pub ciphers: Option<Vec<russh::cipher::Name>>,
    pub macs: Option<Vec<russh::mac::Name>>,
    pub host_key_algs: Option<Vec<russh::keys::Algorithm>>,
    /// The compression the server offers; `None` is russh's list (all of it).
    pub compression: Option<Vec<russh::compression::Name>>,
    /// The identification string the server sends; `None` is russh's own.
    pub server_id: Option<&'static str>,
    /// An `exec` keeps its channel open after writing `exec_output` (a shell
    /// that printed something and waits).
    pub exec_stays_open: bool,
    /// Never take what the client writes: the first data packet blocks the
    /// server's session, so the client's window to it is never topped up
    /// again (a hostile server, or a program that stopped reading).
    pub stall_stdin: bool,
    /// The window the server gives the client; `None` is russh's default.
    pub window_size: Option<u32>,
    /// A jump host: the next `direct-tcpip` open is joined to this stream
    /// (another scripted server's end) instead of echoing.
    pub direct_to: Option<Arc<Mutex<Option<tokio::io::DuplexStream>>>>,
    /// `direct-tcpip` opens are answered only once this turns true (then
    /// accepted, echoing), and refused if its sender goes first; the server's
    /// session goes on meanwhile, as `Sessions::Stall` (A-004).
    pub direct_held_until: Option<tokio::sync::watch::Receiver<bool>>,
    /// A held `direct-tcpip` open, once answered, first sends this many small
    /// data packets of its own (a target that speaks first, at once).
    pub direct_flood: usize,
    /// Then so many exit-status messages: unlike data, each takes one of
    /// the channel's queue slots in russh 0.67, so they stop the connection
    /// once the 100 are taken and nobody reads.
    pub direct_flood_statuses: usize,
    /// The size of each `direct_flood` packet; 0 means 16 bytes.
    pub direct_flood_chunk: usize,
    /// Then so many 1-byte packets, data and extended data in turn: each
    /// changes the kind of what waits in russh's queue (the vendored
    /// russh's `MAX_STRETCHES`).
    pub direct_flood_alternating: usize,
}

impl Default for Script {
    fn default() -> Self {
        Script {
            steps: vec![MethodKind::Password],
            user_key: None,
            kbi: Kbi::PasswordPrompt,
            stall_auth: false,
            drop_on_auth: false,
            sessions: Sessions::Accept,
            stall_cancel_forward: false,
            refuse_forward: false,
            granted_port: 40000,
            refuse_direct: false,
            forward_delay: None,
            exec_output: None,
            kex: None,
            ciphers: None,
            macs: None,
            host_key_algs: None,
            compression: None,
            server_id: None,
            exec_stays_open: false,
            stall_stdin: false,
            window_size: None,
            direct_to: None,
            direct_held_until: None,
            direct_flood: 0,
            direct_flood_statuses: 0,
            direct_flood_chunk: 0,
            direct_flood_alternating: 0,
        }
    }
}

/// What the server saw, for assertions.
#[derive(Default, Debug)]
pub(crate) struct Seen {
    pub passwords: Vec<String>,
    pub kbi_rounds: usize,
    pub session_opens: usize,
    pub execs: Vec<String>,
    /// Everything the client wrote to its channels.
    pub stdin: Vec<u8>,
    pub signals: Vec<String>,
    pub eofs: usize,
    pub closes: usize,
    /// Every `tcpip-forward` request: (address, port), as sent.
    pub forwards: Vec<(String, u32)>,
    /// Every `direct-tcpip` open: (host, port), as sent.
    pub direct: Vec<(String, u32)>,
    /// The messages a held `direct-tcpip` open's flood has handed to the
    /// session so far (`direct_flood` data, then `direct_flood_statuses`,
    /// then `direct_flood_alternating`).
    pub flooded: usize,
    /// Every `cancel-tcpip-forward`: (address, port).
    pub cancels: Vec<(String, u32)>,
    /// The server's side of the session, for a test that opens channels
    /// towards the client (`forwarded-tcpip`, or any type: A-001) or ends the
    /// connection (set at the first forward or session channel).
    pub handle: Option<server::Handle>,
    /// How the server's session ended: `Some(true)` without an error (the
    /// client's disconnect), `Some(false)` with one (its connection cut).
    pub ended_cleanly: Option<bool>,
}

struct TestServer {
    script: Script,
    done: usize,
    seen: Arc<Mutex<Seen>>,
    /// Session-channel opens held unanswered (`Sessions::Stall`).
    held: Vec<server::ChannelOpenHandle>,
    /// Ports forwarded now: a second request for one is refused, as sshd
    /// refuses a port it already listens on.
    forwarded: Vec<u32>,
    /// Channels running a script read from stdin: they answer at its end.
    reading_stdin: Vec<ChannelId>,
}

impl TestServer {
    fn wanted(&self) -> Option<MethodKind> {
        self.script.steps.get(self.done).copied()
    }

    /// The answer after `method` was checked: `ok` means the credential was right.
    fn step(&mut self, method: MethodKind, ok: bool) -> Auth {
        if ok && self.wanted() == Some(method) {
            self.done += 1;
            if self.done == self.script.steps.len() {
                return Auth::Accept;
            }
            return Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&self.script.steps[self.done..=self.done])),
                partial_success: true,
            };
        }
        Auth::Reject {
            proceed_with_methods: self.wanted().map(|m| MethodSet::from(&[m][..])),
            partial_success: false,
        }
    }

    /// Writes the scripted output of an exec and ends the channel.
    fn answer_exec(&self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        if let Some(out) = &self.script.exec_output {
            session.data(channel, out.clone())?;
            if !self.script.exec_stays_open {
                session.eof(channel)?;
                session.close(channel)?;
            }
        }
        Ok(())
    }

    /// Stalls or drops the connection when the script says so; an error
    /// from a handler ends the server's session and closes the pipe.
    async fn stall_if_asked(&self) -> Result<(), russh::Error> {
        if self.script.drop_on_auth {
            tokio::time::sleep(Duration::from_millis(50)).await;
            return Err(russh::Error::Disconnect);
        }
        if self.script.stall_auth {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
}

fn prompts(list: &[(&'static str, bool)]) -> Cow<'static, [(Cow<'static, str>, bool)]> {
    Cow::Owned(list.iter().map(|(p, e)| (Cow::Borrowed(*p), *e)).collect())
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    /// Lists the method the next step wants, as sshd lists its methods.
    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Reject { proceed_with_methods: self.wanted().map(|m| MethodSet::from(&[m][..])), partial_success: false })
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.stall_if_asked().await?;
        self.seen.lock().unwrap().passwords.push(password.to_string());
        Ok(self.step(MethodKind::Password, user == USER && password == PASSWORD))
    }

    async fn auth_publickey_offered(&mut self, _user: &str, offer: PublicKeyOffer<'_>) -> Result<Auth, Self::Error> {
        self.stall_if_asked().await?;
        let known = self.script.user_key.as_ref().is_some_and(|k| k.key_data() == offer.public_key.key_data());
        if known && self.wanted() == Some(MethodKind::PublicKey) {
            Ok(Auth::Accept)
        } else {
            Ok(self.step(MethodKind::PublicKey, false))
        }
    }

    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        self.stall_if_asked().await?;
        let known = self.script.user_key.as_ref().is_some_and(|k| k.key_data() == key.public_key.key_data());
        Ok(self.step(MethodKind::PublicKey, user == USER && known))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        self.stall_if_asked().await?;
        if self.wanted() != Some(MethodKind::KeyboardInteractive) {
            return Ok(self.step(MethodKind::KeyboardInteractive, false));
        }
        self.seen.lock().unwrap().kbi_rounds += 1;
        let ask = |list: &[(&'static str, bool)]| Auth::Partial {
            name: Cow::Borrowed("Test"),
            instructions: Cow::Borrowed(""),
            prompts: prompts(list),
        };
        match (self.script.kbi, response) {
            (Kbi::EmptyRoundsForever, _) => Ok(ask(&[])),
            (Kbi::PromptsForever, _) => Ok(ask(&[("Code: ", false)])),
            (Kbi::PasswordPrompt, None) => Ok(ask(&[("Password: ", false)])),
            (Kbi::PasswordPrompt, Some(mut answers)) => {
                let answer = answers.next().map(|b| String::from_utf8_lossy(&b).into_owned());
                let ok = user == USER && answer.as_deref() == Some(PASSWORD);
                Ok(self.step(MethodKind::KeyboardInteractive, ok))
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let opens = {
            let mut seen = self.seen.lock().unwrap();
            seen.session_opens += 1;
            seen.handle.get_or_insert_with(|| session.handle());
            seen.session_opens
        };
        match self.script.sessions {
            Sessions::Accept => reply.accept().await,
            Sessions::Refuse => drop(reply),
            Sessions::FirstOnly if opens == 1 => reply.accept().await,
            Sessions::FirstOnly => drop(reply),
            Sessions::Stall => self.held.push(reply),
        }
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.seen.lock().unwrap().execs.push(command.clone());
        session.channel_success(channel)?;
        if command == crate::remote_exec::SH_FROM_STDIN {
            self.reading_stdin.push(channel);
        } else {
            self.answer_exec(channel, session)?;
        }
        Ok(())
    }

    async fn data(&mut self, _channel: ChannelId, data: &[u8], _session: &mut Session) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().stdin.extend_from_slice(data);
        if self.script.stall_stdin {
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    async fn signal(&mut self, _channel: ChannelId, signal: Sig, _session: &mut Session) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().signals.push(format!("{signal:?}"));
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().eofs += 1;
        if let Some(i) = self.reading_stdin.iter().position(|c| *c == channel) {
            self.reading_stdin.remove(i);
            self.answer_exec(channel, session)?;
        }
        Ok(())
    }

    async fn channel_close(&mut self, _channel: ChannelId, _session: &mut Session) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().closes += 1;
        Ok(())
    }

    async fn tcpip_forward(&mut self, address: &str, port: &mut u32, session: &mut Session) -> Result<bool, Self::Error> {
        {
            let mut seen = self.seen.lock().unwrap();
            seen.forwards.push((address.to_string(), *port));
            seen.handle = Some(session.handle());
        }
        if let Some(delay) = self.script.forward_delay {
            tokio::time::sleep(delay).await;
        }
        if self.script.refuse_forward || self.forwarded.contains(port) {
            return Ok(false);
        }
        if *port == 0 {
            *port = self.script.granted_port;
        }
        self.forwarded.push(*port);
        Ok(true)
    }

    async fn cancel_tcpip_forward(&mut self, address: &str, port: u32, _session: &mut Session) -> Result<bool, Self::Error> {
        self.seen.lock().unwrap().cancels.push((address.to_string(), port));
        if self.script.stall_cancel_forward {
            std::future::pending::<()>().await;
        }
        self.forwarded.retain(|p| *p != port);
        Ok(true)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().direct.push((host_to_connect.to_string(), port_to_connect));
        if self.script.refuse_direct {
            drop(reply);
            return Ok(());
        }
        if let Some(release) = &self.script.direct_held_until {
            let mut release = release.clone();
            let flood = self.script.direct_flood;
            let statuses = self.script.direct_flood_statuses;
            let alternating = self.script.direct_flood_alternating;
            let chunk = match self.script.direct_flood_chunk {
                0 => b"0123456789abcdef".to_vec(),
                size => vec![0x5a; size],
            };
            let seen = Arc::clone(&self.seen);
            tokio::spawn(async move {
                if release.wait_for(|go| *go).await.is_ok() {
                    reply.accept().await;
                    for _ in 0..flood {
                        if channel.data(&chunk[..]).await.is_err() {
                            return;
                        }
                        seen.lock().unwrap().flooded += 1;
                    }
                    for _ in 0..statuses {
                        if channel.exit_status(0).await.is_err() {
                            return;
                        }
                        seen.lock().unwrap().flooded += 1;
                    }
                    for n in 0..alternating {
                        let sent = if n % 2 == 0 { channel.data_bytes(&b"d"[..]).await } else { channel.extended_data_bytes(1, &b"e"[..]).await };
                        if sent.is_err() {
                            return;
                        }
                        seen.lock().unwrap().flooded += 1;
                    }
                    let (mut r, mut w) = tokio::io::split(channel.into_stream());
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                }
            });
            return Ok(());
        }
        reply.accept().await;
        if let Some(mut next) = self.script.direct_to.as_ref().and_then(|slot| slot.lock().unwrap().take()) {
            tokio::spawn(async move {
                let mut channel = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut channel, &mut next).await;
            });
            return Ok(());
        }
        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(channel.into_stream());
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        Ok(())
    }
}

pub(crate) fn ed25519_key(seed: u8) -> PrivateKey {
    PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]))
}

pub(crate) fn ecdsa_key() -> PrivateKey {
    PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 })
        .expect("ecdsa test key")
}

/// A running scripted server: the client's end of the pipe and what the
/// server saw.
pub(crate) struct Served {
    pub stream: tokio::io::DuplexStream,
    pub seen: Arc<Mutex<Seen>>,
}

/// Starts a scripted server on one end of an in-memory pipe.
pub(crate) fn serve(script: Script, host_keys: Vec<PrivateKey>) -> Served {
    let (client_end, server_end) = tokio::io::duplex(1 << 20);
    // `server::Config` is non-exhaustive since russh 0.67.
    let mut config = server::Config::default();
    config.keys = host_keys;
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    config.max_auth_attempts = 1000;
    config.inactivity_timeout = None;
    if let Some(kex) = &script.kex {
        config.preferred.kex = Cow::Owned(kex.clone());
    }
    if let Some(ciphers) = &script.ciphers {
        config.preferred.cipher = Cow::Owned(ciphers.clone());
    }
    if let Some(macs) = &script.macs {
        config.preferred.mac = Cow::Owned(macs.clone());
    }
    if let Some(algs) = &script.host_key_algs {
        config.preferred.key = Cow::Owned(algs.clone());
    }
    if let Some(compression) = &script.compression {
        config.preferred.compression = Cow::Owned(compression.clone());
    }
    if let Some(id) = script.server_id {
        config.server_id = russh::SshId::Standard(Cow::Borrowed(id));
    }
    if let Some(window) = script.window_size {
        config.window_size = window;
    }
    let seen = Arc::new(Mutex::new(Seen::default()));
    let handler = TestServer { script, done: 0, seen: Arc::clone(&seen), held: Vec::new(), forwarded: Vec::new(), reading_stdin: Vec::new() };
    let ended = Arc::clone(&seen);
    tokio::spawn(async move {
        if let Ok(running) = server::run_stream(Arc::new(config), server_end, handler).await {
            let clean = running.await.is_ok();
            ended.lock().unwrap().ended_cleanly = Some(clean);
        }
    });
    Served { stream: client_end, seen }
}

/// A connection to a scripted server, logged in with the password, shared the
/// way the app shares its connections.
pub(crate) async fn logged_in(script: Script) -> (Arc<crate::ssh_connect::Conn<TestClient>>, Arc<Mutex<Seen>>) {
    logged_in_forwarding(script, None).await
}

/// `logged_in`, with the client handing `forwarded-tcpip` channels to the
/// tunnel code through `forwarded`, as the app's handler does.
pub(crate) async fn logged_in_forwarding(
    script: Script,
    forwarded: Option<crate::tunnel::ForwardedTargets>,
) -> (Arc<crate::ssh_connect::Conn<TestClient>>, Arc<Mutex<Seen>>) {
    logged_in_with(script, forwarded, Default::default()).await.expect("handshake")
}

/// `logged_in_forwarding` under a policy that is not the default one; the
/// error is the handshake's.
pub(crate) async fn logged_in_with(
    script: Script,
    forwarded: Option<crate::tunnel::ForwardedTargets>,
    policy: crate::ssh_connect::AlgorithmPolicy,
) -> Result<(Arc<crate::ssh_connect::Conn<TestClient>>, Arc<Mutex<Seen>>), russh::Error> {
    let served = serve(script, vec![ed25519_key(1)]);
    let (mut handler, _) = TestClient::new();
    handler.forwarded = forwarded;
    // A wrapped transport, its writes counted, as the app's (A-018).
    let mut guard = crate::ssh_connect::KillGuard::new();
    let transport = guard.wrap(served.stream);
    handler.stalled = Some(crate::ssh_connect::StalledForwards::new(guard.writes()));
    handler.guard = Some(guard);
    let config = Arc::new(crate::ssh_connect::build_ssh_client_config(&policy));
    let mut handle = client::connect_stream(config, transport, handler).await?;
    assert!(handle.authenticate_password(USER, PASSWORD).await.expect("login").success());
    Ok((Arc::new(crate::ssh_connect::Conn::new(handle)), served.seen))
}

/// Waits up to two seconds for `done` (what the server saw arrives a moment
/// after the client sent it).
pub(crate) async fn eventually(done: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    done()
}

/// How many channels `opens_not_refused` opens.
pub(crate) const fn opens_made(with_forwarded_tcpip: bool) -> u32 {
    if with_forwarded_tcpip { 7 } else { 6 }
}

/// Opens one channel of every type a server can open towards a client, from
/// the server's side of a connection, and lists those not refused as
/// "administratively prohibited", with what happened instead (A-001). With a
/// compressed connection the client must have sent a request since its login:
/// russh's server turns on compression only at the client's next packet, so an
/// open sent before it would reach a client already decompressing and end the
/// connection.
pub(crate) async fn opens_not_refused(server: &server::Handle, with_forwarded_tcpip: bool) -> Vec<(&'static str, String)> {
    // Each open waits at most this long: a client that never answers fails
    // the test instead of hanging it.
    async fn within<F: std::future::Future>(open: F) -> Result<F::Output, tokio::time::error::Elapsed> {
        tokio::time::timeout(Duration::from_secs(5), open).await
    }
    let mut opens = vec![
        ("session", within(server.channel_open_session()).await),
        ("x11", within(server.channel_open_x11("127.0.0.1", 6010)).await),
        ("auth-agent", within(server.channel_open_agent()).await),
        ("direct-tcpip", within(server.channel_open_direct_tcpip("127.0.0.1", 22, "127.0.0.1", 50000)).await),
        ("direct-streamlocal", within(server.channel_open_direct_streamlocal("/nowhere/agent.sock")).await),
        ("forwarded-streamlocal", within(server.channel_open_forwarded_streamlocal("/nowhere/forward.sock")).await),
    ];
    if with_forwarded_tcpip {
        opens.push(("forwarded-tcpip", within(server.channel_open_forwarded_tcpip("127.0.0.1", 4000, "127.0.0.1", 50001)).await));
    }
    opens
        .into_iter()
        .filter_map(|(kind, res)| match res {
            Ok(Err(russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::AdministrativelyProhibited))) => None,
            Ok(Ok(_)) => Some((kind, "accepted".to_string())),
            Ok(Err(e)) => Some((kind, format!("{e:?}"))),
            Err(_) => Some((kind, "unanswered".to_string())),
        })
        .collect()
}

/// The switch of a `stalling` pipe, and how much it has swallowed.
#[derive(Default)]
pub(crate) struct Stall {
    swallow: std::sync::atomic::AtomicBool,
    swallowed: std::sync::atomic::AtomicU64,
}

impl Stall {
    /// Starts swallowing what the client sends, and returns once something
    /// has been swallowed. With a short `limits.rekey_time_limit` in the
    /// client's config and nothing else to send (its keepalive is 20 s away),
    /// that is a message of the client's re-key, written only once russh has
    /// marked the key exchange active: the client is then in a key exchange
    /// the server never sees, and russh's loop sends nothing more, not even a
    /// disconnect (A-018). In case that message was the last of an exchange
    /// (the client's `NEWKEYS`), it waits more than two re-key times again,
    /// by which the next exchange has begun.
    pub(crate) async fn begin(&self) {
        use std::sync::atomic::Ordering;
        self.swallow.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while self.swallowed.load(Ordering::SeqCst) == 0 {
            assert!(std::time::Instant::now() < deadline, "the client never started its re-key");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
}

/// Puts a pipe between the client and `stream` (the client's end of a
/// scripted server) that drops everything the client sends once its
/// `Stall` has begun; the server's bytes still reach the client. When the
/// client's end closes, so does the server's.
pub(crate) fn stalling(stream: tokio::io::DuplexStream) -> (tokio::io::DuplexStream, Arc<Stall>) {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (client, relay) = tokio::io::duplex(1 << 20);
    let stall = Arc::new(Stall::default());
    let (mut from_client, mut to_client) = tokio::io::split(relay);
    let (mut from_server, mut to_server) = tokio::io::split(stream);
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
    });
    let s = Arc::clone(&stall);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match from_client.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) if !s.swallow.load(Ordering::SeqCst) => {
                    if to_server.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Ok(n) => {
                    s.swallowed.fetch_add(n as u64, Ordering::SeqCst);
                }
            }
        }
        let _ = to_server.shutdown().await;
    });
    (client, stall)
}

/// A peer that sends an SSH identification line and then nothing, and says
/// when the client's side has closed (A-018: an attempt given up must end).
pub(crate) fn serve_silence_watching() -> (tokio::io::DuplexStream, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (client_end, mut server_end) = tokio::io::duplex(1 << 16);
    let closed = Arc::new(AtomicBool::new(false));
    let c = Arc::clone(&closed);
    tokio::spawn(async move {
        let _ = server_end.write_all(b"SSH-2.0-silent\r\n").await;
        let mut buf = [0u8; 4096];
        while matches!(server_end.read(&mut buf).await, Ok(n) if n > 0) {}
        c.store(true, Ordering::SeqCst);
    });
    (client_end, closed)
}

/// A peer that sends an SSH identification line and then nothing at all.
pub(crate) fn serve_silence() -> tokio::io::DuplexStream {
    use tokio::io::AsyncWriteExt;
    let (client_end, mut server_end) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let _ = server_end.write_all(b"SSH-2.0-silent\r\n").await;
        std::future::pending::<()>().await;
        drop(server_end);
    });
    client_end
}

/// Client-side handler for tests: records the host-key types it is shown and
/// can play a user who takes `answer_after` to approve the key, marking the
/// prompt open meanwhile the way the app's handler does.
pub(crate) struct TestClient {
    pub offered: Arc<Mutex<Vec<String>>>,
    pub answer_after: Option<(Duration, Arc<tokio::sync::watch::Sender<bool>>)>,
    /// Remote forwards to bridge `forwarded-tcpip` channels to; `None`
    /// refuses them.
    pub forwarded: Option<crate::tunnel::ForwardedTargets>,
    /// The key exchange the connection settled on.
    pub negotiated_kex: Arc<Mutex<Option<String>>>,
    /// As the app's handlers (A-001).
    pub(crate) unrequested: crate::ssh_connect::UnrequestedChannels,
    /// Counts `forwarded-tcpip` opens against the transport's writes, as
    /// `ClientHandler` does (A-018); `None` counts nothing.
    pub(crate) stalled: Option<crate::ssh_connect::StalledForwards>,
    /// The transport's guard, kept as long as the session (`logged_in`).
    pub(crate) guard: Option<crate::ssh_connect::KillGuard>,
    /// Refuses every re-key's host key, as `ClientHandler` would a changed
    /// one (russh's test server cannot switch keys at a re-key).
    pub refuse_rekey: bool,
    /// How the connection ended, as `ClientHandler` reads it.
    pub ended: Arc<Mutex<Option<crate::ssh_connect::ConnectionEnd>>>,
    /// The cipher, MAC and host-key algorithm the connection settled on.
    pub negotiated: Arc<Mutex<Option<(String, String, String)>>>,
    /// The compression each key exchange settled on (the first and every
    /// re-key), to the server and from it.
    pub compression: Arc<Mutex<Vec<[russh::compression::Compression; 2]>>>,
}

impl TestClient {
    pub(crate) fn new() -> (Self, Arc<Mutex<Vec<String>>>) {
        let offered = Arc::new(Mutex::new(Vec::new()));
        (
            TestClient {
                offered: Arc::clone(&offered),
                answer_after: None,
                forwarded: None,
                negotiated_kex: Arc::default(),
                unrequested: Default::default(),
                stalled: None,
                guard: None,
                refuse_rekey: false,
                ended: Arc::default(),
                negotiated: Arc::default(),
                compression: Arc::default(),
            },
            offered,
        )
    }
}

impl client::Handler for TestClient {
    type Error = russh::Error;

    // As the app's handlers (A-001); remote forwards are handled below.
    crate::ssh_connect::refuse_unrequested_channels!(except forwarded_tcpip);

    async fn check_server_key(&mut self, offered: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = offered else {
            return Ok(false);
        };
        self.offered.lock().unwrap().push(crate::ssh_manager::host_key_label(key));
        if let Some((delay, prompt)) = &self.answer_after {
            let _open = crate::ssh_connect::PromptOpen::new(prompt);
            tokio::time::sleep(*delay).await;
        }
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        *self.negotiated_kex.lock().unwrap() = Some(names.kex.as_ref().to_string());
        *self.negotiated.lock().unwrap() = Some((names.client_cipher.as_ref().to_string(), names.client_mac.as_ref().to_string(), names.key.as_str().to_string()));
        self.compression.lock().unwrap().push([names.client_compression.clone(), names.server_compression.clone()]);
        Ok(())
    }

    async fn check_server_key_rekey(&mut self, server_key: client::RekeyServerKey<'_>) -> Result<bool, Self::Error> {
        Ok(!self.refuse_rekey && crate::ssh_connect::rekey_key_verdict(server_key.presented, server_key.previous))
    }

    // As russh's default, and the end noted as `ClientHandler` notes it.
    async fn disconnected(&mut self, reason: client::DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        *self.ended.lock().unwrap() = Some(crate::ssh_connect::ConnectionEnd::from_reason(&reason));
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(e) => Err(e),
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Some(stalled) = &mut self.stalled {
            stalled.note()?;
        }
        let originator = (originator_address, originator_port);
        match &self.forwarded {
            Some(targets) => crate::tunnel::accept_forwarded_channel(targets, connected_port, originator, channel, reply).await,
            None => drop(reply),
        }
        Ok(())
    }
}
