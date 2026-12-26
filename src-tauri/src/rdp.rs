//! RDP sessions (`connection_type = 'rdp'`, schema 8).
//!
//! A saved RDP server is connected to from Rust only: its address, login and
//! settings come from the vault (`login_of_server`, `settings_of_server`),
//! never from the window, which may only add a password typed for this one
//! connection. IronRDP speaks the protocol; this module drives it: TCP through
//! `ssh_connect::connect_tcp`, TLS on ring, then the server's certificate
//! checked against `known_hosts` (key type `KEY_TYPE`, the store and the
//! trust-on-first-use rule of SSH host keys) BEFORE any credential, or the
//! user name, is sent (the negotiation's cookie is a neutral one),
//! then NLA (CredSSP, NTLM) with no network access of its own (`NoNetwork`).
//! With "Require NLA" (the default) only NLA is offered, so a server cannot
//! lower the login to plain TLS; without it TLS is offered too (xrdp).
//!
//! The picture: IronRDP decodes into a desktop image held here, and every
//! change goes to the window as the changed rectangles' pixels, raw bytes over
//! a Tauri `Channel` (`wire`). The window acknowledges what it drew; while
//! more than `MAX_UNACKED` bytes wait, changes are merged (`Pending`) and sent
//! later with the pixels of that moment, so a slow window skips pictures
//! instead of queueing them (measured in phase 0, `audit/plans/rdp.md`).
//!
//! Sessions live in `RdpSessions` (in `SshState`) and are stopped by the tab's
//! Disconnect, by a new connect on the same tab and by `teardown_profile`. The
//! session code holds no `AppHandle` of its own: the window is a `Sink`
//! callback, so the unit tests run it (the clipboard's `AppClipboard`, a
//! `WebviewWindow`, is built only by `rdp_connect`, which tests never reach).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

/// Desktop size limits, as Windows' display control accepts them.
pub(crate) const MIN_SIZE: u32 = 200;
pub(crate) const MAX_SIZE: u32 = 8192;
/// The `known_hosts.key_type` of an RDP server's TLS certificate.
pub(crate) const KEY_TYPE: &str = "rdp-tls";
/// Bytes sent to the window and not acknowledged yet, beyond which changes
/// wait (merged) for the window to catch up. 1 MiB keeps the delay of an
/// ordinary update near 10 ms (phase 0).
pub(crate) const MAX_UNACKED: u64 = 1 << 20;
/// Input batches waiting for the session: past this, input is refused (the
/// server has stopped reading).
const INPUT_QUEUE: usize = 256;
/// The most events in one input batch: the window sends a few at a time (a
/// move and a button, a key chord, a fast wheel's notches). Longer is refused
/// before it is queued (D-019: only a script in the page would send more).
pub(crate) const MAX_INPUT_EVENTS: usize = 512;
/// The most text in one batch (bytes): a phone's keyboard sends a word at a
/// time, or a dictated sentence.
pub(crate) const MAX_TEXT_INPUT: usize = 4096;
/// How long a stopped session gets to say goodbye before it is aborted.
const STOP_TIMEOUT: Duration = Duration::from_secs(3);
/// The user's time to answer the certificate prompt, as for SSH host keys.
pub(crate) const PROMPT_TIMEOUT: Duration = Duration::from_secs(90);

/// What the SSH-only paths (connecting, jump hosts, monitors) say about an
/// RDP server.
pub(crate) const NOT_SSH: &str = "[RDP] NOT_SSH: this server is an RDP server: it has no SSH connection, so no tunnels, monitor or jump host.";
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) const NOT_ON_ANDROID: &str = "[RDP] NOT_ON_ANDROID: only on a computer.";

// ---------------------------------------------------------------------------
// What this device can hold
// ---------------------------------------------------------------------------

/// What a computer and a phone do differently in a session. Passed to the
/// session rather than read from the build's target, so the tests run a
/// phone's rules on every system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Device {
    /// The largest desktop, a side and in all (pixels). A desktop is held
    /// several times over: the decoded picture, the messages to the window,
    /// the window's own copies.
    pub max_side: u32,
    pub max_area: u64,
    /// The largest picture message, in bytes. Android's WebView takes each
    /// message as one array of its small Java heap, and an array it cannot
    /// have ends the app with every session in it.
    pub max_message: usize,
    /// Bytes sent to a window and not acknowledged yet, beyond which changes
    /// wait (merged) for it to catch up.
    pub max_unacked: u64,
    /// The largest text taken from or offered to a server (UTF-16 bytes).
    /// Android hands a clipboard over in one message of at most 1 MiB, shared
    /// with whatever else the app is sending.
    pub max_clip_text: usize,
    /// The largest message gathered on a channel that has no limit of its own
    /// (the clipboard's, the sound's): past it the session ends, so it leaves
    /// room for what is refused in words, such as a very large picture. What a
    /// server sends is compressed: little traffic can make a long message.
    pub max_channel_message: usize,
    /// No shared folder, files or pictures in the clipboard, or windows for
    /// other monitors (`RdpSettings::for_device`).
    pub phone: bool,
}

impl Device {
    pub(crate) const COMPUTER: Device = Device {
        max_side: MAX_SIZE,
        max_area: MAX_SIZE as u64 * MAX_SIZE as u64,
        max_message: usize::MAX,
        max_unacked: MAX_UNACKED,
        max_clip_text: crate::rdp_clipboard::MAX_TEXT_BYTES,
        max_channel_message: 512 << 20,
        phone: false,
    };
    pub(crate) const PHONE: Device = Device {
        max_side: 4096,
        max_area: 3840 * 2160,
        max_message: 1 << 20,
        max_unacked: 2 << 20,
        max_clip_text: 512 << 10,
        max_channel_message: 64 << 20,
        phone: true,
    };
    pub(crate) const HERE: Device = if cfg!(target_os = "android") { Device::PHONE } else { Device::COMPUTER };

    /// `size` made to fit this device, its shape kept.
    fn bounded(&self, width: u32, height: u32) -> (u32, u32) {
        let (w, h) = (width.clamp(MIN_SIZE, MAX_SIZE), height.clamp(MIN_SIZE, MAX_SIZE));
        let side = f64::from(self.max_side) / f64::from(w.max(h));
        let area = (self.max_area as f64 / (f64::from(w) * f64::from(h))).sqrt();
        let shrink = side.min(area);
        if shrink >= 1.0 {
            return (w, h);
        }
        let smaller = |v: u32| ((f64::from(v) * shrink) as u32).max(MIN_SIZE);
        (smaller(w), smaller(h))
    }
}

/// How long a phone's window may leave pictures unacknowledged while it shows
/// the desktop. Tauri hands the page a channel's messages strictly in order:
/// one that got lost (a fetch the WebView gave up) freezes the channel for
/// good. The window then connects again, on a new one.
pub(crate) const STALLED_AFTER: Duration = Duration::from_secs(10);

/// What a window is told when its channel stalled.
const WINDOW_STALLED: &str = "[RDP] WINDOW_STALLED: this tab stopped taking pictures: connect again.";

/// Whether the window sees the desktop: its page says so, and on Android the
/// app's own state does too (Android may put the page to sleep before it could
/// say anything).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shown {
    page: bool,
    app: bool,
}

impl Default for Shown {
    fn default() -> Self {
        Shown { page: true, app: true }
    }
}

impl Shown {
    fn page(&mut self, shown: bool) {
        self.page = shown;
        // A page that runs again is one Android has brought back.
        self.app |= shown;
    }
    fn both(self) -> bool {
        self.page && self.app
    }
}

/// What the session, its sound and its registry entry share: whether its
/// window takes anything now.
#[derive(Debug, Default)]
pub(crate) struct Gate {
    hidden: AtomicBool,
    stalled: AtomicBool,
}

impl Gate {
    pub(crate) fn stalled(&self) -> bool {
        self.stalled.load(Ordering::Relaxed)
    }

    /// `sink`, to which nothing goes any more once the window stalled: what
    /// a frozen channel gets only piles up in the page.
    pub(crate) fn unless_stalled(self: &Arc<Self>, sink: Sink) -> Sink {
        let gate = Arc::clone(self);
        Arc::new(move |message| gate.stalled() || sink(message))
    }

    /// `sink` for the session's sound: none while the desktop is hidden (the
    /// channel's lines for the log still go).
    fn unless_hidden(self: &Arc<Self>, sink: Sink) -> Sink {
        let gate = Arc::clone(self);
        Arc::new(move |message| (message.starts_with(&wire::AUDIO.to_le_bytes()) && gate.hidden.load(Ordering::Relaxed)) || sink(message))
    }
}

/// Whether a session's windows are sent anything, and what waits for them
/// while they are not (the desktop is hidden, or its window stalled). What
/// changes meanwhile is not collected: the whole desktop goes when it is back.
#[derive(Debug)]
pub(crate) struct Curtain {
    open: bool,
    /// The pointer's newest message, for when it is back.
    pointer: Option<Vec<u8>>,
    /// The desktop changed size meanwhile.
    resized: bool,
}

/// What a change of `Curtain` asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    /// The desktop is back: the windows get its size, if it changed, all of
    /// its picture, and the pointer it has now.
    Shown { resized: bool, pointer: Option<Vec<u8>> },
    /// Nobody sees it any more.
    Hidden,
}

impl Default for Curtain {
    fn default() -> Self {
        Curtain { open: true, pointer: None, resized: false }
    }
}

impl Curtain {
    /// The desktop is shown now, or is not: what to do if that is new.
    fn turn(&mut self, visible: bool) -> Option<Turn> {
        if visible == self.open {
            return None;
        }
        self.open = visible;
        Some(if visible {
            Turn::Shown { resized: std::mem::take(&mut self.resized), pointer: self.pointer.take() }
        } else {
            Turn::Hidden
        })
    }

    /// A pointer message: to send now, or kept while the desktop is hidden.
    fn pointer(&mut self, message: Option<Vec<u8>>) -> Option<Vec<u8>> {
        if self.open {
            return message;
        }
        self.pointer = message.or(self.pointer.take());
        None
    }

    /// The desktop was started again (another size). True while it is hidden:
    /// the server draws again after this, and must be told once more.
    fn reactivated(&mut self) -> bool {
        self.resized |= !self.open;
        !self.open
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// A saved RDP server's settings (the `rdp_*` columns), as the form sends them.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RdpSettings {
    /// The desktop size; 0 x 0 takes the tab's size when connecting.
    pub width: u32,
    pub height: u32,
    /// Require NLA (CredSSP). Off: TLS without NLA is offered too, which
    /// xrdp needs; the password then goes to the server inside TLS.
    pub nla: bool,
    /// Share the clipboard with the server (schema 9).
    #[serde(default = "yes")]
    pub clipboard: bool,
    /// What the server draws, for the picture or for speed (schema 9).
    #[serde(default)]
    pub performance: Performance,
    /// A desktop that fits the tab is sized in the screen's own pixels and
    /// told the screen's scale, so a scaled (high-DPI) screen shows it sharp
    /// (schema 9).
    #[serde(default = "yes")]
    pub hidpi: bool,
    /// Files in the clipboard, both ways, when the clipboard is shared
    /// (schema 10; on, as Windows' own client).
    #[serde(default = "yes")]
    pub files: bool,
    /// The server's sound plays here (schema 10).
    #[serde(default = "yes")]
    pub sound: bool,
    /// A folder of this computer the server sees as a drive; empty for none
    /// (schema 10). Checked again when connecting (`drive_problem`): profiles
    /// move between computers, so it may not exist here.
    #[serde(default)]
    pub drive: String,
    /// The server may change, create and delete files in that folder;
    /// otherwise it only reads them (schema 10, off).
    #[serde(default)]
    pub drive_writable: bool,
    /// Monitors the server sees: the tab, and the others in windows of
    /// their own (schema 11; 1 to `MAX_MONITORS`).
    #[serde(default = "one_monitor")]
    pub monitors: u8,
    /// The keyboard layout the server is told (schema 12): 0, the server's
    /// own (Windows applies its layout to the keys, which go as scancodes;
    /// xrdp has no layout 0 and takes US), or a Windows keyboard layout ID
    /// from `KEYBOARD_LAYOUTS` (Windows loads it for the session, as for
    /// Microsoft's client; xrdp maps it to the X layout).
    #[serde(default)]
    pub keyboard_layout: u32,
}

fn one_monitor() -> u8 {
    1
}

/// The most monitors a server is given.
pub(crate) const MAX_MONITORS: u8 = 4;

/// The keyboard layouts a server can be told: Windows keyboard layout IDs
/// that xrdp maps too (its `xrdp_keyboard.ini`, `default_rdp_layouts`). The
/// form's list (`src/util/rdpSettings.ts`, `KEYBOARD_LAYOUTS`) names the same
/// ones; a test compares them.
pub(crate) const KEYBOARD_LAYOUTS: [u32; 21] = [
    0x0409, 0x0001_0409, 0x0809, 0x040C, 0x0813, 0x100C, 0x0807, 0x0407, 0x0410, 0x040A, 0x080A, 0x0816, 0x0416, 0x0406, 0x040B,
    0x0414, 0x041D, 0x0415, 0x0419, 0x0411, 0x0412,
];

fn yes() -> bool {
    true
}

impl Default for RdpSettings {
    fn default() -> Self {
        RdpSettings {
            width: 0,
            height: 0,
            nla: true,
            clipboard: true,
            performance: Performance::Balanced,
            hidpi: true,
            files: true,
            sound: true,
            drive: String::new(),
            drive_writable: false,
            monitors: 1,
            keyboard_layout: 0,
        }
    }
}

/// How much of the desktop's look the server draws (`rdp_performance`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Performance {
    /// Everything: wallpaper, window contents while dragging, animations,
    /// smoothed fonts, desktop composition.
    Quality,
    /// Windows' own client on a fast network: no window contents while
    /// dragging, no menu animations, smoothed fonts.
    #[default]
    Balanced,
    /// A slow link: no wallpaper, themes, animations, window contents while
    /// dragging, pointer shadow or font smoothing.
    Speed,
}

impl Performance {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Performance::Quality => "quality",
            Performance::Balanced => "balanced",
            Performance::Speed => "speed",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "quality" => Some(Performance::Quality),
            "balanced" => Some(Performance::Balanced),
            "speed" => Some(Performance::Speed),
            _ => None,
        }
    }
}

impl RdpSettings {
    /// Why these settings cannot be saved, if they cannot.
    pub(crate) fn problem(&self) -> Option<String> {
        let size = match (self.width, self.height) {
            (0, 0) => None,
            (0, _) | (_, 0) => Some("Give the desktop size both a width and a height, or neither to fit the tab.".into()),
            (w, h) if !(MIN_SIZE..=MAX_SIZE).contains(&w) || !(MIN_SIZE..=MAX_SIZE).contains(&h) => {
                Some(format!("The desktop size must be {MIN_SIZE} to {MAX_SIZE} pixels each way."))
            }
            _ => None,
        };
        let monitors = (!(1..=MAX_MONITORS).contains(&self.monitors)).then(|| format!("A server has 1 to {MAX_MONITORS} monitors."));
        let keyboard = (self.keyboard_layout != 0 && !KEYBOARD_LAYOUTS.contains(&self.keyboard_layout))
            .then(|| "Choose a keyboard layout from the list, or the server's own.".to_string());
        size.or(monitors).or(keyboard).or_else(|| saved_drive_problem(&self.drive))
    }
}

/// The longest shared folder path saved.
pub(crate) const MAX_DRIVE_PATH: usize = 1024;

/// Why a shared folder's path cannot be saved: it must be absolute on some
/// system (a profile moves between computers; it is checked for this one when
/// connecting, `drive_problem`), and hold no control characters.
pub(crate) fn saved_drive_problem(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    if path.len() > MAX_DRIVE_PATH || path.chars().any(char::is_control) {
        return Some("The shared folder's path is not valid.".into());
    }
    let b = path.as_bytes();
    let windows = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/');
    let unc = path.starts_with("\\\\");
    if !(path.starts_with('/') || windows || unc) {
        return Some("The shared folder must be a full path (choose it with Browse).".into());
    }
    None
}

impl RdpSettings {
    /// Whether the server gets a shared folder.
    pub(crate) fn shares_drive(&self) -> bool {
        !self.drive.is_empty()
    }

    /// These settings as this device can follow them, and what is left out,
    /// for the user. A phone has no folder or files to share (an app sees
    /// only its own) and one window. The saved settings stay as they are, for
    /// the computers that share the profile.
    pub(crate) fn for_device(mut self, device: &Device) -> (Self, Vec<&'static str>) {
        let mut left_out = Vec::new();
        if !device.phone {
            return (self, left_out);
        }
        if self.shares_drive() {
            left_out.push("the shared folder");
        }
        if self.monitors > 1 {
            left_out.push("the other monitors");
        }
        // Files are on by default for every server: nothing to say about.
        self.files = false;
        self.drive = String::new();
        self.drive_writable = false;
        self.monitors = 1;
        (self, left_out)
    }

    /// The layout the window's shortcuts use, told to a server whose saved
    /// layout is its own: a phone has no keyboard of its own to go by, and
    /// Ctrl+Z is a key's place, not a letter. The saved choice wins.
    pub(crate) fn with_layout(mut self, layout: Option<u32>) -> Self {
        if let Some(l) = layout.filter(|l| self.keyboard_layout == 0 && KEYBOARD_LAYOUTS.contains(l)) {
            self.keyboard_layout = l;
        }
        self
    }
}

/// The largest scale Windows takes (percent).
pub(crate) const MAX_SCALE: u32 = 500;

/// A desktop's size in its own pixels and the scale its server is told
/// (percent; 100 is none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Display {
    pub width: u16,
    pub height: u16,
    pub scale: u32,
}

/// The desktop to ask the server for. A saved size is used as it is. One that
/// fits the tab takes the tab's size (CSS pixels); with `hidpi` and a scaled
/// screen (`screen_scale`, the window's device pixel ratio in percent) it is
/// sized in the screen's own pixels and the server is told the scale, so text
/// is drawn sharp at its usual size. Kept within range and within what this
/// device can hold, the width even (Windows wants an even width for a
/// monitor).
pub(crate) fn display(settings: &RdpSettings, tab_width: u32, tab_height: u32, screen_scale: u32, device: &Device) -> Display {
    let (w, h, scale) = if settings.width != 0 {
        (settings.width, settings.height, 100)
    } else if settings.hidpi && screen_scale > 100 {
        let scale = screen_scale.min(MAX_SCALE);
        (tab_width.saturating_mul(scale) / 100, tab_height.saturating_mul(scale) / 100, scale)
    } else {
        (tab_width, tab_height, 100)
    };
    let (w, h) = device.bounded(w, h);
    Display { width: (w & !1) as u16, height: h as u16, scale }
}

/// The device scale factor that goes with a desktop scale (Windows takes 100,
/// 140 or 180).
pub(crate) fn device_scale(scale: u32) -> u32 {
    match scale {
        0..=139 => 100,
        140..=179 => 140,
        _ => 180,
    }
}

/// The drawing flags and connection type a performance setting asks for.
pub(crate) fn performance_flags(p: Performance) -> (ironrdp_pdu::rdp::client_info::PerformanceFlags, ironrdp_pdu::gcc::ConnectionType) {
    use ironrdp_pdu::gcc::ConnectionType;
    use ironrdp_pdu::rdp::client_info::PerformanceFlags as F;
    match p {
        Performance::Quality => (F::ENABLE_FONT_SMOOTHING | F::ENABLE_DESKTOP_COMPOSITION, ConnectionType::Lan),
        Performance::Balanced => (F::DISABLE_FULLWINDOWDRAG | F::DISABLE_MENUANIMATIONS | F::ENABLE_FONT_SMOOTHING, ConnectionType::Lan),
        Performance::Speed => (
            F::DISABLE_WALLPAPER
                | F::DISABLE_FULLWINDOWDRAG
                | F::DISABLE_MENUANIMATIONS
                | F::DISABLE_THEMING
                | F::DISABLE_CURSOR_SHADOW
                | F::DISABLE_CURSORSETTINGS,
            ConnectionType::BroadbandLow,
        ),
    }
}

/// Whether a saved server is an RDP one (`false` for a missing row, which the
/// caller reports in its own way).
pub(crate) fn is_rdp_server(conn: &rusqlite::Connection, id: i64) -> bool {
    conn.query_row("SELECT connection_type = 'rdp' FROM servers WHERE id = ?1", [id], |r| r.get::<_, bool>(0))
        .unwrap_or(false)
}

fn row_missing(e: rusqlite::Error) -> String {
    match e {
        rusqlite::Error::QueryReturnedNoRows => "[RDP] NO_SERVER: this server no longer exists.".into(),
        other => format!("[DATABASE] READ_FAILED: {other}"),
    }
}

/// A saved RDP server's settings, from the vault. Values a hand-edited vault
/// could hold out of range are refused here as well as when saving.
pub(crate) fn settings_of_server(conn: &rusqlite::Connection, id: i64) -> Result<RdpSettings, String> {
    type Row = (String, i64, i64, i64, i64, String, i64, (i64, i64, String, i64, i64, i64));
    let (kind, width, height, nla, clipboard, performance, hidpi, (files, sound, drive, drive_writable, monitors, keyboard_layout)): Row = conn
        .query_row(
            "SELECT connection_type, rdp_width, rdp_height, rdp_nla, rdp_clipboard, rdp_performance, rdp_hidpi, rdp_files, rdp_sound, rdp_drive, rdp_drive_writable, rdp_monitors, rdp_keyboard_layout FROM servers WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, (r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?))),
        )
        .map_err(row_missing)?;
    if kind != "rdp" {
        return Err("[RDP] NOT_RDP: this server is not an RDP server.".into());
    }
    let size = |v: i64| u32::try_from(v).unwrap_or(u32::MAX);
    let performance = Performance::parse(&performance)
        .ok_or_else(|| format!("[RDP] BAD_SETTINGS: \"{}\" is not a performance setting. Edit the server.", crate::open_guard::visible_text(&performance)))?;
    let settings = RdpSettings {
        width: size(width),
        height: size(height),
        nla: nla != 0,
        clipboard: clipboard != 0,
        performance,
        hidpi: hidpi != 0,
        files: files != 0,
        sound: sound != 0,
        drive,
        drive_writable: drive_writable != 0,
        monitors: u8::try_from(monitors).unwrap_or(u8::MAX),
        keyboard_layout: u32::try_from(keyboard_layout).unwrap_or(u32::MAX),
    };
    match settings.problem() {
        Some(p) => Err(format!("[RDP] BAD_SETTINGS: {p} Edit the server.")),
        None => Ok(settings),
    }
}

// ---------------------------------------------------------------------------
// Login
/// The SSH server an RDP server is reached through, with its login, as a
/// session to it would log in (its proxy, its own jump host), or None. Read
/// from the vault at every connect. The jump host must be an SSH server with
/// a saved login (`resolve_node_auth_for_monitor` refuses the others).
pub(crate) fn jump_of_server(conn: &rusqlite::Connection, id: i64) -> Result<Option<crate::monitor::NodeAuth>, String> {
    let jump: Option<i64> = conn.query_row("SELECT jump_host_id FROM servers WHERE id = ?1", [id], |r| r.get(0)).map_err(row_missing)?;
    let Some(jump) = jump else { return Ok(None) };
    let jump = i32::try_from(jump).map_err(|_| "[RDP] BAD_SETTINGS: this server's jump host is not valid. Edit the server.".to_string())?;
    if !conn.query_row("SELECT EXISTS(SELECT 1 FROM servers WHERE id = ?1)", [jump], |r| r.get::<_, bool>(0)).map_err(|e| e.to_string())? {
        return Err("[RDP] NO_JUMP_HOST: the jump host of this server no longer exists. Edit the server.".into());
    }
    let mut hop = crate::resolve_node_auth_for_monitor(conn, jump).map_err(|e| format!("[RDP] JUMP_HOST: the jump host: {e}"))?;
    // It carries TLS (`AlgorithmPolicy::of_hop`).
    hop.policy.compress = false;
    Ok(Some(hop))
}

// ---------------------------------------------------------------------------

/// What logging in to an RDP server takes, read from the vault. No `Debug`:
/// it holds the password.
pub(crate) struct RdpLogin {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    /// None: the window asks for it (`EndKind::NeedsPassword`).
    pub password: Option<String>,
}

/// `DOMAIN\user` gives the domain apart, as Windows clients do; `user@domain`
/// (a UPN) and a plain name go as they are.
pub(crate) fn split_user(raw: &str) -> (String, Option<String>) {
    let raw = raw.trim();
    match raw.split_once('\\') {
        Some((domain, user)) if !domain.trim().is_empty() && !user.trim().is_empty() => {
            (user.trim().to_string(), Some(domain.trim().to_string()))
        }
        _ => (raw.to_string(), None),
    }
}

/// The login of a saved RDP server, by the rule SSH servers follow: a saved
/// login ("vault") or the server's own user name and password ("custom_pass").
/// RDP takes a user name and a password only, so an SSH key login is refused.
pub(crate) fn login_of_server(conn: &rusqlite::Connection, id: i64) -> Result<RdpLogin, String> {
    type Row = (String, String, i64, Option<String>, Option<String>, Option<String>, Option<i64>, Option<String>, Option<String>, Option<String>);
    let (kind, host, port, auth_type, s_user, s_pass, c_id, c_auth, c_user, c_pass): Row = conn
        .query_row(
            "SELECT s.connection_type, s.host, s.port, s.auth_type, s.username, s.password, c.id, c.auth_type, c.username, c.password
             FROM servers s LEFT JOIN credentials c ON s.credential_id = c.id WHERE s.id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)),
        )
        .map_err(row_missing)?;
    if kind != "rdp" {
        return Err("[RDP] NOT_RDP: this server is not an RDP server.".into());
    }
    let port = u16::try_from(port).ok().filter(|p| *p != 0).ok_or("[RDP] BAD_PORT: this server's port is not valid. Edit the server.")?;
    if host.trim().is_empty() {
        return Err("[RDP] NO_HOST: this server has no address. Edit the server.".into());
    }
    let (user, password) = match auth_type.as_deref().unwrap_or("vault") {
        "vault" => {
            if c_id.is_none() {
                return Err("[RDP] NO_LOGIN: this server uses a saved login, but none is set (it may have been deleted). Edit the server and pick one.".into());
            }
            if c_auth.as_deref() == Some("key") {
                return Err("[RDP] KEY_LOGIN: the saved login this server uses is an SSH key login; RDP needs a user name and a password. Edit the server.".into());
            }
            (c_user, c_pass)
        }
        "custom_pass" => (s_user, s_pass),
        _ => return Err("[RDP] KEY_LOGIN: RDP needs a user name and a password, not an SSH key. Edit the server.".into()),
    };
    let user = user.unwrap_or_default();
    if user.trim().is_empty() {
        return Err("[RDP] NO_USER: this server has no user name. Edit the server.".into());
    }
    let (username, domain) = split_user(&user);
    Ok(RdpLogin { host: host.trim().to_string(), port, username, domain, password: password.filter(|p| !p.is_empty()) })
}

// ---------------------------------------------------------------------------
// The server's certificate
// ---------------------------------------------------------------------------

/// What `known_hosts` keeps for an RDP server: the SHA-256 of its certificate
/// (DER), in the SSH fingerprints' format (base64, no padding).
pub(crate) fn cert_fingerprint(der: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(der))
}

/// The certificate's SHA-1 thumbprint, as Windows shows it (certlm.msc,
/// `Cert:\LocalMachine\Remote Desktop`), so the user can compare it there.
/// Shown only; trust is the SHA-256 fingerprint.
pub(crate) fn cert_thumbprint(der: &[u8]) -> String {
    use sha1::Digest;
    hex::encode_upper(sha1::Sha1::digest(der))
}

/// The open profile's vault, as `DbState` holds it.
pub(crate) type Db = Arc<StdMutex<Option<rusqlite::Connection>>>;
/// The prompts waiting for the user, by nonce (`SshState::fp_txs`): the
/// window answers RDP certificates through `verify_fingerprint_response`.
pub(crate) type FpTxs = Arc<tokio::sync::Mutex<HashMap<String, oneshot::Sender<bool>>>>;
/// The window: false once it is gone.
pub(crate) type Sink = Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>;

/// What the certificate check needs.
pub(crate) struct CertCheck<'a> {
    pub host: &'a str,
    pub port: u16,
    pub db: &'a Db,
    pub fp_txs: &'a FpTxs,
    pub sink: &'a Sink,
    pub epoch: &'a crate::ssh_manager::ProfileEpoch,
    pub timeout: Duration,
}

/// Checks the server's certificate against `known_hosts`, and asks the user
/// about one that is new or changed (the window shows `wire::PROMPT`; the
/// answer comes back through `fp_txs` under the prompt's nonce). Fails closed:
/// an unreadable store, no answer, a refusal or a lock meanwhile end the
/// connection before any credential is sent.
pub(crate) async fn check_certificate(c: &CertCheck<'_>, der: &[u8], subject: &str) -> Result<(), Ended> {
    use crate::ssh_manager::{lookup_known_host, store_host_key, KnownHost};
    let fingerprint = cert_fingerprint(der);
    let log = |level: u8, text: &str| (c.sink)(wire::text(wire::LOG, level, text));
    let verdict = match c.db.lock() {
        Ok(guard) => lookup_known_host(guard.as_ref(), c.host, c.port, &fingerprint, KEY_TYPE),
        Err(_) => Err("the database lock is poisoned".to_string()),
    }
    .map_err(|e| Ended::new(EndKind::Failed, format!("The saved certificates could not be read ({e}); refusing the connection rather than treating the server as new.")))?;
    let (mismatch, prior) = match verdict {
        KnownHost::Trusted => {
            log(wire::LOG_SUCCESS, "Server certificate verified (known).");
            return Ok(());
        }
        KnownHost::Changed { prior } => (true, prior),
        // Only an SSH key on file for this address and port: a different
        // service answers where one was trusted. As alarming as a change.
        KnownHost::OtherTypes { others } => (true, others.into_iter().map(|(_, f)| f).collect()),
        KnownHost::Unknown => (false, Vec::new()),
    };
    log(
        if mismatch { wire::LOG_ERROR } else { wire::LOG_WARN },
        if mismatch {
            "WARNING: the server's certificate has CHANGED since you last connected. This could be a man-in-the-middle attack, or a new certificate. Waiting for your answer…"
        } else {
            "The server's certificate is not known yet. Waiting for your answer…"
        },
    );
    let nonce = {
        use rand::Rng;
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill(&mut bytes);
        hex::encode(bytes)
    };
    let (tx, rx) = oneshot::channel();
    c.fp_txs.lock().await.insert(nonce.clone(), tx);
    let prompt = serde_json::json!({
        "host": c.host,
        "port": c.port,
        "fingerprint": format!("SHA256:{fingerprint}"),
        "thumbprint": cert_thumbprint(der),
        "subject": subject,
        "mismatch": mismatch,
        "priorFingerprints": prior.iter().map(|f| format!("SHA256:{f}")).collect::<Vec<_>>(),
        "nonce": nonce,
    });
    (c.sink)(wire::text(wire::PROMPT, 0, &prompt.to_string()));
    let answer = tokio::time::timeout(c.timeout, rx).await;
    c.fp_txs.lock().await.remove(&nonce);
    let dismissed = || (c.sink)(wire::text(wire::PROMPT_DISMISS, 0, &nonce));
    match answer {
        Ok(Ok(true)) if c.epoch.current() => {
            let saved = match c.db.lock() {
                Ok(guard) => match guard.as_ref() {
                    Some(conn) => store_host_key(conn, c.host, c.port, &fingerprint, KEY_TYPE, mismatch).map_err(|e| e.to_string()),
                    None => Err("no profile is open".to_string()),
                },
                Err(_) => Err("the database lock is poisoned".to_string()),
            };
            match saved {
                Ok(()) => log(wire::LOG_SUCCESS, "Certificate accepted and saved."),
                Err(e) => log(wire::LOG_WARN, &format!("Certificate accepted for this connection, but it could not be saved ({e}). You will be asked again next time.")),
            };
            Ok(())
        }
        Ok(Ok(true)) => Err(Ended::new(EndKind::Closed, "The profile was locked.")),
        Ok(Ok(false)) | Ok(Err(_)) => {
            dismissed();
            Err(Ended::new(EndKind::CertificateRefused, "The server's certificate was refused, so neither your user name nor your password was sent to it."))
        }
        Err(_) => {
            dismissed();
            Err(Ended::new(EndKind::CertificateRefused, format!("No answer about the certificate within {} seconds, so neither your user name nor your password was sent to the server.", c.timeout.as_secs())))
        }
    }
}

// ---------------------------------------------------------------------------
// How a session ended
// ---------------------------------------------------------------------------

/// How a session ended, as the window shows it (`wire::ENDED`'s code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum EndKind {
    /// Solanum ended it: Disconnect, the tab closed, the profile locked.
    Closed = 0,
    /// The server ended it (signed out, disconnected by an administrator).
    ByServer = 1,
    /// The connection was lost.
    Lost = 2,
    /// It never connected.
    Failed = 3,
    /// The server refused the login.
    AuthFailed = 4,
    /// No password is saved: the window asks for one.
    NeedsPassword = 5,
    /// The user refused the certificate, or did not answer.
    CertificateRefused = 6,
}

/// What a Windows logon status (an NTSTATUS the server put in its CredSSP
/// answer) means for the user, and whether typing the password again can
/// help (`AuthFailed`) or not (`Failed`).
pub(crate) fn logon_status(code: u32) -> Option<(EndKind, &'static str)> {
    Some(match code {
        // Wrong password, no such user.
        0xC000_006A | 0xC000_006D | 0xC000_0064 => (EndKind::AuthFailed, "The server refused the login: check the user name and the password."),
        0xC000_0071 | 0xC000_0224 => (EndKind::Failed, "The password of this account has expired or must be changed: change it on the server, or with the Windows client, first."),
        0xC000_0234 => (EndKind::Failed, "This account is locked out on the server (too many failed logins): wait, or ask an administrator."),
        0xC000_0072 => (EndKind::Failed, "This account is disabled on the server."),
        0xC000_0193 => (EndKind::Failed, "This account has expired on the server."),
        // Account restriction, logon hours, workstation.
        0xC000_006E..=0xC000_0070 => {
            (EndKind::Failed, "The server's account restrictions refuse this login (a blank password, logon hours or allowed computers, for example).")
        }
        0xC000_015B => (EndKind::Failed, "This user may not log in through Remote Desktop: add it to the server's Remote Desktop Users group."),
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ended {
    pub kind: EndKind,
    pub text: String,
}

impl Ended {
    pub(crate) fn new(kind: EndKind, text: impl Into<String>) -> Self {
        Ended { kind, text: text.into() }
    }
}

// ---------------------------------------------------------------------------
// To the window
// ---------------------------------------------------------------------------

/// Messages to the window, raw bytes over the session's `Channel`: an 8-byte
/// header (kind, count, little-endian u32 each), then the body.
pub(crate) mod wire {
    pub const HEADER_LEN: usize = 8;
    /// `count` rectangles: x, y, w, h (u16 each), then w*h RGBA pixels.
    pub const RECTS: u32 = 1;
    /// Connected; this window's monitor is w x h of the desktop's pixels at a
    /// scale s (percent), at x, y in the desktop (0, 0 for the tab), u16 each.
    /// Also after a reactivation or a resize.
    pub const DESKTOP: u32 = 2;
    /// The session ended: code (u8, `EndKind`), then the text (UTF-8).
    pub const ENDED: u32 = 3;
    /// The server's pointer: w, h, hotspot x, y (u16 each), then RGBA.
    pub const POINTER: u32 = 4;
    pub const POINTER_DEFAULT: u32 = 5;
    pub const POINTER_HIDDEN: u32 = 6;
    /// A line for the connection log: level (u8), then the text.
    pub const LOG: u32 = 7;
    /// The certificate prompt: 0, then JSON.
    pub const PROMPT: u32 = 8;
    /// The prompt is over (refused or timed out): 0, then its nonce.
    pub const PROMPT_DISMISS: u32 = 9;
    /// Sound to play: channels (u16), samples a second (u32), then 16-bit
    /// little-endian samples, interleaved (`rdp_sound`).
    pub const AUDIO: u32 = 10;
    /// A short notice over the desktop: level (u8), then the text.
    pub const NOTICE: u32 = 11;
    /// Files copied on the server, too many to fetch by themselves: count
    /// (u32), total bytes (u64), the offer's number (u32), which "Save to…"
    /// sends back. The window offers "Save to…".
    pub const FILES_OFFER: u32 = 12;
    /// Whether the server takes characters as such (`InputEvent::Text`):
    /// `count` 1 or 0; then the keyboard layout it was told (u32, 0 when it
    /// was left to its own). Once a connection, before its first `DESKTOP`.
    pub const KEYBOARD: u32 = 13;

    pub const LOG_INFO: u8 = 0;
    pub const LOG_SUCCESS: u8 = 1;
    pub const LOG_WARN: u8 = 2;
    pub const LOG_ERROR: u8 = 3;

    pub fn header(kind: u32, count: u32, body: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER_LEN + body);
        v.extend_from_slice(&kind.to_le_bytes());
        v.extend_from_slice(&count.to_le_bytes());
        v
    }

    pub fn text(kind: u32, code: u8, text: &str) -> Vec<u8> {
        let mut v = header(kind, 0, 1 + text.len());
        v.push(code);
        v.extend_from_slice(text.as_bytes());
        v
    }

    /// The window's monitor is w x h of the desktop's pixels at x, y, its
    /// server told `scale` (percent): the window shows it at w x h * 100 /
    /// scale CSS pixels, and adds x, y to the pointer's place.
    pub fn desktop(w: u16, h: u16, scale: u32, x: u16, y: u16) -> Vec<u8> {
        let mut v = header(DESKTOP, 0, 10);
        v.extend_from_slice(&w.to_le_bytes());
        v.extend_from_slice(&h.to_le_bytes());
        v.extend_from_slice(&(scale.min(u32::from(u16::MAX)) as u16).to_le_bytes());
        v.extend_from_slice(&x.to_le_bytes());
        v.extend_from_slice(&y.to_le_bytes());
        v
    }

    /// How the server takes typing.
    pub fn keyboard(unicode: bool, layout: u32) -> Vec<u8> {
        let mut v = header(KEYBOARD, u32::from(unicode), 4);
        v.extend_from_slice(&layout.to_le_bytes());
        v
    }

    /// The files offer.
    pub fn files_offer(count: usize, total: u64, offer: u32) -> Vec<u8> {
        let mut v = header(FILES_OFFER, 0, 16);
        v.extend_from_slice(&u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes());
        v.extend_from_slice(&total.to_le_bytes());
        v.extend_from_slice(&offer.to_le_bytes());
        v
    }

    /// A block of sound.
    pub fn audio(channels: u16, rate: u32, samples: &[u8]) -> Vec<u8> {
        let mut v = header(AUDIO, 0, 6 + samples.len());
        v.extend_from_slice(&channels.to_le_bytes());
        v.extend_from_slice(&rate.to_le_bytes());
        v.extend_from_slice(samples);
        v
    }

    /// The largest pointer a server may send ([MS-RDPBCGR] 2.2.9.1.1.4.4,
    /// large pointers): anything bigger is not passed on.
    pub const MAX_POINTER: u16 = 384;

    /// A pointer image; `None` when its size and data disagree, or it is
    /// larger than `MAX_POINTER` either way.
    pub fn pointer(w: u16, h: u16, hot_x: u16, hot_y: u16, rgba: &[u8]) -> Option<Vec<u8>> {
        if w > MAX_POINTER || h > MAX_POINTER || rgba.len() != usize::from(w) * usize::from(h) * 4 {
            return None;
        }
        let mut v = header(POINTER, 0, 8 + rgba.len());
        for n in [w, h, hot_x, hot_y] {
            v.extend_from_slice(&n.to_le_bytes());
        }
        v.extend_from_slice(rgba);
        Some(v)
    }

    /// Copies `rects` (in a monitor's own coordinates, the monitor at
    /// `origin` in the desktop) out of the desktop's RGBA image of `stride`
    /// bytes per row, alpha made opaque (the decoder leaves it unset). The
    /// rectangles lie inside the image (`super::Rect::within`).
    pub fn rects(data: &[u8], stride: usize, rects: &[super::Rect], origin: (u16, u16)) -> Vec<u8> {
        let body: usize = rects.iter().map(|r| 8 + r.area() as usize * 4).sum();
        let mut out = header(RECTS, rects.len() as u32, body);
        for r in rects {
            for n in [r.x, r.y, r.w, r.h] {
                out.extend_from_slice(&n.to_le_bytes());
            }
            for row in r.y..r.y + r.h {
                let start = (usize::from(origin.1) + usize::from(row)) * stride + (usize::from(origin.0) + usize::from(r.x)) * 4;
                let base = out.len();
                out.extend_from_slice(&data[start..start + r.w as usize * 4]);
                for a in out[base..].iter_mut().skip(3).step_by(4) {
                    *a = 255;
                }
            }
        }
        out
    }
}

/// A changed rectangle of the desktop, exclusive end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Rect {
    /// The part of this rectangle (in the desktop) on monitor `m`, in the
    /// monitor's own coordinates.
    pub(crate) fn within(&self, m: &Monitor) -> Option<Rect> {
        let (x0, y0) = (self.x.max(m.x), self.y.max(m.y));
        let x1 = (u32::from(self.x) + u32::from(self.w)).min(u32::from(m.x) + u32::from(m.width));
        let y1 = (u32::from(self.y) + u32::from(self.h)).min(u32::from(m.y) + u32::from(m.height));
        (u32::from(x0) < x1 && u32::from(y0) < y1).then(|| Rect { x: x0 - m.x, y: y0 - m.y, w: (x1 - u32::from(x0)) as u16, h: (y1 - u32::from(y0)) as u16 })
    }
}

/// One monitor of the remote desktop: where it sits in the desktop and its
/// size, in the desktop's pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Monitor {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

/// A monitor's size as servers take it: within `MIN_SIZE`..`MAX_SIZE`, and
/// an even width ([MS-RDPEDISP] 2.2.2.2.1).
pub(crate) fn monitor_size(width: u16, height: u16) -> (u16, u16) {
    let (min, max) = (MIN_SIZE as u16, MAX_SIZE as u16);
    (width.clamp(min, max) & !1, height.clamp(min, max))
}

/// Monitors side by side, left to right, tops aligned: the first (the tab,
/// the primary) at 0, 0.
pub(crate) fn layout(sizes: &[(u16, u16)]) -> Vec<Monitor> {
    let mut x = 0u16;
    sizes
        .iter()
        .map(|&(w, h)| {
            let (width, height) = monitor_size(w, h);
            let m = Monitor { x, y: 0, width, height };
            x = x.saturating_add(width);
            m
        })
        .collect()
}

/// A monitor beside the tab: its size (the desktop's pixels), and whether its
/// window is open (a closed one is taken out of the server's layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExtraMonitor {
    pub size: (u16, u16),
    pub shown: bool,
}

/// Where each monitor sits: the tab's (`primary`) first, then the others in
/// order, `None` for those not shown.
pub(crate) fn monitor_rects(primary: (u16, u16), extra: &[ExtraMonitor]) -> Vec<Option<Monitor>> {
    let sizes: Vec<(u16, u16)> = std::iter::once(primary).chain(extra.iter().filter(|e| e.shown).map(|e| e.size)).collect();
    let mut placed = layout(&sizes).into_iter();
    let mut rects = vec![placed.next()];
    rects.extend(extra.iter().map(|e| if e.shown { placed.next() } else { None }));
    rects
}

/// The desktop that holds `monitors`.
pub(crate) fn bounds(monitors: &[Monitor]) -> (u16, u16) {
    let w = monitors.iter().map(|m| m.x.saturating_add(m.width)).max().unwrap_or(0);
    let h = monitors.iter().map(|m| m.y.saturating_add(m.height)).max().unwrap_or(0);
    (w, h)
}

/// Whether a desktop the server answered with (at connect or after a
/// reactivation) is one Solanum may hold for a session of `monitors`: no
/// larger than it could have asked for (`MAX_SIZE` a monitor, side by side),
/// and not empty. The size comes from the server's capabilities, two `u16`
/// nothing upstream checks: 65535 x 65535 would be a 16 GiB image, and a
/// failed allocation aborts the whole process, every session with it (D-001).
/// A phone holds less (`Device`).
pub(crate) fn desktop_fits(monitors: usize, size: (u16, u16), device: &Device) -> bool {
    let monitors = monitors.clamp(1, usize::from(MAX_MONITORS));
    let most_wide = (monitors as u32).saturating_mul(device.max_side);
    let area = u64::from(size.0) * u64::from(size.1);
    size.0 > 0 && size.1 > 0 && u32::from(size.0) <= most_wide && u32::from(size.1) <= device.max_side && area <= device.max_area.saturating_mul(monitors as u64)
}

impl Rect {
    /// From IronRDP's inclusive rectangle, cut to the desktop; None if
    /// nothing of it is on the desktop.
    pub(crate) fn from_inclusive(left: u16, top: u16, right: u16, bottom: u16, width: u16, height: u16) -> Option<Rect> {
        if width == 0 || height == 0 {
            return None;
        }
        let right = right.min(width - 1);
        let bottom = bottom.min(height - 1);
        if left > right || top > bottom {
            return None;
        }
        Some(Rect { x: left, y: top, w: right - left + 1, h: bottom - top + 1 })
    }
    pub(crate) fn area(&self) -> u64 {
        u64::from(self.w) * u64::from(self.h)
    }
    fn contains(&self, o: &Rect) -> bool {
        o.x >= self.x
            && o.y >= self.y
            && u32::from(o.x) + u32::from(o.w) <= u32::from(self.x) + u32::from(self.w)
            && u32::from(o.y) + u32::from(o.h) <= u32::from(self.y) + u32::from(self.h)
    }
}

/// Changed areas not sent yet.
#[derive(Default, Debug)]
pub(crate) struct Pending(Vec<Rect>);

impl Pending {
    pub(crate) fn add(&mut self, r: Rect) {
        if self.0.iter().any(|q| q.contains(&r)) {
            return;
        }
        self.0.retain(|q| !r.contains(q));
        self.0.push(r);
    }

    /// What to send: the rectangles, or their bounding box when there are
    /// many of them or they cover most of it anyway.
    pub(crate) fn take(&mut self) -> Vec<Rect> {
        let rects = std::mem::take(&mut self.0);
        if rects.len() <= 1 {
            return rects;
        }
        let x0 = rects.iter().map(|r| r.x).min().unwrap_or(0);
        let y0 = rects.iter().map(|r| r.y).min().unwrap_or(0);
        let x1 = rects.iter().map(|r| u32::from(r.x) + u32::from(r.w)).max().unwrap_or(0);
        let y1 = rects.iter().map(|r| u32::from(r.y) + u32::from(r.h)).max().unwrap_or(0);
        let bb = Rect { x: x0, y: y0, w: (x1 - u32::from(x0)) as u16, h: (y1 - u32::from(y0)) as u16 };
        let sum: u64 = rects.iter().map(Rect::area).sum();
        if rects.len() > 32 || sum * 4 >= bb.area() * 3 {
            vec![bb]
        } else {
            rects
        }
    }

    /// What to send in one message of at most `max` bytes of rectangles
    /// (`take`, cut into rows where needed); the rest stays pending. A
    /// message always holds at least one row.
    pub(crate) fn take_up_to(&mut self, max: usize) -> Vec<Rect> {
        let mut out = Vec::new();
        let mut room = max;
        let mut rects = self.take().into_iter();
        for r in rects.by_ref() {
            let row = usize::from(r.w) * 4;
            let rows = room.saturating_sub(8) / row.max(1);
            if rows >= usize::from(r.h) {
                room -= 8 + row * usize::from(r.h);
                out.push(r);
                continue;
            }
            let now = if out.is_empty() { rows.max(1) } else { rows } as u16;
            if now > 0 {
                out.push(Rect { h: now, ..r });
            }
            if now < r.h {
                self.0.push(Rect { y: r.y + now, h: r.h - now, ..r });
            }
            break;
        }
        self.0.extend(rects);
        out
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

/// The pointer images a server may send, in bytes a second (and at once):
/// one is a few KiB, the largest `wire::MAX_POINTER` 576 KiB.
pub(crate) const POINTER_RATE: u64 = 2 << 20;

/// Pointer messages on their way to the windows, which do not acknowledge
/// them as they do pictures: past `POINTER_RATE` the newest one waits (it
/// replaces one waiting already) instead of a server's flood queueing in the
/// windows' channels (D-012).
#[derive(Debug)]
pub(crate) struct PointerPace {
    tokens: u64,
    at: Option<std::time::Instant>,
    held: Option<Vec<u8>>,
}

impl Default for PointerPace {
    fn default() -> Self {
        PointerPace { tokens: POINTER_RATE, at: None, held: None }
    }
}

impl PointerPace {
    /// A pointer message at `now`: what to send now, if anything.
    pub(crate) fn offer(&mut self, now: std::time::Instant, message: Vec<u8>) -> Option<Vec<u8>> {
        self.held = Some(message);
        self.take(now)
    }

    /// The message held back, once the budget allows it.
    pub(crate) fn take(&mut self, now: std::time::Instant) -> Option<Vec<u8>> {
        let size = self.held.as_ref()?.len() as u64;
        if let Some(at) = self.at {
            let earned = now.saturating_duration_since(at).as_nanos() * u128::from(POINTER_RATE) / 1_000_000_000;
            self.tokens = self.tokens.saturating_add(u64::try_from(earned).unwrap_or(u64::MAX)).min(POINTER_RATE);
        }
        self.at = Some(now);
        if self.tokens < size {
            return None;
        }
        self.tokens -= size;
        self.held.take()
    }

    /// Whether a message waits.
    pub(crate) fn holds(&self) -> bool {
        self.held.is_some()
    }
}

// ---------------------------------------------------------------------------
// From the window
// ---------------------------------------------------------------------------

/// Mouse and keyboard input, as the window sends it.
#[derive(serde::Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "camelCase")]
pub(crate) enum InputEvent {
    /// The pointer at x, y of the desktop.
    Move { x: u16, y: u16 },
    /// `button` as the DOM numbers it (0 left, 1 middle, 2 right, 3 back, 4 forward).
    Button { button: u8, down: bool },
    /// 120 units per notch; positive is away from the user (up, right).
    Wheel { vertical: bool, units: i16 },
    /// A PC scancode (set 1; 0xE0xx for the extended keys).
    Key { code: u16, down: bool },
    /// Characters, typed as they are whatever the server's layout (a phone's
    /// keyboard). Control characters are dropped: Enter, Tab and Backspace
    /// are keys.
    Text { text: String },
    /// Release every key and button held (the window lost the focus).
    ReleaseAll,
}

/// Never what was typed: it may be a password.
impl std::fmt::Debug for InputEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InputEvent::Move { x, y } => write!(f, "Move({x}, {y})"),
            InputEvent::Button { button, down } => write!(f, "Button({button}, down: {down})"),
            InputEvent::Wheel { vertical, units } => write!(f, "Wheel(vertical: {vertical}, {units})"),
            InputEvent::Key { down, .. } => write!(f, "Key(down: {down})"),
            InputEvent::Text { text } => write!(f, "Text({} bytes)", text.len()),
            InputEvent::ReleaseAll => write!(f, "ReleaseAll"),
        }
    }
}

/// A scancode the window may send: 0x01 to 0x7F, extended or not.
pub(crate) fn valid_scancode(code: u16) -> bool {
    let low = code & 0x00FF;
    (code & 0xFF00 == 0 || code & 0xFF00 == 0xE000) && (0x01..=0x7F).contains(&low)
}

/// The rotation a wheel event may carry (the PDU has 9 bits, signed).
pub(crate) fn wheel_units(units: i16) -> i16 {
    units.clamp(-255, 255)
}

// ---------------------------------------------------------------------------
// The sessions of the open profile
// ---------------------------------------------------------------------------

/// What the window says to a running session, beside its input.
pub(crate) enum Control {
    /// A monitor's window (0: the tab) drew this many bytes.
    Ack { monitor: u8, bytes: u64 },
    /// End the session (Disconnect, tab closed, profile locked).
    Stop,
    /// A monitor's window (0: the tab) is now this size (CSS pixels) on a
    /// screen of this scale (percent): a server whose desktop fits the tab is
    /// asked to change to it.
    Resize { monitor: u8, width: u32, height: u32, scale: u32 },
    /// A monitor's window (1 and on) is open: its part of the desktop goes
    /// there.
    Attach { monitor: u8, sink: Sink },
    /// A monitor's window closed: the server is told it is gone.
    Detach { monitor: u8 },
    /// The window shows the desktop, or no longer does (`rdp_visible`).
    Visible(bool),
    /// Android brought the app back, or put it in the background.
    AppVisible(bool),
    /// The tab is (or is no longer) the one in use in the focused window,
    /// with this computer's clipboard as read just then (`rdp_clipboard`).
    Clipboard { active: bool, content: Option<crate::rdp_clipboard::LocalContent> },
    /// Save the files of offer `offer` (too many to fetch by themselves) in
    /// this folder, checked by `rdp_save_files`.
    #[cfg_attr(target_os = "android", allow(dead_code))]
    SaveFiles { dir: crate::inside::Folder, offer: u32 },
}

impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Control::Ack { monitor, bytes } => write!(f, "Ack({monitor}, {bytes})"),
            Control::Stop => write!(f, "Stop"),
            Control::Resize { monitor, width, height, scale } => write!(f, "Resize({monitor}: {width} x {height} at {scale})"),
            Control::Attach { monitor, .. } => write!(f, "Attach({monitor})"),
            Control::Detach { monitor } => write!(f, "Detach({monitor})"),
            Control::Visible(v) => write!(f, "Visible({v})"),
            Control::AppVisible(v) => write!(f, "AppVisible({v})"),
            Control::Clipboard { active, .. } => write!(f, "Clipboard(active: {active})"),
            Control::SaveFiles { offer, .. } => write!(f, "SaveFiles({offer})"),
        }
    }
}

/// What the registry keeps of a session besides its channels.
#[derive(Clone, Debug)]
pub(crate) struct SessionInfo {
    /// The session shares the clipboard (its server's setting).
    pub clipboard: bool,
    /// Its monitors (the tab and the windows; the server's setting).
    pub monitors: u8,
    /// Its server's name, for the monitor windows' titles.
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub name: String,
    /// Whether its window takes anything now.
    pub gate: Arc<Gate>,
}

impl Default for SessionInfo {
    fn default() -> Self {
        SessionInfo { clipboard: false, monitors: 1, name: String::new(), gate: Arc::default() }
    }
}

pub(crate) struct Entry {
    generation: u64,
    info: SessionInfo,
    /// The newest word of the window about its clipboard (`clipboard`).
    clipboard_turn: u64,
    control: mpsc::UnboundedSender<Control>,
    input: mpsc::Sender<Vec<InputEvent>>,
    task: tokio::task::JoinHandle<()>,
}

/// The receiving ends a session task gets.
pub(crate) struct SessionInbox {
    pub control: mpsc::UnboundedReceiver<Control>,
    pub input: mpsc::Receiver<Vec<InputEvent>>,
}

/// The RDP sessions of the open profile, by session id. A std mutex: never
/// held across an await.
#[derive(Default)]
pub(crate) struct RdpSessions {
    map: StdMutex<HashMap<String, Entry>>,
    generations: AtomicU64,
    /// Android has the app in the background (read and changed under `map`).
    app_hidden: AtomicBool,
}

impl RdpSessions {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts `run` as the session `id` (its generation, its inbox), after
    /// the session it replaces, if any, has stopped. The task begins only once
    /// it is registered, so its own end always finds it.
    pub(crate) async fn start<F, Fut>(self: &Arc<Self>, id: &str, info: SessionInfo, run: F) -> u64
    where
        F: FnOnce(u64, SessionInbox) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        self.stop(id).await;
        let generation = self.generations.fetch_add(1, Ordering::SeqCst) + 1;
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let (input_tx, input_rx) = mpsc::channel(INPUT_QUEUE);
        let (go_tx, go_rx) = oneshot::channel::<()>();
        let session = run(generation, SessionInbox { control: control_rx, input: input_rx });
        let forget = Forget { sessions: Arc::clone(self), key: id.to_string(), generation };
        let task = tokio::spawn(async move {
            // Forgotten however the task ends: a panic too (D-007).
            let _forget = forget;
            if go_rx.await.is_ok() {
                session.await;
            }
        });
        let replaced = {
            let mut map = self.map();
            if self.app_hidden.load(Ordering::Relaxed) {
                let _ = control_tx.send(Control::AppVisible(false));
            }
            map.insert(id.to_string(), Entry { generation, info, clipboard_turn: 0, control: control_tx, input: input_tx, task })
        };
        let _ = go_tx.send(());
        if let Some(old) = replaced {
            // Two connects of the same tab at once: the later one wins.
            stop_entry(old).await;
        }
        generation
    }

    /// A monitor's window drew `bytes` of this session's pictures.
    pub(crate) fn ack(&self, id: &str, monitor: u8, bytes: u64) {
        if let Some(e) = self.map().get(id) {
            let _ = e.control.send(Control::Ack { monitor, bytes });
        }
    }

    /// A monitor's window changed size, or moved to a screen of another scale.
    pub(crate) fn resize(&self, id: &str, monitor: u8, width: u32, height: u32, scale: u32) {
        if let Some(e) = self.map().get(id) {
            let _ = e.control.send(Control::Resize { monitor, width, height, scale });
        }
    }

    /// The session's desktop is shown in its window, or no longer is.
    /// Refused once that window stalled: it must connect again.
    pub(crate) fn visible(&self, id: &str, visible: bool) -> Result<(), String> {
        let map = self.map();
        let e = map.get(id).ok_or("[RDP] NOT_CONNECTED: this session is not connected.")?;
        if e.info.gate.stalled() {
            return Err(WINDOW_STALLED.into());
        }
        let _ = e.control.send(Control::Visible(visible));
        Ok(())
    }

    /// Android put the app in the background, or brought it back.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(crate) fn app_visible(&self, visible: bool) {
        let map = self.map();
        self.app_hidden.store(!visible, Ordering::Relaxed);
        for e in map.values() {
            let _ = e.control.send(Control::AppVisible(visible));
        }
    }

    /// The session's monitors and its server's name, while it runs.
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub(crate) fn info(&self, id: &str) -> Option<SessionInfo> {
        self.map().get(id).map(|e| e.info.clone())
    }

    /// A monitor's window (1 and on) opened, with its channel.
    pub(crate) fn attach(&self, id: &str, monitor: u8, sink: Sink) -> Result<(), String> {
        let map = self.map();
        let e = map.get(id).ok_or("[RDP] NOT_CONNECTED: this session is not connected.")?;
        if monitor == 0 || monitor >= e.info.monitors {
            return Err("[RDP] NO_SUCH_MONITOR: this session has no such monitor.".into());
        }
        e.control.send(Control::Attach { monitor, sink }).map_err(|_| "[RDP] NOT_CONNECTED: this session is not connected.".to_string())
    }

    /// A monitor's window closed.
    pub(crate) fn detach(&self, id: &str, monitor: u8) {
        if let Some(e) = self.map().get(id).filter(|e| monitor > 0 && monitor < e.info.monitors) {
            let _ = e.control.send(Control::Detach { monitor });
        }
    }

    /// Whether this session is running and shares the clipboard.
    pub(crate) fn shares_clipboard(&self, id: &str) -> bool {
        self.map().get(id).is_some_and(|e| e.info.clipboard)
    }

    /// The session's tab is (or is no longer) the one in use in the focused
    /// window, with the clipboard here as read just then. `turn` grows with
    /// each of the window's words: reading the clipboard takes a moment, so
    /// "in use" can arrive after the "no longer" that followed it, and is
    /// then dropped. Compared and sent under the registry's lock.
    pub(crate) fn clipboard(&self, id: &str, turn: u64, active: bool, content: Option<crate::rdp_clipboard::LocalContent>) {
        if let Some(e) = self.map().get_mut(id).filter(|e| e.info.clipboard && turn >= e.clipboard_turn) {
            e.clipboard_turn = turn;
            let _ = e.control.send(Control::Clipboard { active, content });
        }
    }

    /// Saves the files of the session's offer `offer` in `dir` (checked).
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub(crate) fn save_files(&self, id: &str, dir: crate::inside::Folder, offer: u32) -> Result<(), String> {
        let map = self.map();
        let e = map.get(id).ok_or("[RDP] NOT_CONNECTED: this session is not connected.")?;
        e.control.send(Control::SaveFiles { dir, offer }).map_err(|_| "[RDP] NOT_CONNECTED: this session is not connected.".to_string())
    }

    /// Input for this session. Refused while the session has a full queue
    /// (the server stopped reading) or when it is not running.
    pub(crate) fn input(&self, id: &str, events: Vec<InputEvent>) -> Result<(), String> {
        if events.len() > MAX_INPUT_EVENTS {
            return Err(format!("[RDP] TOO_MUCH_INPUT: at most {MAX_INPUT_EVENTS} events at a time."));
        }
        let text: usize = events.iter().map(|e| if let InputEvent::Text { text } = e { text.len() } else { 0 }).sum();
        if text > MAX_TEXT_INPUT {
            return Err(format!("[RDP] TOO_MUCH_INPUT: at most {MAX_TEXT_INPUT} bytes of text at a time."));
        }
        let map = self.map();
        let e = map.get(id).ok_or("[RDP] NOT_CONNECTED: this session is not connected.")?;
        if e.info.gate.stalled() {
            return Err(WINDOW_STALLED.into());
        }
        e.input.try_send(events).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => "[RDP] BUSY: the server is not taking input right now.".to_string(),
            mpsc::error::TrySendError::Closed(_) => "[RDP] NOT_CONNECTED: this session is not connected.".to_string(),
        })
    }

    /// A session task ended: forget it, unless a newer one took its id.
    pub(crate) fn forget(&self, id: &str, generation: u64) {
        let mut map = self.map();
        if map.get(id).is_some_and(|e| e.generation == generation) {
            map.remove(id);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_running(&self, id: &str) -> bool {
        self.map().contains_key(id)
    }

    /// Ends one session: it says goodbye to the server, or is aborted after
    /// `STOP_TIMEOUT`.
    pub(crate) async fn stop(&self, id: &str) {
        let entry = self.map().remove(id);
        if let Some(e) = entry {
            stop_entry(e).await;
        }
    }

    /// Ends every session (profile teardown), all at once.
    pub(crate) async fn stop_all(&self) {
        let entries: Vec<Entry> = self.map().drain().map(|(_, e)| e).collect();
        let mut stopping = tokio::task::JoinSet::new();
        for e in entries {
            stopping.spawn(stop_entry(e));
        }
        while stopping.join_next().await.is_some() {}
    }
}

/// Forgets a session's registry entry when its task ends, by its end, an
/// abort or a panic.
struct Forget {
    sessions: Arc<RdpSessions>,
    key: String,
    generation: u64,
}

impl Drop for Forget {
    fn drop(&mut self) {
        self.sessions.forget(&self.key, self.generation);
    }
}

async fn stop_entry(e: Entry) {
    let _ = e.control.send(Control::Stop);
    let mut task = e.task;
    if tokio::time::timeout(STOP_TIMEOUT, &mut task).await.is_err() {
        task.abort();
    }
}

// ---------------------------------------------------------------------------
// A session
// ---------------------------------------------------------------------------

pub(crate) use session::{run, Session};

mod session {
    use super::*;
    use ironrdp_connector::{self as connector, AudioPlaybackMode, BitmapConfig, ConnectorErrorKind, ConnectorResult, Credentials, DesktopSize};
    use ironrdp_graphics::image_processing::PixelFormat;
    use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
    use ironrdp_pdu::rdp::capability_sets::{client_codecs_capabilities, MajorPlatformType, RailSupportLevel};
    use ironrdp_pdu::rdp::client_info::{CompressionType, TimezoneInfo};
    use ironrdp_session::image::DecodedImage;
    use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
    use ironrdp_tokio::FramedWrite as _;
    use crate::rdp_clipboard::{Act, Bridge, Clip, ClipEvent, LocalClipboard, LocalContent};
    use crate::rdp_sound::SoundOut;
    use ironrdp_cliprdr::CliprdrClient;

    /// Each step of reaching the server (TCP aside, which has its own
    /// budget): the security negotiation, the TLS handshake.
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
    /// The login and the session's start (CredSSP, licensing, capabilities).
    const LOGIN_TIMEOUT: Duration = Duration::from_secs(45);
    /// How long after connecting a resize waits for the display control
    /// channel before the desktop is started again at the new size instead.
    const DISPLAY_CONTROL_GRACE: Duration = Duration::from_secs(10);
    /// How long a size asked through display control has to arrive before the
    /// desktop is started again at it instead.
    const RESIZE_GRACE: Duration = Duration::from_secs(5);
    /// What a phone is told when the server never answered another text size:
    /// it did not take it (xrdp), or took it without a word.
    const NO_WORD_ON_SCALE: &str = "If the text did not change its size: this server does not take it from Solanum. Turn off \"Match this screen's scale\" for it, or change the size on the server.";

    /// The login never reaches the network on its own: Kerberos KDC lookups
    /// and a KDC proxy would be a connection Solanum does not make. NTLM
    /// needs none.
    struct NoNetwork;

    impl ironrdp_tokio::NetworkClient for NoNetwork {
        async fn send(&mut self, _request: &connector::sspi::generator::NetworkRequest) -> ConnectorResult<Vec<u8>> {
            Err(connector::general_err!("Solanum makes no network request of its own while logging in"))
        }
    }

    /// One RDP session: what it connects to, and where it reports.
    pub(crate) struct Session {
        pub login: RdpLogin,
        pub settings: RdpSettings,
        /// The desktop to ask for (`display`).
        pub display: Display,
        /// What this device can hold and take at once.
        pub device: Device,
        /// What the saved settings ask for and this device does not have
        /// (`RdpSettings::for_device`): said once connected.
        pub left_out: Vec<&'static str>,
        /// Whether its window shows the desktop: kept across a reconnect at
        /// another size.
        pub shown: Shown,
        /// Shared with the registry's entry and the sound.
        pub gate: Arc<Gate>,
        pub db: Db,
        pub fp_txs: FpTxs,
        pub epoch: crate::ssh_manager::ProfileEpoch,
        pub sink: Sink,
        pub inbox: SessionInbox,
        pub prompt_timeout: Duration,
        /// This computer's clipboard, when the server's setting shares it.
        pub clipboard: Option<Arc<dyn LocalClipboard>>,
        /// The SSH server the connection goes through (`jump_of_server`).
        pub jump: Option<crate::monitor::NodeAuth>,
        /// The shared folder, checked for this computer (`rdp_drive::checked_root`).
        pub drive: Option<std::path::PathBuf>,
        /// Where files copied on the server are fetched to, this session's
        /// own folder (emptied when the session starts and ends).
        pub files_dir: Option<std::path::PathBuf>,
        /// The monitors beside the tab (the server's setting less one).
        pub extra: Vec<ExtraMonitor>,
        /// Their windows' channels, once attached (kept across a reconnect
        /// at another size; told when the session ends).
        pub windows: Vec<Option<Sink>>,
    }

    /// Connects, runs the session until it ends, and tells the window how.
    pub(crate) async fn run(s: Session) -> Ended {
        let mut running = Running(Some(s));
        let ended = match running.0.as_mut() {
            Some(s) => {
                if let Some(dir) = &s.files_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                match connect_and_run(s).await {
                    Ok(e) | Err(e) => e,
                }
            }
            None => Ended::new(EndKind::Closed, "Disconnected."),
        };
        if let Some(s) = running.0.take() {
            finish(&s, &ended);
        }
        ended
    }

    /// What a session leaves: files fetched for the clipboard go with it,
    /// and every window (the tab, the monitor windows) is told how it ended.
    fn finish(s: &Session, ended: &Ended) {
        if let Some(dir) = &s.files_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
        let message = wire::text(wire::ENDED, ended.kind as u8, &ended.text);
        for window in s.windows.iter().flatten() {
            window(message.clone());
        }
        (s.sink)(message);
    }

    /// A running session, finished by its end, or else when its task is
    /// dropped: aborted while the loop could not see Stop (a server that
    /// stopped reading, a reactivation under way, a stalled handshake), or
    /// unwound by a panic (D-007).
    struct Running(Option<Session>);

    impl Drop for Running {
        fn drop(&mut self) {
            if let Some(s) = self.0.take() {
                finish(&s, &Ended::new(EndKind::Closed, "The session was stopped."));
            }
        }
    }

    /// The longest Solanum waits for the server to take what it sends: one
    /// that stops reading would otherwise hold the session, Stop included,
    /// for as long as the system's own timeouts (D-007).
    const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

    type Writer = ironrdp_tokio::TokioFramed<tokio::io::WriteHalf<tokio_rustls::client::TlsStream<Stream>>>;

    /// Sends a frame, within `WRITE_TIMEOUT`.
    async fn send(writer: &mut Writer, frame: &[u8]) -> Result<(), Ended> {
        match tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(frame)).await {
            Ok(written) => written.map_err(lost),
            Err(_) => Err(Ended::new(EndKind::Lost, format!("The server took nothing Solanum sent for {} seconds.", WRITE_TIMEOUT.as_secs()))),
        }
    }

    /// The monitors as the server is told of them at connect (none when the
    /// tab is the only one), and the desktop that holds them.
    fn gcc_monitors(display: Display, extra: &[ExtraMonitor]) -> (DesktopSize, Option<ironrdp_pdu::gcc::ClientMonitorData>) {
        use ironrdp_pdu::gcc::{ClientMonitorData, Monitor as GccMonitor, MonitorFlags};
        if !extra.iter().any(|e| e.shown) {
            return (DesktopSize { width: display.width, height: display.height }, None);
        }
        let placed: Vec<Monitor> = monitor_rects((display.width, display.height), extra).into_iter().flatten().collect();
        let (width, height) = bounds(&placed);
        let monitors = placed
            .iter()
            .enumerate()
            .map(|(i, m)| GccMonitor {
                left: i32::from(m.x),
                top: i32::from(m.y),
                right: i32::from(m.x) + i32::from(m.width) - 1,
                bottom: i32::from(m.y) + i32::from(m.height) - 1,
                flags: if i == 0 { MonitorFlags::PRIMARY } else { MonitorFlags::empty() },
            })
            .collect();
        (DesktopSize { width, height }, Some(ClientMonitorData { monitors }))
    }

    // `enable_audio_playback` is deprecated for `audio_playback_mode`, which
    // wins; both are set to the same thing until IronRDP drops the field.
    #[allow(deprecated)]
    fn config(login: &RdpLogin, password: &str, settings: &RdpSettings, display: Display, extra: &[ExtraMonitor]) -> Result<connector::Config, Ended> {
        let (performance_flags, connection_type) = performance_flags(settings.performance);
        let scaled = display.scale > 100;
        let (desktop_size, monitor_layout) = gcc_monitors(display, extra);
        Ok(connector::Config {
            desktop_size,
            monitor_layout,
            desktop_scale_factor: if scaled { display.scale } else { 0 },
            desktop_physical_size: None,
            desktop_orientation: None,
            device_scale_factor: scaled.then(|| device_scale(display.scale)),
            monitor_extended_layout: None,
            relative_mouse_input: false,
            // NLA only, unless the server's setting allows TLS too: IronRDP
            // then cannot be talked down from NLA.
            enable_tls: !settings.nla,
            enable_credssp: true,
            enable_standard_rdp_security: false,
            credentials: Credentials::UsernamePassword { username: login.username.clone(), password: password.to_string() },
            domain: login.domain.clone(),
            client_build: 0,
            // What the server shows as the client's name: not this computer's.
            client_name: "solanum".into(),
            keyboard_type: ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            // Keys go as scancodes (the physical key), and the server applies
            // a layout to them: its own for 0 (xrdp, which has none for 0,
            // takes US), else the one the server's setting names.
            keyboard_layout: settings.keyboard_layout,
            connection_type,
            ime_file_name: String::new(),
            bitmap: Some(BitmapConfig {
                lossy_compression: true,
                color_depth: 32,
                codecs: client_codecs_capabilities(&[]).map_err(|e| Ended::new(EndKind::Failed, e))?,
                // Off, as before 0.14: on, the server could send the drawing
                // orders (SaveBitmap, polygons, ellipses, Cache Bitmap
                // Revision 3), each a decoder of its own.
                drawing_orders: false,
            }),
            dig_product_id: String::new(),
            client_dir: String::new(),
            alternate_shell: String::new(),
            work_dir: String::new(),
            remote_application_mode: false,
            rail_support_level: RailSupportLevel::empty(),
            support_dyn_vc_gfx_protocol: false,
            platform: MajorPlatformType::UNSPECIFIED,
            hardware_id: None,
            // The negotiation request goes before TLS and before the
            // certificate is checked; without a cookie of its own IronRDP
            // puts the user name there, in clear text (D-005). It matters
            // only to connection brokers, which Solanum does not follow.
            request_data: Some(ironrdp_pdu::nego::NegoRequestData::cookie("solanum".into())),
            // Log in with these credentials, without the server's own login
            // screen (after NLA Windows does that anyway; xrdp needs it).
            autologon: true,
            // Played here (`rdp_sound`); otherwise the server plays nothing.
            enable_audio_playback: settings.sound,
            audio_playback_mode: Some(if settings.sound { AudioPlaybackMode::Client } else { AudioPlaybackMode::Disabled }),
            redirect_multiple_audio_devices: false,
            enable_audio_capture: false,
            performance_flags,
            license_cache: None,
            timezone_info: TimezoneInfo::default(),
            // No time-zone key name: it would tell the server this computer's
            // time-zone setting.
            dynamic_time_zone: None,
            // What IronRDP announced before 0.13 made it a setting.
            rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
            compression_type: Some(CompressionType::K64),
            enable_server_pointer: true,
            // RGBA pointers, not premultiplied: what a CSS cursor takes.
            pointer_software_rendering: false,
            multitransport_flags: None,
        })
    }

    /// Bounds what a server sends on every static channel that has no smaller
    /// limit of its own, the ones added later included.
    fn bound_channels(channels: &mut ironrdp_svc::StaticChannelSet, device: &Device) {
        channels.set_max_message_size(device.max_channel_message);
    }

    /// The largest message the server may send on the static channel that
    /// carries the dynamic ones (`drdynvc`): past it the channel fails, and
    /// with it the session. A dynamic channel PDU is at most 1,600 bytes
    /// (MS-RDPEDYC 2.2.3.1), and a dynamic channel's own messages are
    /// gathered from them separately (IronRDP's 64 MiB per message).
    pub(crate) const DRDYNVC_MAX_MESSAGE: usize = 64 * 1024;

    /// The dynamic channels' carrier, bounded (`DRDYNVC_MAX_MESSAGE`).
    pub(crate) fn drdynvc() -> ironrdp_dvc::DrdynvcClient {
        ironrdp_dvc::DrdynvcClient::new().with_max_transport_message_size(DRDYNVC_MAX_MESSAGE)
    }

    /// The TLS client for an RDP server. It checks that the server signed
    /// the handshake with its certificate's key (`PinnedAfter`) and leaves
    /// the certificate itself to `check_certificate`, the pin against the one
    /// trusted for this server. It keeps no session to resume and logs no
    /// keys, whatever `SSLKEYLOGFILE` says. TLS 1.2 and 1.3, on ring.
    ///
    /// Before batch 7 this was ironrdp-tls's accept-any mode, which checked
    /// no signature either: someone in the middle showing the server's own
    /// (public) certificate passed the pin.
    pub(crate) fn tls_config() -> Result<rustls::ClientConfig, rustls::Error> {
        #[expect(deprecated, reason = "rustls deprecates ring's provider (no post-quantum key exchange); Solanum builds no aws-lc (cmake/NASM on Windows and Android)")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let algorithms = provider.signature_verification_algorithms;
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedAfter { algorithms }))
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        Ok(config)
    }

    /// Any certificate, pinned after the handshake (`check_certificate`),
    /// but the handshake's signatures checked against it, with ring's
    /// algorithms: RSA of 2048 to 8192 bits, ECDSA on P-256 and P-384,
    /// Ed25519. A server whose key is another kind is refused (`tls_error`).
    #[derive(Debug)]
    struct PinnedAfter {
        algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
    }

    impl rustls::client::danger::ServerCertVerifier for PinnedAfter {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.algorithms.supported_schemes()
        }
    }

    /// TLS over `stream` for `host` (SNI for a name, none for an address, as
    /// before), and the certificate the server proved it holds the key of
    /// (DER).
    pub(crate) async fn tls_upgrade<S>(stream: S, host: &str) -> std::io::Result<(tokio_rustls::client::TlsStream<S>, Vec<u8>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt as _;
        let config = Arc::new(tls_config().map_err(std::io::Error::other)?);
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(std::io::Error::other)?;
        let mut tls = tokio_rustls::TlsConnector::from(config).connect(name, stream).await?;
        tls.flush().await?;
        let der = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.to_vec())
            .ok_or_else(|| std::io::Error::other("the server sent no certificate"))?;
        Ok((tls, der))
    }

    /// Why the TLS handshake failed, in words: a signature that does not
    /// match the certificate, or a certificate or key Solanum cannot check it
    /// with (webpki reads the certificate: X.509 v3 only), gets its own; so
    /// does a server with only TLS 1.0 or 1.1. Failed either way: trying
    /// again by itself would not help.
    pub(crate) fn tls_error(e: std::io::Error) -> Ended {
        use rustls::{Error as E, PeerIncompatible as Incompatible, PeerMisbehaved as Misbehaved};
        let rustls_error = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>());
        match rustls_error {
            Some(E::InvalidCertificate(_) | E::PeerMisbehaved(Misbehaved::SignedHandshakeWithUnadvertisedSigScheme) | E::PeerIncompatible(Incompatible::NoSignatureSchemesInCommon)) => Ended::new(
                EndKind::Failed,
                format!("The server's TLS handshake does not prove it holds its certificate's key, or its certificate is not one Solanum can check that with: an X.509 v3 certificate with an RSA key of 2048 to 8192 bits, an ECDSA key on P-256 or P-384, or an Ed25519 key ({e})."),
            ),
            Some(E::PeerIncompatible(Incompatible::ServerDoesNotSupportTls12Or13)) => Ended::new(
                EndKind::Failed,
                "The server offers only TLS 1.0 or 1.1; Solanum needs TLS 1.2 or later (Windows Server 2012 and later have it).",
            ),
            _ => Ended::new(EndKind::Failed, format!("The TLS handshake failed ({e}).")),
        }
    }

    fn tcp_error(host: &str, port: u16, e: crate::ssh_connect::TcpConnectError) -> Ended {
        use crate::ssh_connect::TcpConnectError::*;
        let target = format!("{}:{port}", crate::open_guard::visible_text(host));
        Ended::new(
            EndKind::Failed,
            match e {
                Resolve(why) => format!("The address {target} could not be found ({why})."),
                Failed(io) if io.kind() == std::io::ErrorKind::ConnectionRefused => {
                    format!("{target} refused the connection: is Remote Desktop on, and is this its port?")
                }
                Failed(io) => format!("Could not reach {target} ({io})."),
                TimedOut { budget, .. } => format!("{target} did not answer within {} seconds.", budget.as_secs()),
            },
        )
    }

    fn negotiation_error(e: connector::ConnectorError, nla: bool) -> Ended {
        use ironrdp_pdu::nego::FailureCode;
        let text = match e.kind() {
            ConnectorErrorKind::Negotiation(f) if f.code() == FailureCode::SSL_REQUIRED_BY_SERVER || f.code() == FailureCode::SSL_NOT_ALLOWED_BY_SERVER => {
                if nla {
                    "The server does not offer NLA (Network Level Authentication). If it is an xrdp server, or one you trust that has NLA turned off, turn off \"Require NLA\" in this server's settings.".to_string()
                } else {
                    format!("The server refused the security Solanum offers ({e}).")
                }
            }
            ConnectorErrorKind::Negotiation(f) if f.code() == FailureCode::HYBRID_REQUIRED_BY_SERVER => {
                "The server requires NLA (Network Level Authentication).".to_string()
            }
            ConnectorErrorKind::Negotiation(_) => format!("The server refused the connection's security ({e})."),
            // A server without NLA (xrdp) may answer an NLA-only request with
            // the old standard RDP security instead of refusing it.
            ConnectorErrorKind::Reason(why) if why.contains("server selected") && nla => {
                "The server does not offer NLA (Network Level Authentication). If it is an xrdp server, or one you trust that has NLA turned off, turn off \"Require NLA\" in this server's settings.".to_string()
            }
            ConnectorErrorKind::Reason(why) if why.contains("STANDARD_RDP_SECURITY") => {
                "The server offers only the old standard RDP security, without TLS, which Solanum does not use. Turn on TLS (or NLA) in its Remote Desktop settings.".to_string()
            }
            _ => format!("The server did not complete the RDP handshake ({e})."),
        };
        Ended::new(EndKind::Failed, text)
    }

    fn login_error(e: connector::ConnectorError) -> Ended {
        match e.kind() {
            ConnectorErrorKind::AccessDenied => {
                Ended::new(EndKind::AuthFailed, "The server refused the login: check the user name and the password.")
            }
            ConnectorErrorKind::Credssp(why) => match why.nstatus.and_then(|s| logon_status(s.0)) {
                Some((kind, text)) => Ended::new(kind, text),
                None => Ended::new(EndKind::AuthFailed, format!("The login failed ({why}).")),
            },
            ConnectorErrorKind::Negotiation(_) => negotiation_error(e, true),
            // NLA took the password, then Windows could not log the user on
            // and said so (Logon Errors Info, in a Save Session Info PDU)
            // before the desktop; IronRDP reports only the message it did not
            // expect there, not Windows' reason (D-010).
            ConnectorErrorKind::Reason(why) if why.contains("Save session info") => Ended::new(
                EndKind::Failed,
                "Windows accepted the password but could not log you on (it sent a logon error instead of the desktop). Typing the password again will not help: check the server (its Event Viewer, its logon services), or see what Microsoft's client says.",
            ),
            _ => Ended::new(EndKind::Failed, format!("The connection failed while logging in ({e}).")),
        }
    }

    fn lost(what: impl std::fmt::Display) -> Ended {
        Ended::new(EndKind::Lost, format!("The connection to the server was lost ({what})."))
    }

    /// The server sent what IronRDP cannot decode: not a lost link, so the
    /// tab does not try again by itself (a broken or hostile server would get
    /// a new login, with a typed password, every minute for ever: D-013).
    fn unreadable(e: impl std::fmt::Display) -> Ended {
        Ended::new(EndKind::Failed, format!("The server sent something Solanum could not read ({e})."))
    }

    /// A frame could not be read: what came over the link is not RDP framing
    /// (IronRDP's decode error inside the I/O error), or the link broke.
    fn read_error(e: std::io::Error) -> Ended {
        if e.get_ref().is_some_and(|inner| inner.is::<ironrdp_core::DecodeError>()) {
            unreadable(e)
        } else {
            lost(e)
        }
    }

    /// A step of the session's restart failed: what the server sent (decode,
    /// a message out of place), or the link (IronRDP's I/O errors are
    /// `Custom`).
    fn sequence_error(e: connector::ConnectorError) -> Ended {
        match e.kind() {
            ConnectorErrorKind::Encode(_) | ConnectorErrorKind::Decode(_) | ConnectorErrorKind::Reason(_) | ConnectorErrorKind::General => unreadable(e),
            _ => lost(e),
        }
    }

    /// A link that dies without a word (a network that goes away) is noticed
    /// by TCP keepalive: 15 s of silence, then a probe every 5 s, given up
    /// after 3 unanswered (about 30 s in all; the tab then connects again by
    /// itself). A remote desktop sends nothing while its screen is still, so
    /// without this a frozen tab would wait for the system's own timeouts.
    ///
    /// Keepalive runs only while nothing waits to be acknowledged: input sent
    /// into a dead link is retransmitted instead, which Linux keeps doing for
    /// about 15 minutes; `TCP_USER_TIMEOUT` ends that after 30 s. (Windows
    /// gives up after 5 retransmissions by itself; macOS has no such setting.)
    fn keep_alive(stream: &tokio::net::TcpStream) {
        use socket2::{SockRef, TcpKeepalive};
        let ka = TcpKeepalive::new().with_time(Duration::from_secs(15)).with_interval(Duration::from_secs(5)).with_retries(3);
        let socket = SockRef::from(stream);
        let _ = socket.set_tcp_keepalive(&ka);
        // Android is Linux here, but not `target_os = "linux"`: a phone that
        // changed network must not wait those 15 minutes either.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = socket.set_tcp_user_timeout(Some(Duration::from_secs(30)));
    }

    /// What RDP runs over: TCP to the server, or a pipe to a jump host's
    /// channel (`bridge`). IronRDP's framing wants `Sync`, which a russh
    /// channel need not be; the pipe is. (An enum, not a trait object:
    /// rustc cannot prove the session's future `Send` with one.)
    pub(crate) enum Stream {
        Tcp(tokio::net::TcpStream),
        /// The pipe, and the sender whose drop tells `bridge` the session is
        /// over (A-018: a jump host holding its channel could keep both
        /// copies waiting otherwise).
        Pipe(tokio::io::DuplexStream, #[expect(dead_code, reason = "kept to be dropped with the stream")] tokio::sync::oneshot::Sender<()>),
    }

    impl tokio::io::AsyncRead for Stream {
        fn poll_read(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                Stream::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
                Stream::Pipe(s, _) => std::pin::Pin::new(s).poll_read(cx, buf),
            }
        }
    }

    impl tokio::io::AsyncWrite for Stream {
        fn poll_write(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            match self.get_mut() {
                Stream::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
                Stream::Pipe(s, _) => std::pin::Pin::new(s).poll_write(cx, buf),
            }
        }
        fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                Stream::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
                Stream::Pipe(s, _) => std::pin::Pin::new(s).poll_flush(cx),
            }
        }
        fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                Stream::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
                Stream::Pipe(s, _) => std::pin::Pin::new(s).poll_shutdown(cx),
            }
        }
    }

    /// The jump host's share of the connect budget (its login included).
    const JUMP_TIMEOUT: Duration = Duration::from_secs(15);
    /// The pipe between IronRDP and a jump host's channel, each way.
    const PIPE_BYTES: usize = 256 << 10;

    /// Copies between a jump host's channel and the session's pipe until
    /// either ends or the session is over (`ended`: its `Stream` dropped:
    /// Disconnect, a lock), then runs `close` (the jump host's goodbye, then
    /// its transport's end). A copy can wait for ever on a jump host that
    /// holds its channel, so the session's end is waited for too (A-018).
    async fn bridge<C, F>(channel: C, pipe: tokio::io::DuplexStream, ended: tokio::sync::oneshot::Receiver<()>, close: F)
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite,
        F: std::future::Future<Output = ()>,
    {
        let (mut from_server, mut to_server) = tokio::io::split(channel);
        let (mut from_session, mut to_session) = tokio::io::split(pipe);
        tokio::select! {
            _ = tokio::io::copy(&mut from_server, &mut to_session) => {}
            _ = tokio::io::copy(&mut from_session, &mut to_server) => {}
            _ = ended => {}
        }
        drop((from_server, to_server, from_session, to_session));
        close.await;
    }

    fn jump_error(e: crate::monitor::ConnectError) -> Ended {
        use crate::monitor::ConnectError::*;
        let (NeedsUser(t) | Refused(t) | Down(t)) = e;
        Ended::new(EndKind::Failed, format!("{}{}", crate::open_guard::visible_text(&t), if t.ends_with('.') { "" } else { "." }))
    }

    /// The session's transport, and the local address it reports.
    async fn transport(s: &Session, host: &str, port: u16) -> Result<(Stream, std::net::SocketAddr), Ended> {
        let Some(hop) = &s.jump else {
            let stream = crate::ssh_connect::connect_tcp(host, port).await.map_err(|e| tcp_error(host, port, e))?;
            stream.set_nodelay(true).ok();
            keep_alive(&stream);
            let addr = stream.local_addr().map_err(|e| Ended::new(EndKind::Failed, format!("No local address ({e}).")))?;
            return Ok((Stream::Tcp(stream), addr));
        };
        (s.sink)(wire::text(wire::LOG, wire::LOG_INFO, &format!("Through the jump host {}:{}…", crate::open_guard::visible_text(&hop.host), hop.port)));
        let (link, channel) = crate::monitor::stream_through(&s.db, hop, host, port, JUMP_TIMEOUT).await.map_err(jump_error)?;
        let (ours, theirs) = tokio::io::duplex(PIPE_BYTES);
        let (session_end, ended) = tokio::sync::oneshot::channel();
        tokio::spawn(bridge(channel, theirs, ended, link.close()));
        // What the server is told about the client: the channel's origin.
        Ok((Stream::Pipe(ours, session_end), std::net::SocketAddr::from(([127, 0, 0, 1], 0))))
    }

    async fn within<T, E>(limit: Duration, what: &str, f: impl std::future::Future<Output = Result<T, E>>) -> Result<Result<T, E>, Ended> {
        tokio::time::timeout(limit, f)
            .await
            .map_err(|_| Ended::new(EndKind::Failed, format!("The server did not answer during {what} within {} seconds.", limit.as_secs())))
    }

    /// How a connection ended: the session is over, or the desktop must be
    /// started again at another size (a server without display control).
    enum Next {
        Ended(Ended),
        ReconnectAt(Display),
    }

    async fn connect_and_run(s: &mut Session) -> Result<Ended, Ended> {
        // What was offered and taken survives a reconnect at another size.
        let mut clip = Clip::new();
        loop {
            match connect_once(s, &mut clip).await? {
                Next::Ended(e) => return Ok(e),
                Next::ReconnectAt(display) => {
                    s.display = display;
                    (s.sink)(wire::text(
                        wire::LOG,
                        wire::LOG_INFO,
                        &format!("This server does not change its desktop's size during a session: connecting again at {} x {}…", display.width, display.height),
                    ));
                }
            }
        }
    }

    /// What asks the server for one session: the settings (`config`) and the
    /// channels they need, all of them bounded (`bound_channels`). With it,
    /// what the clipboard's channel says, when it is shared, and whether a
    /// folder is.
    fn connector_of(
        s: &Session,
        password: &str,
        client_addr: std::net::SocketAddr,
        clip: &mut Clip,
    ) -> Result<(connector::ClientConnector, Option<mpsc::UnboundedReceiver<ClipEvent>>, bool), Ended> {
        // The display control channel lets a desktop that fits the tab follow
        // it (Windows 8.1 and Server 2012 R2 on, recent xrdp).
        let mut channels = drdynvc()
            .with_dynamic_channel(ironrdp_displaycontrol::client::DisplayControlClient::new(|_| Ok(Vec::new())));
        // Windows 8 and later send sound over this dynamic channel when the
        // client offers it, and over the static one below only otherwise.
        // (Its lossy twin needs a UDP transport and carries AAC: left out.)
        let sound_sink = s.gate.unless_hidden(Arc::clone(&s.sink));
        if s.settings.sound {
            channels = channels.with_dynamic_channel(ironrdp_rdpsnd::client::RdpsndDvc::new(Box::new(SoundOut::playing(Arc::clone(&sound_sink)))));
        }
        let mut conn = connector::ClientConnector::new(config(&s.login, password, &s.settings, s.display, &s.extra)?, client_addr).with_static_channel(channels);
        // Sound (Windows also wants this channel for a shared folder).
        if s.settings.sound {
            conn = conn.with_static_channel(ironrdp_rdpsnd::client::Rdpsnd::new(Box::new(SoundOut::playing(sound_sink))));
        } else if s.settings.shares_drive() {
            conn = conn.with_static_channel(ironrdp_rdpsnd::client::Rdpsnd::new(Box::new(SoundOut::silent())));
        }
        // The shared folder, read-only unless the server may write; without
        // one, sound still needs the channel (with no device in it).
        let shares_drive = match &s.drive {
            #[cfg(not(target_os = "android"))]
            Some(root) => {
                conn = conn.with_static_channel(crate::rdp_drive::channel(root, s.settings.drive_writable, Arc::clone(&s.sink)).map_err(|e| Ended::new(EndKind::Failed, e))?);
                true
            }
            _ => {
                if s.settings.sound {
                    conn = conn.with_static_channel(crate::rdp_drive::no_device());
                }
                false
            }
        };
        // The clipboard channel, only for a server that shares it.
        let mut clip_events = None;
        if s.settings.clipboard && s.clipboard.is_some() {
            let (tx, rx) = mpsc::unbounded_channel();
            conn = conn.with_static_channel(CliprdrClient::new(Box::new(Bridge::new(tx, s.settings.files))));
            clip_events = Some(rx);
            clip.connected();
            clip.set_files(s.settings.files);
            clip.set_limits(!s.device.phone, s.device.max_clip_text);
        }
        bound_channels(&mut conn.static_channels, &s.device);
        Ok((conn, clip_events, shares_drive))
    }

    async fn connect_once(s: &mut Session, clip: &mut Clip) -> Result<Next, Ended> {
        let sink = Arc::clone(&s.sink);
        let log = |level: u8, text: &str| sink(wire::text(wire::LOG, level, text));
        let shown_user = match &s.login.domain {
            Some(d) => format!("{d}\\{}", s.login.username),
            None => s.login.username.clone(),
        };
        let password = s
            .login
            .password
            .clone()
            .ok_or_else(|| Ended::new(EndKind::NeedsPassword, format!("Type the password of {shown_user}.")))?;
        let (host, port) = (s.login.host.clone(), s.login.port);
        log(wire::LOG_INFO, &format!("Connecting to {}:{port}…", crate::open_guard::visible_text(&host)));
        let (stream, client_addr) = transport(s, &host, port).await?;
        let mut framed = ironrdp_tokio::TokioFramed::new(stream);
        let (mut conn, clip_events, shares_drive) = connector_of(s, &password, client_addr, clip)?;
        let should_upgrade = within(HANDSHAKE_TIMEOUT, "the security negotiation", ironrdp_tokio::connect_begin(&mut framed, &mut conn))
            .await?
            .map_err(|e| negotiation_error(e, s.settings.nla))?;

        let (initial, leftover) = framed.into_inner();
        // The handshake proves the server holds its certificate's key; the
        // certificate is checked right below against the one trusted for this
        // server, before anything is sent (`tls_upgrade`).
        let (tls, der) = within(HANDSHAKE_TIMEOUT, "the TLS handshake", tls_upgrade(initial, &host)).await?.map_err(tls_error)?;
        let cert = {
            use x509_cert::der::Decode as _;
            x509_cert::Certificate::from_der(&der).map_err(|e| Ended::new(EndKind::Failed, format!("The server's certificate could not be read ({e}).")))?
        };
        let subject = cert.tbs_certificate().subject().to_string();
        check_certificate(
            &CertCheck { host: &host, port, db: &s.db, fp_txs: &s.fp_txs, sink: &s.sink, epoch: &s.epoch, timeout: s.prompt_timeout },
            &der,
            &subject,
        )
        .await?;

        let _upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut conn);
        let mut framed = ironrdp_tokio::TokioFramed::new_with_leftover(tls, leftover);
        // The key CredSSP binds to: the certificate's public key bits.
        let key = cert
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| Ended::new(EndKind::Failed, "The server's certificate holds no usable public key."))?
            .to_owned();
        log(wire::LOG_INFO, &format!("Logging in as {}…", crate::open_guard::visible_text(&shown_user)));
        // The rest of the login as `ironrdp_tokio::connect_finalize` does it,
        // written out: its future in IronRDP 0.14 holds an async closure (the
        // multitransport handler), whose `Send` rustc cannot prove for every
        // lifetime ("not general enough"), and the CredSSP step is chosen here.
        // On an IronRDP update, compare with `finalize_with_multitransport`.
        let login = async {
            // NLA with NTLM alone, chosen here rather than left to IronRDP
            // (`connect_finalize` maps no Kerberos config to NTLM): through
            // Negotiate, sspi looks for a KDC itself, which on Windows and
            // macOS is a DNS lookup that NoNetwork does not see. Without NLA
            // (a server that took TLS) the connector has no CredSSP step.
            if conn.should_perform_credssp() {
                let (sequence, request) = connector::credssp::CredsspSequence::init_for_connector(
                    &conn,
                    connector::ServerName::new(host.clone()),
                    key.clone(),
                    connector::credssp::CredsspAuth::Ntlm,
                )?;
                let mut buf = ironrdp_core::WriteBuf::new();
                let sequence = ironrdp_tokio::perform_credssp_with_context(&mut framed, &mut NoNetwork, &mut buf, sequence, request).await?;
                conn.complete_credssp(sequence)?;
            }
            // Then connection finalization (`connect_finalize`'s loop).
            let mut buf = ironrdp_core::WriteBuf::new();
            loop {
                // Solanum opens no UDP transport: refused, as connect_finalize's
                // own handler does, and the session stays on TCP.
                if conn.should_perform_multitransport() {
                    ironrdp_tokio::complete_multitransport(
                        &mut conn,
                        &mut framed,
                        connector::MultitransportResult::Failure(ironrdp_pdu::rdp::multitransport::MultitransportResponsePdu::E_ABORT),
                    )
                    .await?;
                    continue;
                }
                ironrdp_tokio::single_sequence_step(&mut framed, &mut conn, &mut buf).await?;
                if let Some(outcome) = conn.state.take_outcome() {
                    break Ok::<_, connector::ConnectorError>(outcome);
                }
            }
        };
        let outcome = within(LOGIN_TIMEOUT, "the login", Box::pin(login)).await?.map_err(login_error)?;
        // The connector holds the password (its `Config`), and so does this
        // copy: neither for the session's life (`Session` keeps its own, to
        // log in again after a lost connection).
        drop(conn);
        drop(password);
        let result = match outcome {
            connector::ConnectionOutcome::Connected(r) => r,
            connector::ConnectionOutcome::Redirected(_) => {
                return Err(Ended::new(EndKind::Failed, "The server sent this connection to another server (a connection broker); Solanum does not follow redirections yet."));
            }
        };
        if !s.epoch.current() {
            return Err(Ended::new(EndKind::Closed, "The profile was locked."));
        }
        log(wire::LOG_SUCCESS, "Connected.");
        // Said over the desktop, once: the log is gone when it shows.
        let left_out = std::mem::take(&mut s.left_out);
        if !left_out.is_empty() {
            notice(s, wire::LOG_INFO, &format!("Not on a phone: {}.", left_out.join(" and ")));
        }
        active(s, framed, result, clip, clip_events, shares_drive).await
    }

    /// `unicode`: the server takes characters as such (others get none: they
    /// would type something else, or nothing).
    fn operations(events: Vec<InputEvent>, size: (u16, u16), unicode: bool) -> (bool, Vec<Operation>) {
        let mut release_all = false;
        let mut ops = Vec::with_capacity(events.len());
        for e in events {
            match e {
                InputEvent::Move { x, y } => ops.push(Operation::MouseMove(MousePosition {
                    x: x.min(size.0.saturating_sub(1)),
                    y: y.min(size.1.saturating_sub(1)),
                })),
                InputEvent::Button { button, down } => {
                    if let Some(b) = MouseButton::from_web_button(button) {
                        ops.push(if down { Operation::MouseButtonPressed(b) } else { Operation::MouseButtonReleased(b) });
                    }
                }
                InputEvent::Wheel { vertical, units } => {
                    let units = wheel_units(units);
                    if units != 0 {
                        ops.push(Operation::WheelRotations(WheelRotations { is_vertical: vertical, rotation_units: units }));
                    }
                }
                InputEvent::Key { code, down } if valid_scancode(code) => {
                    let sc = Scancode::from_u16(code);
                    ops.push(if down { Operation::KeyPressed(sc) } else { Operation::KeyReleased(sc) });
                }
                InputEvent::Key { .. } => {}
                // Pressed and released at once: nothing is ever held.
                InputEvent::Text { text } if unicode => {
                    for c in text.chars().filter(|c| !c.is_control()) {
                        ops.extend([Operation::UnicodeKeyPressed(c), Operation::UnicodeKeyReleased(c)]);
                    }
                }
                InputEvent::Text { .. } => {}
                InputEvent::ReleaseAll => release_all = true,
            }
        }
        (release_all, ops)
    }

    type Upgraded = ironrdp_tokio::TokioFramed<tokio_rustls::client::TlsStream<Stream>>;

    /// Runs `f` on the clipboard channel and returns the frames it makes. A
    /// clipboard failure is logged; it never ends the session.
    fn clip_frames(
        sink: &Sink,
        stage: &mut ActiveStage,
        f: impl FnOnce(&mut CliprdrClient) -> ironrdp_pdu::PduResult<ironrdp_cliprdr::CliprdrSvcMessages<ironrdp_cliprdr::Client>>,
    ) -> Vec<ActiveStageOutput> {
        let Some(channel) = stage.get_svc_processor_mut::<CliprdrClient>() else { return Vec::new() };
        let frame = f(channel).map_err(|e| e.to_string()).and_then(|m| stage.process_svc_processor_messages(m).map_err(|e| e.to_string()));
        match frame {
            Ok(f) if !f.is_empty() => vec![ActiveStageOutput::ResponseFrame(f)],
            Ok(_) => Vec::new(),
            Err(e) => {
                sink(wire::text(wire::LOG, wire::LOG_WARN, &format!("The clipboard: {e}")));
                Vec::new()
            }
        }
    }

    /// The shared folder's late answers, as frames.
    fn drive_frames(sink: &Sink, stage: &mut ActiveStage) -> Vec<ActiveStageOutput> {
        let Some(rdpdr) = stage.get_svc_processor_mut::<ironrdp_rdpdr::Rdpdr>() else { return Vec::new() };
        let messages = match rdpdr.poll_deferred_messages() {
            Ok(m) if m.is_empty() => return Vec::new(),
            Ok(m) => m,
            Err(e) => {
                sink(wire::text(wire::LOG, wire::LOG_WARN, &format!("The shared folder: {e}")));
                return Vec::new();
            }
        };
        match stage.process_svc_messages_by_name(&ironrdp_rdpdr::Rdpdr::NAME, messages) {
            Ok(f) if !f.is_empty() => vec![ActiveStageOutput::ResponseFrame(f)],
            Ok(_) => Vec::new(),
            Err(e) => {
                sink(wire::text(wire::LOG, wire::LOG_WARN, &format!("The shared folder: {e}")));
                Vec::new()
            }
        }
    }

    /// Converting a large picture takes a while: on the app's runtime the
    /// worker hands its other tasks over first (the tests' runtime has one
    /// thread, where that is not possible and not needed).
    fn heavy<T>(f: impl FnOnce() -> T) -> T {
        if tokio::runtime::Handle::current().runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            tokio::task::block_in_place(f)
        } else {
            f()
        }
    }

    fn clip_acts(s: &Session, stage: &mut ActiveStage, clip: &mut Clip, acts: Vec<Act>) -> Vec<ActiveStageOutput> {
        let mut out = Vec::new();
        for act in acts {
            out.extend(match act {
                Act::Announce => match clip.offered_files() {
                    Some(offered) => {
                        let list = offered.descriptors();
                        if offered.skipped > 0 {
                            notice(s, wire::LOG_WARN, &format!("{} of the items you copied are not offered to the server (links, names too long, or more than {}).", offered.skipped, crate::rdp_files::MAX_ENTRIES));
                        }
                        clip_frames(&s.sink, stage, |c| c.initiate_file_copy(list))
                    }
                    None => {
                        let formats = clip.formats();
                        clip_frames(&s.sink, stage, |c| c.initiate_copy(&formats))
                    }
                },
                Act::Fetch(format) => clip_frames(&s.sink, stage, |c| c.initiate_paste(format)),
                Act::Write(content) => {
                    write_clipboard(s, content);
                    Vec::new()
                }
            });
        }
        out
    }

    /// What the clipboard channel reported.
    fn clip_event(s: &Session, stage: &mut ActiveStage, clip: &mut Clip, transfers: &mut Transfers, event: ClipEvent) -> Vec<ActiveStageOutput> {
        let outputs = clip_step(s, stage, clip, transfers, event);
        if let Some(text) = clip.take_notice() {
            notice(s, wire::LOG_INFO, &text);
        }
        outputs
    }

    fn clip_step(s: &Session, stage: &mut ActiveStage, clip: &mut Clip, transfers: &mut Transfers, event: ClipEvent) -> Vec<ActiveStageOutput> {
        match event {
            ClipEvent::Announce => {
                clip.on_start();
                clip_acts(s, stage, clip, vec![Act::Announce])
            }
            ClipEvent::Ready => {
                let acts = clip.on_ready();
                clip_acts(s, stage, clip, acts)
            }
            ClipEvent::RemoteCopy { formats, file_list } => {
                // A new copy there: an older one is no longer offered, and
                // its files still coming for the clipboard are not wanted
                // any more (IronRDP no longer holds its list either). A
                // "Save to…" the user asked for goes on.
                transfers.offered = None;
                if matches!(transfers.incoming, Some((_, Destination::Clipboard))) {
                    if let Some((incoming, _)) = transfers.incoming.take() {
                        heavy(|| incoming.remove()).ok();
                    }
                }
                let fetch = clip.on_remote_copy(&formats, file_list);
                clip_acts(s, stage, clip, fetch.into_iter().map(Act::Fetch).collect())
            }
            ClipEvent::RemoteFiles { files, data_id } => {
                if !clip.on_remote_files() {
                    return Vec::new();
                }
                start_fetch(s, stage, clip, transfers, files, data_id, None)
            }
            ClipEvent::FileRequest(req) => {
                let answer = heavy(|| clip.serve_file(&req));
                clip_frames(&s.sink, stage, |c| c.submit_file_contents(answer))
            }
            ClipEvent::FileData { stream_id, error, data } => {
                let Some((incoming, _)) = transfers.incoming.as_mut() else { return Vec::new() };
                match heavy(|| incoming.on_data(stream_id, error, &data)) {
                    Some(step) => file_step(s, stage, clip, transfers, step),
                    None => Vec::new(),
                }
            }
            ClipEvent::DataRequest(format) => {
                let answer = heavy(|| clip.on_data_request(format));
                clip_frames(&s.sink, stage, |c| c.submit_format_data(answer))
            }
            ClipEvent::DataResponse { error, data } => {
                match heavy(|| clip.on_data_response(error, data)) {
                    Ok(Some(content)) => write_clipboard(s, content),
                    Ok(None) => {}
                    Err(why) => {
                        (s.sink)(wire::text(wire::LOG, wire::LOG_WARN, &why));
                    }
                }
                Vec::new()
            }
        }
    }

    /// A short notice over the desktop.
    fn notice(s: &Session, level: u8, text: &str) {
        (s.sink)(wire::text(wire::NOTICE, level, text));
    }

    /// Where a fetch's files go.
    enum Destination {
        /// The session's own folder, then the clipboard here.
        Clipboard,
        /// A folder the user chose ("Save to…").
        Folder(std::path::PathBuf),
    }

    /// Files copied on the server: being fetched, or offered for "Save to…".
    #[derive(Default)]
    struct Transfers {
        incoming: Option<(crate::rdp_files::Incoming, Destination)>,
        offered: Option<Offer>,
        copies: u32,
        /// The offers made so far, which number them.
        offers: u32,
    }

    /// A file list too large to fetch by itself, offered to the window with
    /// "Save to…" under its number.
    struct Offer {
        files: Vec<ironrdp_cliprdr::pdu::FileDescriptor>,
        data_id: Option<u32>,
        id: u32,
    }

    /// The offer the window's "Save to…" was for, and only that one: a server
    /// can offer another list while the folder dialog is open (D-003,
    /// review), which stays offered under its own number.
    fn take_offer(offered: &mut Option<Offer>, wanted: u32) -> Result<Offer, &'static str> {
        match offered.take() {
            Some(o) if o.id == wanted => Ok(o),
            Some(newer) => {
                *offered = Some(newer);
                Err("The files copied on the server changed while you chose the folder: look at the new offer and save again.")
            }
            None => Err("Those files are no longer on the server's clipboard: copy them again."),
        }
    }

    /// Starts fetching a file list copied on the server: into the session's
    /// folder for the clipboard, unless it is too large (then offered for
    /// "Save to…"), or into `folder`.
    fn start_fetch(
        s: &Session,
        stage: &mut ActiveStage,
        clip: &mut Clip,
        transfers: &mut Transfers,
        files: Vec<ironrdp_cliprdr::pdu::FileDescriptor>,
        data_id: Option<u32>,
        folder: Option<crate::inside::Folder>,
    ) -> Vec<ActiveStageOutput> {
        use crate::rdp_files::{plan, Incoming, AUTO_FETCH_BYTES, MAX_ENTRIES};
        if transfers.incoming.is_some() {
            notice(s, wire::LOG_WARN, "Files copied on the server are still coming: copy again once they are here.");
            return Vec::new();
        }
        transfers.copies = transfers.copies.wrapping_add(1);
        let (dir, destination) = match folder {
            Some(dir) => {
                let shown = dir.path().to_path_buf();
                (dir, Destination::Folder(shown))
            }
            None => {
                let Some(root) = &s.files_dir else { return Vec::new() };
                // One copy at a time: the files of the last one go.
                heavy(|| std::fs::remove_dir_all(root)).ok();
                let dir = root.join(transfers.copies.to_string());
                match std::fs::create_dir_all(&dir).and_then(|()| crate::inside::Folder::followed(&dir)) {
                    Ok(dir) => (dir, Destination::Clipboard),
                    Err(e) => {
                        notice(s, wire::LOG_WARN, &format!("Files copied on the server could not be fetched ({e})."));
                        return Vec::new();
                    }
                }
            }
        };
        // The clipboard's files go where the user pastes them, a chosen folder's
        // are there: only the latter could be what runs at the next login.
        let plan = match &destination {
            Destination::Clipboard => plan(&files, &dir, |_| true),
            Destination::Folder(chosen) => heavy(|| {
                let rules = crate::local_path::Rules::here();
                plan(&files, &dir, |way| crate::local_path::may_land(chosen, way, &rules))
            }),
        };
        if matches!(destination, Destination::Clipboard) && (plan.total > AUTO_FETCH_BYTES || files.len() > MAX_ENTRIES) {
            let _ = std::fs::remove_dir_all(dir.path());
            transfers.offers = transfers.offers.wrapping_add(1);
            (s.sink)(wire::files_offer(plan.files, plan.total, transfers.offers));
            transfers.offered = Some(Offer { files, data_id, id: transfers.offers });
            return Vec::new();
        }
        if plan.skipped > 0 {
            notice(s, wire::LOG_WARN, &format!("{} of the items copied on the server have names this computer cannot take, or not in that folder, or no size: left out.", plan.skipped));
        }
        let mut incoming = Incoming::new(dir, plan, data_id, transfers.copies.wrapping_mul(1 << 20));
        let step = heavy(|| incoming.start());
        transfers.incoming = Some((incoming, destination));
        file_step(s, stage, clip, transfers, step)
    }

    /// What a fetch does next.
    fn file_step(s: &Session, stage: &mut ActiveStage, clip: &mut Clip, transfers: &mut Transfers, step: crate::rdp_files::Step) -> Vec<ActiveStageOutput> {
        use crate::rdp_files::Step;
        match step {
            Step::Ask(req) => clip_frames(&s.sink, stage, |c| c.request_file_contents(req)),
            Step::Done(tops) => {
                let Some((incoming, destination)) = transfers.incoming.take() else { return Vec::new() };
                let count = incoming.plan().files;
                match destination {
                    Destination::Clipboard => {
                        if let Some(content) = clip.landed(LocalContent::Files(tops)) {
                            write_clipboard(s, content);
                        }
                        notice(s, wire::LOG_SUCCESS, &format!("{count} file{} copied on the server: ready to paste.", if count == 1 { "" } else { "s" }));
                    }
                    Destination::Folder(dir) => {
                        let shown = crate::open_guard::visible_text(&dir.to_string_lossy());
                        notice(s, wire::LOG_SUCCESS, &format!("{count} file{} saved in {shown}.", if count == 1 { "" } else { "s" }));
                    }
                }
                Vec::new()
            }
            Step::Failed(why) => {
                transfers.incoming = None;
                notice(s, wire::LOG_WARN, &why);
                Vec::new()
            }
        }
    }

    /// Puts what was copied on the server in the clipboard here, off the
    /// session's task (the system's clipboard can take a moment).
    fn write_clipboard(s: &Session, content: LocalContent) {
        let (Some(local), sink) = (s.clipboard.clone(), Arc::clone(&s.sink)) else { return };
        tokio::task::spawn_blocking(move || {
            if let Err(e) = local.write(content) {
                sink(wire::text(wire::LOG, wire::LOG_WARN, &format!("What was copied on the server could not be put in the clipboard here ({e}).")));
            }
        });
    }

    async fn next_clip_event(events: &mut Option<mpsc::UnboundedReceiver<ClipEvent>>) -> Option<ClipEvent> {
        match events {
            Some(rx) => rx.recv().await,
            None => std::future::pending().await,
        }
    }

    async fn active(
        s: &mut Session,
        framed: Upgraded,
        result: connector::ConnectionResult,
        clip: &mut Clip,
        mut clip_events: Option<mpsc::UnboundedReceiver<ClipEvent>>,
        shares_drive: bool,
    ) -> Result<Next, Ended> {
        let (mut reader, mut writer) = ironrdp_tokio::split_tokio_framed(framed);
        let monitors = 1 + s.extra.len();
        let mut size = (result.desktop_size.width, result.desktop_size.height);
        let mut image = desktop_image(monitors, size, &s.device)?;
        let activation = result.activation_factory;
        let unicode = result.input_flags.contains(ironrdp_pdu::rdp::capability_sets::InputFlags::UNICODE);
        let can_pause = result.suppress_output_support;
        let mut stage: ActiveStage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }
        .build();
        let mut keys = Database::new();
        // Each monitor's window (0: the tab, then the others once their
        // windows attach): its channel, its pending rectangles, its bytes
        // not acknowledged yet.
        let mut outs: Vec<Out> = (0..=s.extra.len()).map(|_| Out::default()).collect();
        outs[0].sink = Some(Arc::clone(&s.sink));
        for (out, window) in outs[1..].iter_mut().zip(&s.windows) {
            out.sink = window.clone();
        }
        // The scale the server was told; it reports only the size back.
        let mut scale = s.display.scale;
        // The tab's monitor as the server was last told, and where every
        // monitor sits in the desktop.
        let mut primary = monitor_size(s.display.width, s.display.height);
        let mut rects = placed(size, primary, &s.extra);
        (s.sink)(wire::keyboard(unicode, s.settings.keyboard_layout));
        if !show_desktop(&mut outs, &rects, 0, scale) {
            return Ok(Next::Ended(Ended::new(EndKind::Closed, "The window closed.")));
        }
        // A layout the windows asked for and the server has not been asked
        // yet: it waits for the display control channel, which opens after
        // logon. `target` is the tab's monitor in it.
        let fits = s.settings.width == 0;
        let started = tokio::time::Instant::now();
        let mut wanted = false;
        let mut target = s.display;
        // The layout asked through display control and not applied yet (one
        // at a time: a second one waits for it), and when: a server that
        // takes the request but never applies it (xrdp) gets the reconnect.
        let mut asked: Option<Asked> = None;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // IronRDP's clipboard channel wants its timeouts driven (5 s).
        let mut clip_tick = tokio::time::interval(Duration::from_secs(5));
        clip_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The shared folder's backend can answer later (Windows: a lock that
        // waits, a folder's change notice): collected four times a second.
        let mut drive_tick = tokio::time::interval(Duration::from_millis(250));
        drive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut transfers = Transfers::default();
        // Pointer images, paced (D-012); a held one goes within 50 ms of the
        // budget allowing it.
        let mut pointer = PointerPace::default();
        let mut pointer_tick = tokio::time::interval(Duration::from_millis(50));
        pointer_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Nothing goes to the windows while the desktop is hidden, nor once
        // the tab stalled.
        let mut curtain = Curtain::default();
        // Said once: the server may not take a phone's text size.
        let mut told_of_scale = false;

        loop {
            if let Some(turn) = curtain.turn(s.shown.both() && !s.gate.stalled()) {
                s.gate.hidden.store(!curtain.open, Ordering::Relaxed);
                match turn {
                    Turn::Shown { resized, pointer: unseen } => {
                        for m in 0..outs.len() {
                            if resized {
                                show_desktop(&mut outs, &rects, m, scale);
                            }
                            refresh(&mut outs[m], rects[m], size);
                            outs[m].moved = tokio::time::Instant::now();
                        }
                        if let Some(p) = unseen.and_then(|p| pointer.offer(std::time::Instant::now(), p)) {
                            to_all(&outs, p);
                        }
                    }
                    Turn::Hidden => {
                        for out in &mut outs {
                            out.pending.clear();
                        }
                    }
                }
                for f in turn_frames(&mut stage, &mut image, &mut keys, can_pause, curtain.open.then_some(size))? {
                    send(&mut writer, &f).await?;
                }
            }
            let showing = curtain.open;
            // A phone's window with pictures it has not taken: watched.
            let awaited = s.device.phone && showing && outs.iter().any(|o| o.unacked > 0);
            let outputs = tokio::select! {
                frame = reader.read_pdu() => {
                    let (action, payload) = frame.map_err(read_error)?;
                    stage
                        .process(&mut image, action, &payload, None)
                        .map_err(unreadable)?
                }
                control = s.inbox.control.recv() => match control {
                    Some(Control::Ack { monitor, bytes }) => {
                        if let Some(out) = outs.get_mut(usize::from(monitor)) {
                            out.unacked = out.unacked.saturating_sub(bytes);
                            out.moved = tokio::time::Instant::now();
                        }
                        Vec::new()
                    }
                    Some(Control::Resize { monitor: 0, width, height, scale: screen }) => {
                        if fits {
                            // Compared with what the server will have once
                            // the layout on its way is applied.
                            let t = display(&s.settings, width, height, screen, &s.device);
                            let ahead = match &asked {
                                Some(a) => (monitor_size(a.display.width, a.display.height), a.display.scale),
                                None => (rects[0].map_or(size, |m| (m.width, m.height)), scale),
                            };
                            target = t;
                            wanted |= (monitor_size(t.width, t.height), t.scale) != ahead;
                        }
                        Vec::new()
                    }
                    Some(Control::Resize { monitor, width, height, scale: screen }) => {
                        // Another monitor follows its window when the desktop
                        // fits the tab; otherwise it has the tab's fixed size.
                        if let Some(e) = s.extra.get_mut(usize::from(monitor) - 1).filter(|_| fits) {
                            let t = display(&s.settings, width, height, screen, &s.device);
                            let new = monitor_size(t.width, t.height);
                            if e.size != new {
                                e.size = new;
                                wanted |= e.shown;
                            }
                        }
                        Vec::new()
                    }
                    Some(Control::Attach { monitor, sink }) => {
                        let m = usize::from(monitor);
                        if let (Some(out), Some(e)) = (outs.get_mut(m), s.extra.get_mut(m.wrapping_sub(1))) {
                            s.windows[m - 1] = Some(Arc::clone(&sink));
                            *out = Out { sink: Some(sink), ..Out::default() };
                            if e.shown {
                                show_desktop(&mut outs, &rects, m, scale);
                                refresh(&mut outs[m], rects[m], size);
                            } else {
                                e.shown = true;
                                wanted = true;
                            }
                        }
                        Vec::new()
                    }
                    Some(Control::Detach { monitor }) => {
                        let m = usize::from(monitor);
                        if let (Some(out), Some(e)) = (outs.get_mut(m), s.extra.get_mut(m.wrapping_sub(1))) {
                            s.windows[m - 1] = None;
                            *out = Out::default();
                            if e.shown {
                                e.shown = false;
                                wanted = true;
                            }
                        }
                        Vec::new()
                    }
                    Some(Control::Visible(v)) => {
                        s.shown.page(v);
                        Vec::new()
                    }
                    Some(Control::AppVisible(v)) => {
                        s.shown.app = v;
                        Vec::new()
                    }
                    Some(Control::Clipboard { active, content }) => {
                        if clip_events.is_some() {
                            // Files copied here are walked (folders' content).
                            let acts = heavy(|| clip.focus(active, content));
                            clip_acts(s, &mut stage, clip, acts)
                        } else {
                            Vec::new()
                        }
                    }
                    Some(Control::SaveFiles { dir, offer }) => match take_offer(&mut transfers.offered, offer) {
                        Ok(Offer { files, data_id, .. }) => start_fetch(s, &mut stage, clip, &mut transfers, files, data_id, Some(dir)),
                        Err(why) => {
                            notice(s, wire::LOG_WARN, why);
                            Vec::new()
                        }
                    },
                    None | Some(Control::Stop) => {
                        // Disconnect, as closing the Windows client does: the
                        // session stays on the server, signed in.
                        say_goodbye(goodbye(&stage), &mut writer).await;
                        return Ok(Next::Ended(Ended::new(EndKind::Closed, "Disconnected.")));
                    }
                },
                _ = tick.tick(), if wanted || asked.is_some() || awaited => Vec::new(),
                Some(event) = next_clip_event(&mut clip_events) => clip_event(s, &mut stage, clip, &mut transfers, event),
                _ = clip_tick.tick(), if clip_events.is_some() => clip_frames(&s.sink, &mut stage, |c| c.drive_timeouts()),
                _ = drive_tick.tick(), if shares_drive => drive_frames(&s.sink, &mut stage),
                _ = pointer_tick.tick(), if showing && pointer.holds() => {
                    if let Some(m) = pointer.take(std::time::Instant::now()) {
                        to_all(&outs, m);
                    }
                    Vec::new()
                }
                input = s.inbox.input.recv() => match input {
                    Some(events) => {
                        let (release_all, ops) = operations(events, size, unicode);
                        let mut fast = keys.apply(ops);
                        if release_all {
                            fast.extend(keys.release_all());
                        }
                        if fast.is_empty() {
                            Vec::new()
                        } else {
                            stage
                                .process_fastpath_input(&mut image, &fast)
                                .map_err(input_error)?
                        }
                    }
                    None => return Ok(Next::Ended(Ended::new(EndKind::Closed, "Disconnected."))),
                },
            };
            for out in outputs {
                match out {
                    ActiveStageOutput::ResponseFrame(f) => send(&mut writer, &f).await?,
                    ActiveStageOutput::GraphicsUpdate(_) if !showing => {}
                    ActiveStageOutput::GraphicsUpdate(r) => {
                        if let Some(r) = Rect::from_inclusive(r.left, r.top, r.right, r.bottom, size.0, size.1) {
                            for (out, mon) in outs.iter_mut().zip(&rects) {
                                if let (Some(_), Some(local)) = (&out.sink, mon.and_then(|m| r.within(&m))) {
                                    out.pending.add(local);
                                }
                            }
                        }
                    }
                    // The pointer's shape is the same on every monitor; all
                    // three kinds go through the pace, so they keep their order.
                    ActiveStageOutput::PointerDefault | ActiveStageOutput::PointerHidden | ActiveStageOutput::PointerBitmap(_) => {
                        let message = match out {
                            ActiveStageOutput::PointerDefault => Some(wire::header(wire::POINTER_DEFAULT, 0, 0)),
                            ActiveStageOutput::PointerHidden => Some(wire::header(wire::POINTER_HIDDEN, 0, 0)),
                            ActiveStageOutput::PointerBitmap(p) => wire::pointer(p.width, p.height, p.hotspot_x, p.hotspot_y, &p.bitmap_data),
                            _ => None,
                        };
                        if let Some(m) = curtain.pointer(message).and_then(|m| pointer.offer(std::time::Instant::now(), m)) {
                            to_all(&outs, m);
                        }
                    }
                    ActiveStageOutput::Terminate(reason) => {
                        return Ok(Next::Ended(Ended::new(EndKind::ByServer, format!("The server ended the session ({reason})."))));
                    }
                    ActiveStageOutput::DeactivateAll => {
                        let expected = asked.take().and_then(|a| {
                            scale = a.display.scale;
                            primary = monitor_size(a.display.width, a.display.height);
                            a.layout
                        });
                        size = reactivate(&mut reader, &mut writer, &mut stage, &activation).await?;
                        // The old picture goes before the new one is made.
                        drop(std::mem::replace(&mut image, DecodedImage::new(PixelFormat::RgbA32, 1, 1)));
                        image = desktop_image(monitors, size, &s.device)?;
                        rects = after_reactivation(size, expected, primary, &s.extra);
                        for m in 0..outs.len() {
                            outs[m].pending.clear();
                            if showing {
                                show_desktop(&mut outs, &rects, m, scale);
                            }
                        }
                        // The server draws again after this, hidden or not.
                        if curtain.reactivated() {
                            for f in turn_frames(&mut stage, &mut image, &mut keys, can_pause, None)? {
                                send(&mut writer, &f).await?;
                            }
                        }
                    }
                    _ => {}
                }
            }
            let mut start_again = asked.as_ref().is_some_and(|a| a.when.elapsed() >= RESIZE_GRACE);
            // The next layout once none is on its way; windows that went
            // back to what the server has ask nothing.
            let layout = (wanted && asked.is_none()).then(|| wanted_layout(target, &s.extra));
            if let Some(layout) = layout {
                match stage.display_control_ready() {
                    _ if layout == rects && target.scale == scale => wanted = false,
                    Some(true) => {
                        wanted = false;
                        let target_scale = s.settings.hidpi.then_some(target.scale);
                        let several = s.extra.iter().any(|e| e.shown);
                        let encoded = if several {
                            let entries = layout_entries(&layout, target_scale)?;
                            let layout = ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout::new(&entries)
                                .map_err(|e| Ended::new(EndKind::Failed, format!("The monitors could not be sent ({e}).")))?;
                            stage.encode_monitor_layout(&layout)
                        } else {
                            stage.encode_resize(u32::from(target.width), u32::from(target.height), target_scale, None)
                        };
                        if let Some(frame) = encoded {
                            let frame = frame.map_err(|e| Ended::new(EndKind::Failed, format!("The new size could not be sent ({e}).")))?;
                            send(&mut writer, &frame).await?;
                            let shown = 1 + s.extra.iter().filter(|e| e.shown).count();
                            (s.sink)(wire::text(wire::LOG, wire::LOG_INFO, &format!("Asked the server for {} x {} at {}% ({shown} monitor{}).", target.width, target.height, target.scale, if shown == 1 { "" } else { "s" })));
                            asked = Some(Asked { display: target, layout: several.then_some(layout), when: tokio::time::Instant::now() });
                        }
                    }
                    // No display control (yet).
                    _ => start_again |= started.elapsed() >= DISPLAY_CONTROL_GRACE,
                }
            }
            if start_again {
                // A new size takes a new desktop, as with Windows' client; for
                // another scale alone it would come back as it is.
                if !only_its_scale(&s.device, target, size) {
                    say_goodbye(goodbye(&stage), &mut writer).await;
                    return Ok(Next::ReconnectAt(target));
                }
                // Nothing says whether the server took the scale, so it counts
                // as taken: another one is asked for like the first, and an
                // answer that comes late finds everything in place.
                let before = scale;
                match asked.take() {
                    Some(a) => scale = a.display.scale,
                    None => (scale, wanted) = (target.scale, false),
                }
                if target.scale != before && !std::mem::replace(&mut told_of_scale, true) {
                    notice(s, wire::LOG_WARN, NO_WORD_ON_SCALE);
                }
            }
            // A window that takes nothing any more: its page connects again
            // when it is told (`WINDOW_STALLED`).
            if awaited && outs.iter().any(|o| o.unacked > 0 && o.moved.elapsed() >= STALLED_AFTER) {
                s.gate.stalled.store(true, Ordering::Relaxed);
                continue;
            }
            for (m, out) in outs.iter_mut().enumerate() {
                let (Some(sink), Some(mon)) = (out.sink.clone().filter(|_| showing), rects[m]) else { continue };
                while !out.pending.is_empty() && out.unacked < s.device.max_unacked {
                    let message = wire::rects(image.data(), image.stride(), &out.pending.take_up_to(s.device.max_message), (mon.x, mon.y));
                    if out.unacked == 0 {
                        out.moved = tokio::time::Instant::now();
                    }
                    out.unacked += message.len() as u64;
                    if !sink(message) {
                        if m == 0 {
                            return Ok(Next::Ended(Ended::new(EndKind::Closed, "The window closed.")));
                        }
                        *out = Out::default();
                        s.windows[m - 1] = None;
                        break;
                    }
                }
            }
        }
    }

    /// The desktop's picture for a size the server answered with (at connect
    /// or after a reactivation), or why the session ends: larger than
    /// Solanum could have asked for (`desktop_fits`), or more memory than
    /// this computer can give now. A failed allocation aborts the process
    /// with every session in it, so it is tried first.
    fn desktop_image(monitors: usize, size: (u16, u16), device: &Device) -> Result<DecodedImage, Ended> {
        if !desktop_fits(monitors, size, device) {
            return Err(Ended::new(
                EndKind::Failed,
                format!("The server answered with a desktop of {} x {} pixels, larger than Solanum can take here: the session was ended.", size.0, size.1),
            ));
        }
        let bytes = usize::from(size.0) * usize::from(size.1) * 4;
        if Vec::<u8>::new().try_reserve_exact(bytes).is_err() {
            return Err(Ended::new(EndKind::Failed, format!("This computer has not enough memory for a desktop of {} x {} pixels.", size.0, size.1)));
        }
        Ok(DecodedImage::new(PixelFormat::RgbA32, size.0, size.1))
    }

    /// What the server is told when its desktop is hidden (None) or shown
    /// again at this size. Hidden, what is held is released (nobody is there
    /// to let go of it), and a server that can stops drawing; shown, it draws
    /// the whole desktop.
    fn turn_frames(stage: &mut ActiveStage, image: &mut DecodedImage, keys: &mut Database, can_pause: bool, shown: Option<(u16, u16)>) -> Result<Vec<Vec<u8>>, Ended> {
        let mut frames = Vec::new();
        if shown.is_none() {
            let held = keys.release_all();
            if !held.is_empty() {
                // (The picture is not touched: Solanum draws no pointer into it.)
                let outputs = stage.process_fastpath_input(image, &held).map_err(input_error)?;
                frames.extend(outputs.into_iter().filter_map(|o| if let ActiveStageOutput::ResponseFrame(f) = o { Some(f) } else { None }));
            }
        }
        if can_pause {
            let told = stage.encode_suppress_output(shown);
            frames.push(told.map_err(|e| Ended::new(EndKind::Failed, format!("The server could not be told whether to draw ({e}).")))?);
        }
        Ok(frames)
    }

    fn input_error(e: ironrdp_session::SessionError) -> Ended {
        Ended::new(EndKind::Failed, format!("Input could not be sent ({e})."))
    }

    /// Whether `target` is the desktop the server has, but for its scale (a
    /// phone's other text size; its units, rounded, make a few pixels). On a
    /// computer another scale is another screen, and the desktop follows it.
    fn only_its_scale(device: &Device, target: Display, size: (u16, u16)) -> bool {
        device.phone && target.width.abs_diff(size.0) <= 8 && target.height.abs_diff(size.1) <= 8
    }

    /// One monitor's window, as the loop sends to it.
    struct Out {
        sink: Option<Sink>,
        pending: Pending,
        unacked: u64,
        /// When the window last took a picture, or got one after it had taken
        /// them all.
        moved: tokio::time::Instant,
    }

    impl Default for Out {
        fn default() -> Self {
            Out { sink: None, pending: Pending::default(), unacked: 0, moved: tokio::time::Instant::now() }
        }
    }

    /// Where every monitor sits: the server's own desktop for the tab alone,
    /// else the layout it was told.
    fn placed(size: (u16, u16), primary: (u16, u16), extra: &[ExtraMonitor]) -> Vec<Option<Monitor>> {
        if extra.iter().any(|e| e.shown) {
            return monitor_rects(primary, extra);
        }
        std::iter::once(Some(Monitor { x: 0, y: 0, width: size.0, height: size.1 })).chain(extra.iter().map(|_| None)).collect()
    }

    /// A layout asked through display control: the tab's display, every
    /// monitor's place as sent (None when the tab alone was resized), and
    /// when.
    struct Asked {
        display: Display,
        layout: Option<Vec<Option<Monitor>>>,
        when: tokio::time::Instant,
    }

    /// The layout the windows want: `target` for the tab, the others at
    /// their windows' sizes.
    fn wanted_layout(target: Display, extra: &[ExtraMonitor]) -> Vec<Option<Monitor>> {
        let tab = monitor_size(target.width, target.height);
        placed(tab, tab, extra)
    }

    /// Where every monitor sits after a reactivation: as asked when the
    /// server's desktop is that layout's size (the windows may have asked
    /// for other sizes since), else from the tab's size and the windows'.
    fn after_reactivation(size: (u16, u16), expected: Option<Vec<Option<Monitor>>>, primary: (u16, u16), extra: &[ExtraMonitor]) -> Vec<Option<Monitor>> {
        expected
            .filter(|l| bounds(&l.iter().flatten().copied().collect::<Vec<_>>()) == size)
            .unwrap_or_else(|| placed(size, primary, extra))
    }

    /// Tells monitor `m`'s window its size and place; false when the window
    /// is gone.
    fn show_desktop(outs: &mut [Out], rects: &[Option<Monitor>], m: usize, scale: u32) -> bool {
        match (outs.get(m).and_then(|o| o.sink.clone()), rects.get(m).copied().flatten()) {
            (Some(sink), Some(r)) => sink(wire::desktop(r.width, r.height, scale, r.x, r.y)),
            _ => true,
        }
    }

    /// Sends a whole monitor again (a window that just opened).
    fn refresh(out: &mut Out, mon: Option<Monitor>, size: (u16, u16)) {
        let desktop = Rect { x: 0, y: 0, w: size.0, h: size.1 };
        if let Some(local) = mon.and_then(|m| desktop.within(&m)) {
            out.pending.add(local);
        }
    }

    fn to_all(outs: &[Out], message: Vec<u8>) {
        for sink in outs.iter().filter_map(|o| o.sink.as_ref()) {
            sink(message.clone());
        }
    }

    /// The layout Windows is asked for through display control.
    fn layout_entries(rects: &[Option<Monitor>], scale: Option<u32>) -> Result<Vec<ironrdp_displaycontrol::pdu::MonitorLayoutEntry>, Ended> {
        use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
        let failed = |e: &dyn std::fmt::Display| Ended::new(EndKind::Failed, format!("The monitors could not be described ({e})."));
        rects
            .iter()
            .flatten()
            .enumerate()
            .map(|(i, m)| {
                let (w, h) = (u32::from(m.width), u32::from(m.height));
                let entry = if i == 0 { MonitorLayoutEntry::new_primary(w, h) } else { MonitorLayoutEntry::new_secondary(w, h) }.map_err(|e| failed(&e))?;
                let entry = entry.with_position(i32::from(m.x), i32::from(m.y)).map_err(|e| failed(&e))?;
                match scale.filter(|&s| s > 100) {
                    Some(s) => entry.with_desktop_scale_factor(s).map_err(|e| failed(&e)),
                    None => Ok(entry),
                }
            })
            .collect()
    }

    /// What tells the server the client is leaving (a Shutdown Request).
    fn goodbye(stage: &ActiveStage) -> Vec<Vec<u8>> {
        stage
            .graceful_shutdown()
            .map(|outs| outs.into_iter().filter_map(|o| if let ActiveStageOutput::ResponseFrame(f) = o { Some(f) } else { None }).collect())
            .unwrap_or_default()
    }

    /// Sends the goodbye, a second at most.
    async fn say_goodbye(frames: Vec<Vec<u8>>, writer: &mut ironrdp_tokio::TokioFramed<tokio::io::WriteHalf<tokio_rustls::client::TlsStream<Stream>>>) {
        for f in frames {
            let _ = tokio::time::timeout(Duration::from_secs(1), writer.write_all(&f)).await;
        }
    }

    /// The Deactivation-Reactivation Sequence: the server starts the session
    /// over (a new desktop size, a reconnect on its side). Returns the size.
    async fn reactivate(
        reader: &mut ironrdp_tokio::TokioFramed<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<Stream>>>,
        writer: &mut ironrdp_tokio::TokioFramed<tokio::io::WriteHalf<tokio_rustls::client::TlsStream<Stream>>>,
        stage: &mut ActiveStage,
        activation: &connector::connection_activation::ConnectionActivationFactory,
    ) -> Result<(u16, u16), Ended> {
        use connector::connection_activation::ConnectionActivationState;
        let mut sequence = activation.create();
        let mut buf = ironrdp_core::WriteBuf::new();
        loop {
            let written = within(LOGIN_TIMEOUT, "the session's restart", ironrdp_tokio::single_sequence_step_read(reader, &mut sequence, &mut buf))
                .await
                .map_err(|e| Ended::new(EndKind::Lost, e.text))?
                .map_err(sequence_error)?;
            if written.size().is_some() {
                send(writer, buf.filled()).await?;
            }
            if let ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
                ..
            } = sequence.connection_activation_state()
            {
                if !stage.reactivate(
                    sequence.io_channel_id(),
                    sequence.user_channel_id(),
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                ) {
                    return Err(Ended::new(EndKind::Failed, "The server restarted the session with settings Solanum cannot use."));
                }
                return Ok((desktop_size.width, desktop_size.height));
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A-018: the bridge ends when the session is over, even while a jump
        /// host that holds its channel keeps both copies waiting, and then
        /// closes its connection.
        #[tokio::test]
        async fn the_bridge_ends_with_its_session_even_when_the_jump_host_holds_its_channel() {
            use tokio::io::AsyncWriteExt;
            // The jump host's channel: a tiny pipe whose far end never reads.
            let (channel, _held) = tokio::io::duplex(16);
            let (mut ours, theirs) = tokio::io::duplex(PIPE_BYTES);
            let (session_end, ended) = tokio::sync::oneshot::channel();
            let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let c = std::sync::Arc::clone(&closed);
            let bridging = tokio::spawn(bridge(channel, theirs, ended, async move { c.store(true, std::sync::atomic::Ordering::SeqCst) }));
            // More than the channel takes: the copy towards it waits on a write.
            ours.write_all(&[0u8; 4096]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!bridging.is_finished(), "both copies wait");
            drop(ours);
            drop(session_end);
            tokio::time::timeout(Duration::from_secs(2), bridging).await.expect("the bridge ends with the session").unwrap();
            assert!(closed.load(std::sync::atomic::Ordering::SeqCst), "and closes its connection");
        }

        /// Text goes as characters, each pressed and released, control
        /// characters left out; a server that takes none gets none.
        #[test]
        fn typed_text_becomes_characters_for_a_server_that_takes_them() {
            let text = || vec![InputEvent::Text { text: "é\u{8}\n\u{1b}\u{9b}😀".into() }, InputEvent::Key { code: 0x1C, down: true }];
            let (release, ops) = operations(text(), (800, 600), true);
            assert!(!release);
            let shown: Vec<String> = ops.iter().map(|o| format!("{o:?}")).collect();
            assert_eq!(shown[..4], ["UnicodeKeyPressed('é')", "UnicodeKeyReleased('é')", "UnicodeKeyPressed('😀')", "UnicodeKeyReleased('😀')"]);
            assert_eq!(shown.len(), 5, "and the key after them: {shown:?}");
            assert_eq!(operations(text(), (800, 600), false).1.len(), 1, "only the key");

            // What goes to the server: both halves of the emoji, down and up,
            // and nothing left held.
            let mut keys = Database::new();
            assert_eq!(keys.apply(operations(vec![InputEvent::Text { text: "😀😀".into() }], (800, 600), true).1).len(), 8);
            assert!(keys.release_all().is_empty());
        }

        #[test]
        fn input_is_kept_on_the_desktop_and_bad_keys_are_dropped() {
            let (release, ops) = operations(
                vec![
                    InputEvent::Move { x: 5000, y: 3 },
                    InputEvent::Key { code: 0x1E, down: true },
                    InputEvent::Key { code: 0xE05B, down: false },
                    InputEvent::Key { code: 0x1FF, down: true },
                    InputEvent::Key { code: 0, down: true },
                    InputEvent::Wheel { vertical: true, units: 0 },
                    InputEvent::Wheel { vertical: false, units: -900 },
                    InputEvent::Button { button: 9, down: true },
                ],
                (1280, 800),
                true,
            );
            assert!(!release);
            assert_eq!(ops.len(), 4, "{ops:?}");
            match &ops[0] {
                Operation::MouseMove(p) => assert_eq!((p.x, p.y), (1279, 3)),
                o => panic!("{o:?}"),
            }
            match &ops[3] {
                Operation::WheelRotations(w) => assert_eq!((w.is_vertical, w.rotation_units), (false, -255)),
                o => panic!("{o:?}"),
            }
            assert!(operations(vec![InputEvent::ReleaseAll], (10, 10), true).0);
        }

        /// The negotiation asks for NLA alone unless TLS is allowed too, so
        /// a server cannot lower the login to plain TLS.
        #[test]
        fn require_nla_offers_nla_alone() {
            let login = RdpLogin { host: "h".into(), port: 3389, username: "u".into(), domain: None, password: None };
            let strict = config(&login, "p", &RdpSettings::default(), Display { width: 800, height: 600, scale: 100 }, &[]).unwrap();
            assert!(strict.enable_credssp && !strict.enable_tls && !strict.enable_standard_rdp_security);
            let relaxed = config(&login, "p", &RdpSettings { nla: false, ..RdpSettings::default() }, Display { width: 800, height: 600, scale: 100 }, &[]).unwrap();
            assert!(relaxed.enable_credssp && relaxed.enable_tls && !relaxed.enable_standard_rdp_security);
            assert_eq!(strict.client_name, "solanum", "the server never learns this computer's name");
        }

        /// A session's stage, without a server.
        fn new_stage() -> ActiveStage {
            ActiveStageBuilder {
                static_channels: ironrdp_svc::StaticChannelSet::new(),
                user_channel_id: 1002,
                io_channel_id: 1003,
                message_channel_id: None,
                share_id: 0x103ea,
                compression_type: None,
                enable_server_pointer: true,
                pointer_software_rendering: false,
            }
            .build()
        }

        /// A desktop that is hidden lets go of what is held on the server and
        /// stops it drawing, where it can stop; shown again it draws all of
        /// it, at the size it has now.
        #[test]
        fn a_hidden_desktop_holds_no_key_and_is_not_drawn() {
            let (mut stage, mut image) = (new_stage(), DecodedImage::new(PixelFormat::RgbA32, 64, 64));
            let release = |scancode: u8| ironrdp_core::encode_vec(&ironrdp_pdu::input::fast_path::FastPathInput::new(vec![ironrdp_pdu::input::fast_path::FastPathInputEvent::KeyboardEvent(ironrdp_pdu::input::fast_path::KeyboardFlags::RELEASE, scancode)]).unwrap()).unwrap();
            let drawing = |stage: &ActiveStage, size| stage.encode_suppress_output(size).unwrap();
            for can_pause in [true, false] {
                let mut keys = Database::new();
                let (_, ops) = operations(vec![InputEvent::Key { code: 0x1D, down: true }], (64, 64), true);
                assert_eq!(keys.apply(ops).len(), 1, "Ctrl is held");
                let hidden = turn_frames(&mut stage, &mut image, &mut keys, can_pause, None).unwrap();
                let mut wanted = vec![release(0x1D)];
                if can_pause {
                    wanted.push(drawing(&stage, None));
                }
                assert_eq!(hidden, wanted);
                // Started again at another size while hidden: told once more.
                let again = turn_frames(&mut stage, &mut image, &mut keys, can_pause, None).unwrap();
                assert_eq!(again, wanted[1..], "nothing is held any more");
                let shown = turn_frames(&mut stage, &mut image, &mut keys, can_pause, Some((800, 600))).unwrap();
                assert_eq!(shown, if can_pause { vec![drawing(&stage, Some((800, 600)))] } else { vec![] });
            }
            assert_ne!(drawing(&stage, None), drawing(&stage, Some((800, 600))));
        }

        /// A phone's other text size is the same desktop to a server that
        /// takes no scale: nothing is gained by starting it again. A computer
        /// starts it again, as before.
        #[test]
        fn only_a_phones_text_size_leaves_the_desktop_alone() {
            let screen = |scale: u32| {
                // rdpPhone.ts: units, rounded down, times the scale.
                let units = |px: u32| px * 100 / scale;
                display(&RdpSettings::default(), units(2400), units(1080), scale, &Device::PHONE)
            };
            for scale in [100, 125, 150, 175, 200, 225, 250, 275, 300] {
                let d = screen(scale);
                assert!(only_its_scale(&Device::PHONE, d, (2400, 1080)), "{d:?}");
                assert!(!only_its_scale(&Device::COMPUTER, d, (2400, 1080)));
            }
            let smaller = Display { width: 2000, height: 1080, scale: 150 };
            assert!(!only_its_scale(&Device::PHONE, smaller, (2400, 1080)));
        }

        /// D-001 (review): IronRDP decodes and caches a server's pointer
        /// images, and joins a fragmented update, before Solanum sees any of
        /// it. With Solanum's patch of `ironrdp-session` (`vendor/`): a
        /// pointer over 384 px, or in a cache slot past the 32 advertised, is
        /// ignored before it is decoded; a fragmented update over the 8 MB
        /// advertised ends the session.
        #[test]
        fn what_ironrdp_decodes_for_the_server_is_bounded() {
            use ironrdp_pdu::fast_path::{EncryptionFlags, FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode};
            use ironrdp_pdu::pointer::{LargePointerAttribute, Point16};
            let frame = |update_code: UpdateCode, fragmentation: Fragmentation, data: &[u8]| -> Vec<u8> {
                let update = ironrdp_core::encode_vec(&FastPathUpdatePdu { fragmentation, update_code, compression_flags: None, compression_type: None, data }).unwrap();
                let mut out = ironrdp_core::encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), update.len())).unwrap();
                out.extend_from_slice(&update);
                out
            };
            // A 32-bit pointer one pixel high.
            let pointer = |cache_index: u16, width: u16| -> Vec<u8> {
                let xor = vec![0x40; usize::from(width) * 4];
                let and = vec![0; (usize::from(width).div_ceil(16)) * 2];
                ironrdp_core::encode_vec(&LargePointerAttribute { xor_bpp: 32, cache_index, hot_spot: Point16 { x: 0, y: 0 }, width, height: 1, xor_mask: &xor, and_mask: &and }).unwrap()
            };
            let mut image = DecodedImage::new(PixelFormat::RgbA32, 64, 64);
            let mut shown = |stage: &mut ActiveStage, data: Vec<u8>| -> bool {
                let out = stage.process(&mut image, ironrdp_pdu::Action::FastPath, &frame(UpdateCode::LargePointer, Fragmentation::Single, &data), None).unwrap();
                out.iter().any(|o| matches!(o, ActiveStageOutput::PointerBitmap(_)))
            };
            let mut stage = new_stage();
            assert!(shown(&mut stage, pointer(3, 32)), "an ordinary pointer");
            assert!(shown(&mut stage, pointer(31, 384)), "the largest advertised, in the last slot");
            assert!(!shown(&mut stage, pointer(3, 385)), "wider than advertised: never decoded");
            assert!(!shown(&mut stage, pointer(32, 32)), "a cache slot past the 32 advertised");

            // A fragmented update: the 8 MB advertised, and not a byte more.
            let mut stage = new_stage();
            let mut image = DecodedImage::new(PixelFormat::RgbA32, 64, 64);
            let chunk = vec![0u8; 30_000];
            let mut feed = |fragmentation| stage.process(&mut image, ironrdp_pdu::Action::FastPath, &frame(UpdateCode::Bitmap, fragmentation, &chunk), None);
            assert!(feed(Fragmentation::First).is_ok());
            let mut fed = chunk.len();
            let refused = loop {
                match feed(Fragmentation::Next) {
                    Ok(_) if fed < 16 << 20 => fed += chunk.len(),
                    Ok(_) => break false,
                    Err(_) => break true,
                }
            };
            assert!(refused, "joined {fed} bytes of one update without end");
            assert!(fed <= 8 << 20, "refused only past 8 MB, at {fed}");
        }

        /// A rustls server for `tls_upgrade` to talk to, presenting `cert` and
        /// signing the handshake with `key` (which `CertifiedKey` does not
        /// check against the certificate: the wrong-key case).
        async fn serve_tls(cert: &[u8], key: Arc<dyn rustls::sign::SigningKey>, version: &'static rustls::SupportedProtocolVersion) -> std::io::Result<Vec<u8>> {
            #[derive(Debug)]
            struct Presenting(Arc<rustls::sign::CertifiedKey>);
            impl rustls::server::ResolvesServerCert for Presenting {
                fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
                    Some(Arc::clone(&self.0))
                }
            }
            #[expect(deprecated, reason = "the test server uses the client's provider, ring")]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let certified = rustls::sign::CertifiedKey::new(vec![rustls::pki_types::CertificateDer::from(cert.to_vec())], key);
            let config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Presenting(Arc::new(certified))));
            let (client, server) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let server = async move {
                use tokio::io::AsyncReadExt as _;
                let mut tls = acceptor.accept(server).await?;
                let mut byte = [0u8; 1];
                let _ = tls.read(&mut byte).await;
                Ok::<(), std::io::Error>(())
            };
            let client = async { tls_upgrade(client, "solanum-rdp-tls-test").await.map(|(_, der)| der) };
            let (client, _) = tokio::join!(client, server);
            client
        }

        fn ring_key(pkcs8: &[u8]) -> Arc<dyn rustls::sign::SigningKey> {
            #[expect(deprecated, reason = "the test server uses the client's provider, ring")]
            let provider = rustls::crypto::ring::default_provider();
            provider.key_provider.load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8.to_vec().into())).unwrap()
        }

        /// The TLS handshake proves the server holds its certificate's key
        /// (`tls_upgrade`, `PinnedAfter`): with P-256 and RSA 2048 keys
        /// (Windows' own certificates are RSA 2048), over TLS 1.2 and 1.3, the
        /// right key connects and gives that certificate, and a server that
        /// presents the certificate but signs with another key is refused,
        /// in Solanum's words. An RSA 1024 key, below ring's 2048, is refused
        /// too. With ironrdp-tls's accept-any mode the wrong-key cases
        /// connected.
        #[tokio::test]
        async fn the_tls_handshake_proves_the_servers_key() {
            const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/rdp-tls/");
            let read = |name: &str| std::fs::read(format!("{DIR}{name}")).unwrap();
            let refused = |result: std::io::Result<Vec<u8>>, what: &str| {
                let e = result.expect_err(what);
                let ended = tls_error(e);
                assert_eq!(ended.kind, EndKind::Failed, "{what}");
                assert!(ended.text.contains("does not prove it holds its certificate's key"), "{what}: {}", ended.text);
            };
            for (kind, cert, right, wrong) in [
                ("P-256", "p256-a.cert.der", "p256-a.pk8.der", "p256-b.pk8.der"),
                ("RSA 2048", "rsa-a.cert.der", "rsa-a.pk8.der", "rsa-b.pk8.der"),
            ] {
                let cert = read(cert);
                for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                    let what = format!("{kind}, {version:?}");
                    let der = serve_tls(&cert, ring_key(&read(right)), version).await.unwrap_or_else(|e| panic!("{what}, the right key: {e}"));
                    assert_eq!(der, cert, "{what}: the certificate the key was proven for");
                    refused(serve_tls(&cert, ring_key(&read(wrong)), version).await, &format!("{what}, signed with another key"));
                }
            }

            // RSA 1024: ring will not load such a key, so the test server
            // signs with its own (TLS 1.2, PKCS#1 v1.5 with SHA-256).
            #[derive(Debug)]
            struct Rsa1024(rsa::PrivateKey);
            impl rustls::sign::SigningKey for Rsa1024 {
                fn choose_scheme(&self, offered: &[rustls::SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
                    offered.contains(&rustls::SignatureScheme::RSA_PKCS1_SHA256).then(|| Box::new(Rsa1024Signer(self.0.clone())) as Box<dyn rustls::sign::Signer>)
                }
                fn algorithm(&self) -> rustls::SignatureAlgorithm {
                    rustls::SignatureAlgorithm::RSA
                }
            }
            #[derive(Debug)]
            struct Rsa1024Signer(rsa::PrivateKey);
            impl rustls::sign::Signer for Rsa1024Signer {
                fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
                    use rsa::signature::{SignatureEncoding as _, Signer as _};
                    Ok(rsa::pkcs1v15::SigningKey::<sha2_v011::Sha256>::new(self.0.clone()).sign(message).to_vec())
                }
                fn scheme(&self) -> rustls::SignatureScheme {
                    rustls::SignatureScheme::RSA_PKCS1_SHA256
                }
            }
            let small = {
                use rsa::pkcs8::DecodePrivateKey as _;
                rsa::PrivateKey::from_pkcs8_der(&read("rsa-1024.pk8.der")).unwrap()
            };
            refused(serve_tls(&read("rsa-1024.cert.der"), Arc::new(Rsa1024(small)), &rustls::version::TLS12).await, "RSA 1024, its own key");
        }

        /// The TLS client logs no keys, whatever `SSLKEYLOGFILE` says (rustls'
        /// `NoKeyLog`; ironrdp-tls set `KeyLogFile`), sends no early data and
        /// keeps no session to resume (a resumed handshake proves no key).
        #[test]
        fn the_tls_config_logs_no_keys_and_resumes_nothing() {
            let config = tls_config().unwrap();
            assert!(!config.key_log.will_log("CLIENT_RANDOM"), "{:?}", config.key_log);
            assert!(!config.enable_early_data);
            let resumption = format!("{:?}", config.resumption);
            assert!(resumption.contains("NoClientSessionStorage"), "TLS 1.3 tickets kept: {resumption}");
            assert!(resumption.contains("Disabled"), "TLS 1.2 resumption: {resumption}");
        }

        /// What a failed TLS handshake says: the key-proof words only for a
        /// signature or certificate problem, its own for a server with TLS 1.0
        /// or 1.1 only, the plain words otherwise; never a reconnect by itself.
        #[test]
        fn a_failed_tls_handshake_says_why() {
            let said = |e: rustls::Error| tls_error(std::io::Error::new(std::io::ErrorKind::InvalidData, e));
            for e in [
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature),
                rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme),
                rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoSignatureSchemesInCommon),
            ] {
                let ended = said(e);
                assert!(ended.kind == EndKind::Failed && ended.text.contains("does not prove it holds its certificate's key"), "{}", ended.text);
            }
            let old = said(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13));
            assert!(old.kind == EndKind::Failed && old.text.contains("only TLS 1.0 or 1.1"), "{}", old.text);
            let other = said(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoCipherSuitesInCommon));
            assert!(other.kind == EndKind::Failed && other.text.starts_with("The TLS handshake failed"), "{}", other.text);
        }

        /// xrdp 0.9 answers every client with the same licence request, whose
        /// RSA key declares 512 bits and is 511 (its top byte `0x70`), which
        /// `ironrdp-pdu` 0.12 (IronRDP 0.14) refuses (`vendor/ironrdp-pdu`). A request of that
        /// shape (MS-RDPELE's layout, Solanum's own bytes), decoded as the
        /// connector decodes it: answering it works with a 511-bit modulus and
        /// with a 505-bit one, the smallest taken, not with a 504-bit one,
        /// nor with one past 16384 bits (the server picks the size of an
        /// exponentiation that cannot be interrupted).
        #[test]
        fn xrdps_licensing_key_is_taken() {
            use ironrdp_pdu::rdp::server_license::{ClientNewLicenseRequest, LicensePdu};
            let utf16z = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
            // A licence request whose key has `size` modulus bytes, the top one
            // `top`.
            let request = |size: usize, top: u8| -> Vec<u8> {
                let mut body = vec![0x11; 32]; // ServerRandom
                let (company, product) = (utf16z("Solanum test"), utf16z("1"));
                body.extend_from_slice(&0x0004_0000u32.to_le_bytes()); // ProductInfo
                body.extend_from_slice(&u32::try_from(company.len()).unwrap().to_le_bytes());
                body.extend_from_slice(&company);
                body.extend_from_slice(&u32::try_from(product.len()).unwrap().to_le_bytes());
                body.extend_from_slice(&product);
                body.extend_from_slice(&[0x0d, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00]); // KeyExchangeList: RSA
                // A proprietary certificate: RSA1, keylen (72 for xrdp), bitlen
                // (512), datalen (63), e 65537, a little-endian modulus and 8
                // zeros.
                let mut modulus: Vec<u8> = (0..size).map(|i| u8::try_from(i % 251).unwrap().wrapping_mul(37) | 1).collect();
                modulus[size - 1] = top;
                modulus.extend_from_slice(&[0; 8]);
                let (keylen, bitlen) = (u32::try_from(modulus.len()).unwrap(), u32::try_from(size * 8).unwrap());
                let mut cert = Vec::new();
                for word in [1u32, 1, 1] {
                    cert.extend_from_slice(&word.to_le_bytes()); // version, signature and key algorithms
                }
                cert.extend_from_slice(&[0x06, 0x00]); // BB_RSA_KEY_BLOB
                cert.extend_from_slice(&u16::try_from(20 + modulus.len()).unwrap().to_le_bytes());
                cert.extend_from_slice(b"RSA1");
                for word in [keylen, bitlen, bitlen / 8 - 1, 65537] {
                    cert.extend_from_slice(&word.to_le_bytes());
                }
                cert.extend_from_slice(&modulus);
                cert.extend_from_slice(&[0x08, 0x00, 72, 0x00]); // BB_RSA_SIGNATURE_BLOB, 72 bytes
                cert.extend_from_slice(&[0x22; 72]);
                body.extend_from_slice(&[0x03, 0x00]); // BB_CERTIFICATE_BLOB
                body.extend_from_slice(&u16::try_from(cert.len()).unwrap().to_le_bytes());
                body.extend_from_slice(&cert);
                let scope = b"solanum.test\0";
                body.extend_from_slice(&1u32.to_le_bytes()); // ScopeList: one BB_SCOPE_BLOB
                body.extend_from_slice(&[0x0e, 0x00]);
                body.extend_from_slice(&u16::try_from(scope.len()).unwrap().to_le_bytes());
                body.extend_from_slice(scope);
                // TS_SECURITY_HEADER (SEC_LICENSE_PKT), then the preamble:
                // LICENSE_REQUEST, version 2, its size without the header.
                let mut pdu = vec![0x80, 0x00, 0x00, 0x00, 0x01, 0x02];
                pdu.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_le_bytes());
                pdu.extend_from_slice(&body);
                pdu
            };
            let answer = |size: usize, top: u8| {
                let LicensePdu::ServerLicenseRequest(request) = ironrdp_core::decode::<LicensePdu>(&request(size, top)).unwrap() else {
                    panic!("not a licence request")
                };
                ClientNewLicenseRequest::from_server_license_request(&request, &[0x33; 32], &[0x44; 48], "u", "h").map(|_| ())
            };
            assert!(answer(64, 0x70).is_ok(), "xrdp's 511-bit key: {:?}", answer(64, 0x70).err());
            assert!(answer(64, 0x01).is_ok(), "505 bits, the smallest taken: {:?}", answer(64, 0x01).err());
            // The byte below the top one is 0xf7, so with the top one 0 the
            // key is 504 bits: refused by the patched check, by its words.
            let short = answer(64, 0x00).unwrap_err();
            assert!(format!("{short:?}").contains("shorter than 505 bits"), "{short:?}");
            assert!(answer(256, 0xc5).is_ok(), "a 2048-bit key: {:?}", answer(256, 0xc5).err());
            assert!(answer(2048, 0xc5).is_ok(), "16384 bits, the largest taken");
            let long = answer(2049, 0x01).unwrap_err();
            assert!(format!("{long:?}").contains("past 16384 bits"), "past 16384 bits: refused before the exponentiation, by the patched check: {long:?}");
        }

        /// What the server sends the channels of a real connect
        /// (`connector_of`): the shared folder's
        /// (`rdp_drive::MAX_FILESYSTEM_MESSAGE`, here with no device in it:
        /// `rdp_drive::no_device`, the channel sound needs), the dynamic
        /// channels' carrier (`DRDYNVC_MAX_MESSAGE`), and every other one, the
        /// clipboard's and the sound's, at the device's limit
        /// (`bound_channels`). A message that declares the bound is gathered,
        /// one that declares a byte more fails the channel before anything is
        /// kept, and with it the session (`unreadable`: Failed).
        #[test]
        fn what_the_server_sends_a_channel_is_bounded() {
            use ironrdp_pdu::mcs::{McsMessage, SendDataIndication};
            use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
            // The channels of a real connect, each with an id of its own.
            fn stage_on(device: Device) -> (ActiveStage, Vec<(String, u16)>) {
                let ssh = crate::ssh_manager::SshState::new();
                let s = Session {
                    login: RdpLogin { host: "h".into(), port: 3389, username: "u".into(), domain: None, password: None },
                    settings: RdpSettings::default(),
                    display: Display { width: 800, height: 600, scale: 100 },
                    device,
                    left_out: Vec::new(),
                    shown: Shown::default(),
                    gate: Arc::default(),
                    db: Arc::new(StdMutex::new(None)),
                    fp_txs: Arc::clone(&ssh.fp_txs),
                    epoch: ssh.epoch(),
                    sink: Arc::new(|_| true),
                    inbox: SessionInbox { control: mpsc::unbounded_channel().1, input: mpsc::channel(1).1 },
                    prompt_timeout: Duration::from_secs(1),
                    clipboard: Some(Arc::new(Recorder::default())),
                    jump: None,
                    drive: None,
                    files_dir: None,
                    extra: Vec::new(),
                    windows: Vec::new(),
                };
                let (conn, ..) = connector_of(&s, "p", std::net::SocketAddr::from(([127, 0, 0, 1], 1)), &mut Clip::new()).unwrap();
                let mut channels = conn.static_channels;
                let named: Vec<_> = channels.iter().map(|(id, c)| (id, c.channel_name().as_str().unwrap().to_string())).collect();
                let named = named.into_iter().zip(1004..).map(|((id, name), at)| {
                    channels.attach_channel_id(id, at);
                    (name, at)
                });
                let named = named.collect();
                let stage = ActiveStageBuilder {
                    static_channels: channels,
                    user_channel_id: 1002,
                    io_channel_id: 1003,
                    message_channel_id: None,
                    share_id: 0x103ea,
                    compression_type: None,
                    enable_server_pointer: true,
                    pointer_software_rendering: false,
                };
                (stage.build(), named)
            }
            // The first chunk of a message that says how long it is.
            let declaring = |channel_id: u16, length: usize| -> Vec<u8> {
                let mut chunk = ironrdp_core::encode_vec(&ChannelPduHeader { length: u32::try_from(length).unwrap(), flags: ChannelControlFlags::FLAG_FIRST }).unwrap();
                chunk.extend_from_slice(&[0u8; 64]);
                ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(McsMessage::SendDataIndication(SendDataIndication { initiator_id: 1002, channel_id, user_data: chunk.into() }))).unwrap()
            };
            let mut image = DecodedImage::new(PixelFormat::RgbA32, 64, 64);
            let mut names = Vec::new();
            for device in [Device::COMPUTER, Device::PHONE] {
                for (name, id) in stage_on(device).1 {
                    let max = match name.as_str() {
                        "rdpdr" => crate::rdp_drive::MAX_FILESYSTEM_MESSAGE,
                        "drdynvc" => DRDYNVC_MAX_MESSAGE,
                        _ => device.max_channel_message,
                    };
                    assert!(stage_on(device).0.process(&mut image, ironrdp_pdu::Action::X224, &declaring(id, max), None).is_ok(), "{name}: at the bound, gathered");
                    let e = stage_on(device).0.process(&mut image, ironrdp_pdu::Action::X224, &declaring(id, max + 1), None).unwrap_err();
                    assert_eq!(unreadable(e).kind, EndKind::Failed, "{name}: past it, the session ends");
                    names.push(name);
                }
            }
            names.sort();
            assert_eq!(names, ["cliprdr", "cliprdr", "drdynvc", "drdynvc", "rdpdr", "rdpdr", "rdpsnd", "rdpsnd"], "every channel of a connect was tried");
        }

        /// The negotiation offers NLA alone (TLS and NLA when "Require NLA"
        /// is off), with the cookie `solanum`, never the user name (D-005);
        /// a server that selects what was not offered, the old standard RDP
        /// security (RC4) above all, is refused, in Solanum's words.
        #[test]
        fn the_negotiation_offers_what_the_setting_says_and_nothing_else_is_taken() {
            use ironrdp_connector::Sequence as _;
            use ironrdp_pdu::nego::{ConnectionConfirm, ConnectionRequest, NegoRequestData, ResponseFlags, SecurityProtocol as P};
            use ironrdp_pdu::x224::X224;
            let login = RdpLogin { host: "h".into(), port: 3389, username: "someone".into(), domain: None, password: None };
            let display = Display { width: 800, height: 600, scale: 100 };
            for nla in [true, false] {
                let settings = RdpSettings { nla, ..RdpSettings::default() };
                // A connector that has sent its request, and that request.
                let sent = || {
                    let mut conn = connector::ClientConnector::new(config(&login, "p", &settings, display, &[]).unwrap(), std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
                    let mut buf = ironrdp_core::WriteBuf::new();
                    conn.step(&[], None, &mut buf).unwrap();
                    let request: ConnectionRequest = ironrdp_core::decode::<X224<ConnectionRequest>>(buf.filled()).unwrap().0;
                    (conn, request)
                };
                let (_, request) = sent();
                let offered = if nla { P::HYBRID | P::HYBRID_EX } else { P::SSL | P::HYBRID | P::HYBRID_EX };
                assert_eq!(request.protocol, offered, "nla {nla}");
                assert!(matches!(&request.nego_data, Some(NegoRequestData::Cookie(c)) if c.0 == "solanum"), "nla {nla}: {:?}", request.nego_data);
                let refused: &[P] = if nla { &[P::empty(), P::SSL] } else { &[P::empty()] };
                for &protocol in refused {
                    let (mut conn, _) = sent();
                    let confirm = ironrdp_core::encode_vec(&X224(ConnectionConfirm::Response { flags: ResponseFlags::empty(), protocol })).unwrap();
                    let e = conn.step(&confirm, None, &mut ironrdp_core::WriteBuf::new()).unwrap_err();
                    let ended = negotiation_error(e, nla);
                    let says = if nla { "does not offer NLA" } else { "old standard RDP security" };
                    assert!(ended.text.contains(says), "nla {nla}, {protocol}: {}", ended.text);
                }
            }
        }

        /// What the login announces beyond what Solanum chooses stays as it
        /// was before IronRDP 0.14: sound where the setting says, no time-zone
        /// name, the RDP version 0.12 sent, no drawing orders, and no
        /// security below TLS.
        #[test]
        fn the_login_announces_nothing_new() {
            let login = RdpLogin { host: "h".into(), port: 3389, username: "u".into(), domain: None, password: None };
            let display = Display { width: 800, height: 600, scale: 100 };
            let plain = config(&login, "p", &RdpSettings::default(), display, &[]).unwrap();
            let quiet = config(&login, "p", &RdpSettings { sound: false, ..RdpSettings::default() }, display, &[]).unwrap();
            assert_eq!((plain.audio_playback_mode, quiet.audio_playback_mode), (Some(AudioPlaybackMode::Client), Some(AudioPlaybackMode::Disabled)));
            assert_eq!((plain.audio_playback_mode(), quiet.audio_playback_mode()), (AudioPlaybackMode::Client, AudioPlaybackMode::Disabled), "what IronRDP makes of it");
            assert!(plain.dynamic_time_zone.is_none());
            assert_eq!(plain.rdp_version, ironrdp_pdu::gcc::RdpVersion::V5_PLUS);
            assert!(!plain.redirect_multiple_audio_devices);
            assert!(!plain.bitmap.as_ref().unwrap().drawing_orders);
            assert!(plain.enable_credssp && !plain.enable_standard_rdp_security);
        }

        /// Solanum's RDP code calls none of IronRDP's opt-in security modes
        /// (Standard RDP Security with RC4, Entra, RDSTLS redirection, which
        /// takes SSL that was not asked for, Restricted Admin, Remote Credential
        /// Guard), no accept-any TLS that checks no signature, no key log,
        /// and logs in with NTLM alone (a Negotiate or Kerberos login
        /// would let sspi look for a KDC, a DNS lookup outside NoNetwork).
        /// Read from the source, the words split so this test does not find
        /// itself.
        #[test]
        fn rdp_uses_no_opt_in_security_modes() {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
            let mut read = Vec::new();
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name.starts_with("rdp") && name.ends_with(".rs") {
                    read.push((name, std::fs::read_to_string(&path).unwrap()));
                }
            }
            assert!(read.len() >= 5, "{:?}", read.iter().map(|(n, _)| n).collect::<Vec<_>>());
            let forbidden = [
                ["with_rc4", "_encryption"].concat(),
                ["with_entra", "_auth"].concat(),
                ["with_rdstls", "_redirection"].concat(),
                ["with_restricted", "_admin"].concat(),
                ["with_remote", "_guard"].concat(),
                ["enable_standard_rdp_security", ": true"].concat(),
                ["CredsspAuth::", "Negotiate"].concat(),
                ["CredsspAuth::", "Kerberos"].concat(),
                ["DangerouslyAccept", "InvalidCertificate"].concat(),
                ["upgrade_with_certificate", "_validation"].concat(),
                ["KeyLogFile", "::new"].concat(),
            ];
            for (name, text) in &read {
                for word in &forbidden {
                    assert!(!text.contains(word.as_str()), "{name} uses {word}");
                }
            }
            let ntlm = ["CredsspAuth::", "Ntlm"].concat();
            assert!(read.iter().any(|(_, text)| text.contains(&ntlm)), "the login names NTLM");
        }

        /// D-003 (review): "Save to…" saves the offer the window showed: a
        /// server that offers another list while the folder dialog is open
        /// does not get it fetched instead; that newer offer stays.
        #[test]
        fn save_to_saves_the_offer_shown() {
            let mut offered = Some(Offer { files: Vec::new(), data_id: None, id: 2 });
            assert!(take_offer(&mut offered, 1).is_err(), "another offer than the one shown");
            assert!(offered.as_ref().is_some_and(|o| o.id == 2), "the newer one stays offered");
            assert_eq!(take_offer(&mut offered, 2).map(|o| o.id).ok(), Some(2));
            assert!(offered.is_none() && take_offer(&mut offered, 2).is_err());
        }

        /// D-013: what the server sends that cannot be read ends the session
        /// as `Failed`, which the tab does not try again by itself; a link
        /// that breaks is still `Lost`, which it does.
        #[test]
        fn what_cannot_be_read_is_not_a_lost_link() {
            use connector::ConnectorErrorExt as _;
            assert_eq!(unreadable("bad bitmap").kind, EndKind::Failed);
            let framing = std::io::Error::other(ironrdp_pdu::find_size(&[0x00, 0x01, 0x00, 0x00]).unwrap_err());
            assert_eq!(read_error(framing).kind, EndKind::Failed, "a frame that is not RDP");
            assert_eq!(read_error(std::io::Error::from(std::io::ErrorKind::ConnectionReset)).kind, EndKind::Lost);
            assert_eq!(read_error(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "not enough bytes")).kind, EndKind::Lost);
            assert_eq!(sequence_error(connector::ConnectorError::reason("x", "unexpected PDU")).kind, EndKind::Failed);
            assert_eq!(sequence_error(connector::ConnectorError::general("x")).kind, EndKind::Failed);
            let io = connector::ConnectorError::custom("read frame by hint", std::io::Error::from(std::io::ErrorKind::ConnectionReset));
            assert_eq!(sequence_error(io).kind, EndKind::Lost);
        }

        /// D-010: Windows took the password (NLA) but could not log the user
        /// on, and sent its logon error before the desktop: IronRDP reports
        /// only the message it did not expect. That reads as Windows' refusal.
        #[test]
        fn a_logon_windows_refuses_after_nla_reads_plainly() {
            use connector::ConnectorErrorExt as _;
            let e = connector::ConnectorError::reason(
                "ConnectionActivation::CapabilitiesExchange",
                "unexpected Share Control PDU during capabilities exchange: got Data PDU wrapping Save session info PDU (expected Server Demand Active PDU)",
            );
            let ended = login_error(e);
            assert_eq!(ended.kind, EndKind::Failed, "retyping the password would not help");
            assert!(ended.text.starts_with("Windows accepted the password but could not log you on"), "{}", ended.text);
            let other = login_error(connector::ConnectorError::reason("x", "something else"));
            assert!(other.text.starts_with("The connection failed while logging in"), "{}", other.text);
        }

        /// D-005: the connection's first packet goes before TLS and before
        /// the certificate is checked; its cookie (which IronRDP fills with
        /// the user name when none is given) is a neutral one.
        #[test]
        fn the_first_packet_carries_no_user_name() {
            let login = RdpLogin { host: "h".into(), port: 3389, username: "alice".into(), domain: Some("CORP".into()), password: None };
            let c = config(&login, "p", &RdpSettings::default(), Display { width: 800, height: 600, scale: 100 }, &[]).unwrap();
            match &c.request_data {
                Some(ironrdp_pdu::nego::NegoRequestData::Cookie(cookie)) => assert_eq!(cookie.0, "solanum"),
                other => panic!("no neutral cookie: {other:?}"),
            }
        }

        /// A scaled screen's desktop is told its scale, with the device
        /// scale Windows takes; at 100 % nothing is said. Performance sets
        /// the drawing flags.
        #[test]
        fn the_scale_and_the_performance_reach_the_server() {
            use ironrdp_pdu::rdp::client_info::PerformanceFlags as F;
            let login = RdpLogin { host: "h".into(), port: 3389, username: "u".into(), domain: None, password: None };
            let plain = config(&login, "p", &RdpSettings::default(), Display { width: 800, height: 600, scale: 100 }, &[]).unwrap();
            assert_eq!((plain.desktop_scale_factor, plain.device_scale_factor), (0, None));
            let scaled = config(&login, "p", &RdpSettings::default(), Display { width: 1600, height: 1200, scale: 150 }, &[]).unwrap();
            assert_eq!((scaled.desktop_scale_factor, scaled.device_scale_factor), (150, Some(140)));
            assert_eq!((scaled.desktop_size.width, scaled.desktop_size.height), (1600, 1200));
            let fast = config(&login, "p", &RdpSettings { performance: Performance::Speed, ..RdpSettings::default() }, Display { width: 800, height: 600, scale: 100 }, &[]).unwrap();
            assert!(fast.performance_flags.contains(F::DISABLE_WALLPAPER) && !fast.performance_flags.contains(F::ENABLE_FONT_SMOOTHING));
            let best = config(&login, "p", &RdpSettings { performance: Performance::Quality, ..RdpSettings::default() }, Display { width: 800, height: 600, scale: 100 }, &[]).unwrap();
            assert!(best.performance_flags.contains(F::ENABLE_FONT_SMOOTHING) && !best.performance_flags.contains(F::DISABLE_FULLWINDOWDRAG));
            assert_eq!(plain.performance_flags, F::DISABLE_FULLWINDOWDRAG | F::DISABLE_MENUANIMATIONS | F::ENABLE_FONT_SMOOTHING, "balanced: as before");
            let french = config(&login, "p", &RdpSettings { keyboard_layout: 0x040C, ..RdpSettings::default() }, Display { width: 800, height: 600, scale: 100 }, &[]).unwrap();
            assert_eq!((plain.keyboard_layout, french.keyboard_layout), (0, 0x040C), "the server's own, or the one chosen");
        }

        /// Several monitors: the server is told each one's place, the tab's
        /// first and primary at 0, 0, in a desktop that holds them all; a
        /// closed monitor window drops out of the layout.
        #[test]
        fn monitors_reach_the_server_side_by_side() {
            let login = RdpLogin { host: "h".into(), port: 3389, username: "u".into(), domain: None, password: None };
            let tab = Display { width: 1281, height: 720, scale: 100 };
            let alone = config(&login, "p", &RdpSettings::default(), tab, &[]).unwrap();
            assert!(alone.monitor_layout.is_none());
            assert_eq!((alone.desktop_size.width, alone.desktop_size.height), (1281, 720), "one monitor: the tab's size as it was");

            let extra = [ExtraMonitor { size: (1024, 768), shown: true }, ExtraMonitor { size: (800, 600), shown: false }];
            let two = config(&login, "p", &RdpSettings::default(), tab, &extra).unwrap();
            assert_eq!((two.desktop_size.width, two.desktop_size.height), (2304, 768));
            let mons = two.monitor_layout.unwrap().monitors;
            assert_eq!(mons.iter().map(|m| (m.left, m.top, m.right, m.bottom, m.flags.bits())).collect::<Vec<_>>(), vec![(0, 0, 1279, 719, 1), (1280, 0, 2303, 767, 0)]);

            let entries = layout_entries(&monitor_rects((1280, 720), &extra), Some(150)).unwrap();
            assert_eq!(entries.len(), 2, "the closed one is left out");
            assert!(layout_entries(&[Some(Monitor { x: 0, y: 0, width: 1280, height: 720 })], None).is_ok());
            assert_eq!(placed((1500, 900), (1280, 720), &[ExtraMonitor { size: (800, 600), shown: false }]), vec![Some(Monitor { x: 0, y: 0, width: 1500, height: 900 }), None], "the tab alone: the server's own desktop");
        }

        /// After a reactivation the monitors are cut as the layout was
        /// asked, not as the windows want them since: a window that changed
        /// size meanwhile must not get another layout's pixels.
        #[test]
        fn a_reactivation_places_the_monitors_as_they_were_asked() {
            let at = |x, width, height| Some(Monitor { x, y: 0, width, height });
            let tab = Display { width: 833, height: 640, scale: 100 };
            let asked_for = [ExtraMonitor { size: (1024, 768), shown: true }];
            let layout = wanted_layout(tab, &asked_for);
            assert_eq!(layout, vec![at(0, 832, 640), at(832, 1024, 768)], "even widths, side by side");
            assert_eq!(wanted_layout(tab, &[ExtraMonitor { size: (1024, 768), shown: false }]), vec![at(0, 832, 640), None], "the tab alone");

            // The window grew again while the server applied the first one.
            let since = [ExtraMonitor { size: (1200, 900), shown: true }];
            assert_eq!(after_reactivation((1856, 768), Some(layout.clone()), (832, 640), &since), layout, "as asked");
            assert_eq!(after_reactivation((2032, 900), Some(layout), (832, 640), &since), vec![at(0, 832, 640), at(832, 1200, 900)], "the server applied something else: the windows' sizes");
            assert_eq!(after_reactivation((1500, 900), None, (832, 640), &[ExtraMonitor { size: (1024, 768), shown: false }]), vec![at(0, 1500, 900), None], "the tab alone: the server's own desktop");
        }

        #[tokio::test]
        async fn no_password_ends_before_connecting() {
            let ssh = crate::ssh_manager::SshState::new();
            let sent: Arc<StdMutex<Vec<Vec<u8>>>> = Arc::default();
            let s2 = Arc::clone(&sent);
            let (_c, control) = mpsc::unbounded_channel();
            let (_i, input) = mpsc::channel(1);
            let ended = run(Session {
                // A port nothing listens on: reaching it would fail differently.
                login: RdpLogin { host: "127.0.0.1".into(), port: 9, username: "u".into(), domain: Some("D".into()), password: None },
                settings: RdpSettings::default(),
                display: Display { width: 800, height: 600, scale: 100 },
                device: Device::COMPUTER,
                left_out: Vec::new(),
                shown: Shown::default(),
                gate: Arc::default(),
                db: Arc::new(StdMutex::new(None)),
                fp_txs: Arc::clone(&ssh.fp_txs),
                epoch: ssh.epoch(),
                sink: Arc::new(move |m| {
                    s2.lock().unwrap().push(m);
                    true
                }),
                inbox: SessionInbox { control, input },
                prompt_timeout: Duration::from_secs(1),
                clipboard: None,
                jump: None,
                drive: None,
                files_dir: None,
                extra: Vec::new(),
                windows: Vec::new(),
            })
            .await;
            assert_eq!(ended.kind, EndKind::NeedsPassword);
            assert!(ended.text.contains("D\\u"), "{}", ended.text);
            let sent = sent.lock().unwrap();
            assert_eq!(sent.len(), 1, "only the end is sent");
            assert_eq!(u32::from_le_bytes(sent[0][..4].try_into().unwrap()), wire::ENDED);
            assert_eq!(sent[0][wire::HEADER_LEN], EndKind::NeedsPassword as u8);
        }

        /// What a live session sent the window, and how it ended. Pictures
        /// are acknowledged as they come, as the window would; the session
        /// is stopped once a desktop and `pictures` picture messages came.
        async fn live(login: RdpLogin, settings: RdpSettings, db: Db, accept: bool, pictures: usize) -> (Ended, Vec<Vec<u8>>) {
            live_resized(login, settings, db, accept, pictures, None).await
        }

        /// The size of every desktop message sent, in order.
        fn desktops(sent: &[Vec<u8>]) -> Vec<(u16, u16)> {
            sent.iter()
                .filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::DESKTOP)
                .map(|m| (u16::from_le_bytes([m[8], m[9]]), u16::from_le_bytes([m[10], m[11]])))
                .collect()
        }

        /// As `live`, and with `resize`, once the first desktop is drawn the
        /// tab asks for that size; the session is stopped once a desktop of
        /// that size has come and been drawn.
        async fn live_resized(login: RdpLogin, settings: RdpSettings, db: Db, accept: bool, pictures: usize, resize: Option<(u32, u32)>) -> (Ended, Vec<Vec<u8>>) {
            live_driven(login, settings, db, accept, pictures, None, None, None, move |d: Driver| async move {
                let Some((w, h)) = resize else { return };
                let _ = d.control.send(Control::Resize { monitor: 0, width: w, height: h, scale: 100 });
                loop {
                    let (k, sizes) = {
                        let sent = d.sent.lock().unwrap();
                        (kinds_of(&sent), desktops(&sent))
                    };
                    let at = k.iter().rposition(|&x| x == wire::DESKTOP);
                    let resized = sizes.last() == Some(&(w as u16 & !1, h as u16));
                    if resized && at.is_some_and(|i| k[i..].contains(&wire::RECTS)) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
        }

        /// What a live test drives a session with, once its desktop is drawn.
        struct Driver {
            control: mpsc::UnboundedSender<Control>,
            input: mpsc::Sender<Vec<InputEvent>>,
            sent: Arc<StdMutex<Vec<Vec<u8>>>>,
            gate: Arc<Gate>,
            /// Whether the window acknowledges pictures (on at first).
            drawing: Arc<AtomicBool>,
        }

        impl Driver {
            /// The session's log so far, for a failing test's message.
            fn log(&self) -> Vec<String> {
                self.sent
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::LOG)
                    .map(|m| String::from_utf8_lossy(&m[wire::HEADER_LEN + 1..]).to_string())
                    .collect()
            }

            async fn keys(&self, codes: &[(u16, bool)]) {
                let events = codes.iter().map(|&(code, down)| InputEvent::Key { code, down }).collect();
                self.input.send(events).await.unwrap();
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }

        /// A clipboard that records what the session puts in it.
        #[derive(Default)]
        struct Recorder(StdMutex<Vec<LocalContent>>);

        impl LocalClipboard for Recorder {
            fn write(&self, content: LocalContent) -> Result<(), String> {
                self.0.lock().unwrap().push(content);
                Ok(())
            }
        }

        impl Recorder {
            async fn wait_for(&self, wanted: &LocalContent, limit: Duration) -> bool {
                let until = tokio::time::Instant::now() + limit;
                while tokio::time::Instant::now() < until {
                    if self.0.lock().unwrap().contains(wanted) {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                false
            }
        }

        /// A live session: once a desktop and `pictures` picture messages
        /// came, `drive` runs, and the session is stopped when it returns.
        async fn live_driven<F, Fut>(
            login: RdpLogin,
            settings: RdpSettings,
            db: Db,
            accept: bool,
            pictures: usize,
            clipboard: Option<Arc<dyn LocalClipboard>>,
            jump: Option<crate::monitor::NodeAuth>,
            drive: Option<std::path::PathBuf>,
            script: F,
        ) -> (Ended, Vec<Vec<u8>>)
        where
            F: FnOnce(Driver) -> Fut,
            Fut: std::future::Future<Output = ()>,
        {
            live_on(Device::COMPUTER, login, settings, db, accept, pictures, clipboard, jump, drive, script).await
        }

        /// `live_driven`, on this kind of device.
        async fn live_on<F, Fut>(
            device: Device,
            login: RdpLogin,
            settings: RdpSettings,
            db: Db,
            accept: bool,
            pictures: usize,
            clipboard: Option<Arc<dyn LocalClipboard>>,
            jump: Option<crate::monitor::NodeAuth>,
            drive: Option<std::path::PathBuf>,
            script: F,
        ) -> (Ended, Vec<Vec<u8>>)
        where
            F: FnOnce(Driver) -> Fut,
            Fut: std::future::Future<Output = ()>,
        {
            let ssh = crate::ssh_manager::SshState::new();
            let monitors = settings.monitors.clamp(1, MAX_MONITORS);
            let (control_tx, control) = mpsc::unbounded_channel();
            let (input_tx, input) = mpsc::channel(8);
            let sent: Arc<StdMutex<Vec<Vec<u8>>>> = Arc::default();
            let (log, acks) = (Arc::clone(&sent), control_tx.clone());
            let gate = Arc::new(Gate::default());
            let drawing = Arc::new(AtomicBool::new(true));
            let draws = Arc::clone(&drawing);
            let sink: Sink = gate.unless_stalled(Arc::new(move |m: Vec<u8>| {
                if draws.load(Ordering::Relaxed) && u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::RECTS {
                    let _ = acks.send(Control::Ack { monitor: 0, bytes: m.len() as u64 });
                }
                log.lock().unwrap().push(m);
                true
            }));
            let fp_txs = Arc::clone(&ssh.fp_txs);
            let answering = tokio::spawn(async move {
                loop {
                    let waiting = {
                        let mut map = fp_txs.lock().await;
                        let nonce = map.keys().next().cloned();
                        nonce.and_then(|n| map.remove(&n))
                    };
                    if let Some(tx) = waiting {
                        let _ = tx.send(accept);
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            let session = tokio::spawn(run(Session {
                login,
                settings,
                display: Display { width: 1024, height: 768, scale: 100 },
                device,
                left_out: Vec::new(),
                shown: Shown::default(),
                gate: Arc::clone(&gate),
                db,
                fp_txs: Arc::clone(&ssh.fp_txs),
                epoch: ssh.epoch(),
                sink,
                inbox: SessionInbox { control, input },
                prompt_timeout: Duration::from_secs(10),
                files_dir: clipboard.is_some().then(|| std::env::temp_dir().join(format!("solanum-live-files-{:08x}", rand::random::<u32>()))),
                clipboard,
                jump,
                drive,
                extra: vec![ExtraMonitor { size: (1024, 768), shown: true }; usize::from(monitors) - 1],
                windows: vec![None; usize::from(monitors) - 1],
            }));
            // Kept here too: a drive that uses no input must not close the
            // channel (the session takes that as the window going away).
            let driver = Driver { control: control_tx.clone(), input: input_tx.clone(), sent: Arc::clone(&sent), gate, drawing };
            let enough = async move {
                loop {
                    let k = kinds_of(&driver.sent.lock().unwrap());
                    if k.contains(&wire::DESKTOP) && k.iter().filter(|&&x| x == wire::RECTS).count() >= pictures {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                script(driver).await;
            };
            let mut session = session;
            let ended = tokio::select! {
                e = &mut session => e.unwrap(),
                _ = tokio::time::timeout(Duration::from_secs(90), enough) => {
                    let _ = control_tx.send(Control::Stop);
                    tokio::time::timeout(Duration::from_secs(10), session).await.expect("the session stops").unwrap()
                }
            };
            answering.abort();
            drop(input_tx);
            let sent = sent.lock().unwrap().clone();
            (ended, sent)
        }

        fn kinds_of(sent: &[Vec<u8>]) -> Vec<u32> {
            sent.iter().map(|m| u32::from_le_bytes(m[..4].try_into().unwrap())).collect()
        }

        fn new_vault() -> Db {
            let conn = crate::open_vault_memory_db().unwrap();
            crate::create_vault_schema(&conn).unwrap();
            Arc::new(StdMutex::new(Some(conn)))
        }

        /// Says that a test checked nothing, or not all. Not `eprintln!`, which is shown for tests that
        /// fail alone: such a test reads "ok" like any other.
        fn skipped(why: &str) {
            use std::io::Write;
            writeln!(std::io::stderr(), "\nskipped: {why}").unwrap();
        }

        fn xrdp_login(password: &str) -> Option<RdpLogin> {
            let port: u16 = std::env::var("SOLANUM_XRDP_PORT").ok()?.parse().ok()?;
            Some(RdpLogin { host: "127.0.0.1".into(), port, username: "rdptest".into(), domain: None, password: Some(password.into()) })
        }

        /// xrdp (scripts/rdp-test-server): TLS without NLA when the server's
        /// setting allows it, its certificate asked about first and saved,
        /// then the desktop.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_tls_without_nla() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let db = new_vault();
            let (ended, sent) = live(login, RdpSettings { nla: false, ..RdpSettings::default() }, Arc::clone(&db), true, 3).await;
            let k = kinds_of(&sent);
            assert!(k.contains(&wire::PROMPT), "the certificate is asked about: {k:?}");
            assert!(k.contains(&wire::DESKTOP) && k.contains(&wire::RECTS), "{ended:?} {k:?}");
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            let saved: i64 = db.lock().unwrap().as_ref().unwrap().query_row("SELECT COUNT(*) FROM known_hosts WHERE key_type = 'rdp-tls'", [], |r| r.get(0)).unwrap();
            assert_eq!(saved, 1);
        }

        /// The keyboard layout reaches xrdp: told German, it loads the German
        /// X layout, where the server's own (0) gave US (its log says which;
        /// German, so neither US nor a coincidence can pass for it).
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_takes_the_keyboard_layout() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let Ok(container) = std::env::var("SOLANUM_XRDP_CONTAINER") else { return skipped("SOLANUM_XRDP_CONTAINER not set") };
            let chosen = |container: &str| {
                let out = std::process::Command::new("docker")
                    .args(["exec", container, "sh", "-c", "grep -a 'xrdp_load_keyboard_layout: model' /var/log/xrdp.log | tail -n 1"])
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            };
            let (ended, sent) = live(login, RdpSettings { nla: false, keyboard_layout: 0x0407, ..RdpSettings::default() }, new_vault(), true, 3).await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            assert!(kinds_of(&sent).contains(&wire::RECTS));
            let line = chosen(&container);
            assert!(line.contains("layout [de]"), "xrdp loaded: {line}");
        }

        /// With "Require NLA" (the default) xrdp, which has none, is refused
        /// with what to do about it, before any login is sent.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_is_refused_while_nla_is_required() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let (ended, sent) = live(login, RdpSettings::default(), new_vault(), true, 1).await;
            assert_eq!(ended.kind, EndKind::Failed, "{ended:?}");
            assert!(ended.text.contains("does not offer NLA") && ended.text.contains("Require NLA"), "{}", ended.text);
            assert!(!kinds_of(&sent).contains(&wire::PROMPT), "refused before TLS: nothing to ask about");
        }

        fn windows_login(password: Option<String>) -> Option<RdpLogin> {
            let host = std::env::var("SOLANUM_RDP_HOST").ok()?;
            let port = std::env::var("SOLANUM_RDP_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(3389);
            let (username, domain) = split_user(&std::env::var("SOLANUM_RDP_USER").ok()?);
            let password = password.or_else(|| std::env::var("SOLANUM_RDP_PASSWORD").ok())?;
            Some(RdpLogin { host, port, username, domain, password: Some(password) })
        }

        /// A desktop that fits the tab follows it: Windows changes the size
        /// in place (display control); xrdp too, or the session is started
        /// again at the new size.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_follows_the_tab() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let (ended, sent) = live_resized(login, RdpSettings { nla: false, ..RdpSettings::default() }, new_vault(), true, 2, Some((1280, 720))).await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            assert_eq!(desktops(&sent).first(), Some(&(1024, 768)));
            assert_eq!(desktops(&sent).last(), Some(&(1280, 720)), "{:?}", desktops(&sent));
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: needs SOLANUM_RDP_HOST/PORT/USER/PASSWORD (a test Windows server)"]
        async fn live_rdp_windows_follows_the_tab() {
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            let (ended, sent) = live_resized(login, RdpSettings::default(), new_vault(), true, 2, Some((1401, 801))).await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            let sizes = desktops(&sent);
            assert_eq!(sizes.last(), Some(&(1400, 801)), "an even width: {sizes:?}");
            let logs = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::LOG).map(|m| String::from_utf8_lossy(&m[9..]).to_string()).collect::<Vec<_>>();
            assert!(!logs.iter().any(|l| l.contains("connecting again")), "Windows changes the size in place: {logs:?}");
        }

        /// A Windows server (SOLANUM_RDP_*): NLA, the certificate asked about
        /// once, the desktop; a wrong password is said plainly.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: needs SOLANUM_RDP_HOST/PORT/USER/PASSWORD (a test Windows server)"]
        async fn live_rdp_windows_with_nla() {
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            let db = new_vault();
            let (ended, sent) = live(login, RdpSettings::default(), Arc::clone(&db), true, 3).await;
            let k = kinds_of(&sent);
            assert!(k.contains(&wire::PROMPT) && k.contains(&wire::DESKTOP) && k.contains(&wire::RECTS), "{ended:?} {k:?}");
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");

            let (ended, sent) = live(windows_login(None).unwrap(), RdpSettings::default(), Arc::clone(&db), false, 1).await;
            assert!(!kinds_of(&sent).contains(&wire::PROMPT), "the saved certificate is not asked about again");
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");

            let (ended, _) = live(windows_login(Some("not-the-password".into())).unwrap(), RdpSettings::default(), db, false, 1).await;
            assert_eq!(ended.kind, EndKind::AuthFailed, "{ended:?}");
            assert!(ended.text.contains("check the user name and the password"), "{}", ended.text);
        }

        /// The fixture's sshd as a jump host, its key trusted in `db` (as a
        /// session would have saved it) unless `trusted` is false.
        fn xrdp_jump_host(db: &Db, trusted: bool) -> Option<crate::monitor::NodeAuth> {
            let port: u16 = std::env::var("SOLANUM_XRDP_SSH_PORT").ok()?.parse().ok()?;
            let fingerprint = std::env::var("SOLANUM_XRDP_SSH_FINGERPRINT").ok()?;
            if trusted {
                db.lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .execute("INSERT INTO known_hosts (host, port, fingerprint, key_type) VALUES ('127.0.0.1', ?1, ?2, 'ssh-ed25519')", rusqlite::params![port, fingerprint])
                    .unwrap();
            }
            Some(crate::monitor::NodeAuth {
                host: "127.0.0.1".into(),
                port,
                username: "rdptest".into(),
                password: Some("solanum-rdp-test".into()),
                private_key: None,
                passphrase: None,
                proxy_type: "none".into(),
                proxy_host: None,
                proxy_port: None,
                policy: crate::ssh_connect::AlgorithmPolicy::of_hop(false, if trusted { vec!["ssh-ed25519".into()] } else { Vec::new() }),
                jump: None,
            })
        }

        /// Through an SSH jump host (the fixture's sshd, which reaches xrdp
        /// at 127.0.0.1:3389): the desktop comes, and the certificate is
        /// saved under the RDP server's own name. A jump host whose key is
        /// not trusted yet is refused, with what to do, before any login.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_through_a_jump_host() {
            let db = new_vault();
            let Some(hop) = xrdp_jump_host(&db, true) else { return skipped("SOLANUM_XRDP_SSH_* not set") };
            let behind = || RdpLogin { host: "127.0.0.1".into(), port: 3389, username: "rdptest".into(), domain: None, password: Some("solanum-rdp-test".into()) };
            let settings = RdpSettings { nla: false, ..RdpSettings::default() };
            // The jump host's sshd log, to see it get a goodbye (A-018).
            let container = std::env::var("SOLANUM_XRDP_CONTAINER").ok();
            let sshd_log = |container: &str| -> Vec<String> {
                let out = std::process::Command::new("docker").args(["exec", container, "cat", "/var/log/sshd.log"]).output().unwrap();
                String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect()
            };
            let logged_before = container.as_deref().map(|c| sshd_log(c).len());
            let (ended, sent) = live_driven(behind(), settings.clone(), Arc::clone(&db), true, 2, None, Some(hop), None, |_| async {}).await;
            let k = kinds_of(&sent);
            assert!(k.contains(&wire::DESKTOP) && k.contains(&wire::RECTS), "{ended:?} {k:?}");
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            if let (Some(container), Some(before)) = (container.as_deref(), logged_before) {
                let since = || sshd_log(container).split_off(before);
                let goodbye = |l: &String| l.contains("Received disconnect from") && !l.contains("[preauth]");
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while !since().iter().any(goodbye) && std::time::Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                let lines = since();
                assert_eq!(lines.iter().filter(|l| goodbye(l)).count(), 1, "the jump host got one goodbye: {lines:#?}");
                let cut: Vec<_> = lines.iter().filter(|l| l.contains("Connection closed by") || l.contains("Connection reset by") || l.contains("Read error")).collect();
                assert!(cut.is_empty(), "and saw no cut: {cut:#?}");
            } else {
                skipped("the jump host's goodbye, SOLANUM_XRDP_CONTAINER not set");
            }
            let saved: i64 = db.lock().unwrap().as_ref().unwrap().query_row("SELECT COUNT(*) FROM known_hosts WHERE key_type = 'rdp-tls' AND host = '127.0.0.1' AND port = 3389", [], |r| r.get(0)).unwrap();
            assert_eq!(saved, 1);

            let fresh = new_vault();
            let (ended, sent) = live_driven(behind(), settings, Arc::clone(&fresh), true, 1, None, xrdp_jump_host(&fresh, false), None, |_| async {}).await;
            assert_eq!(ended.kind, EndKind::Failed, "{ended:?}");
            assert!(ended.text.contains("Jump host") && ended.text.contains("not among your trusted keys"), "{}", ended.text);
            assert!(!kinds_of(&sent).contains(&wire::PROMPT), "nothing reached the RDP server");
        }

        /// Signs the test user out of Windows (Win+R, `logoff`: keys that are
        /// the same on QWERTY and AZERTY), so the next test logs on afresh.
        /// Run by hand when a server setting changed: Windows reads some only
        /// at logon (sound).
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "by hand: signs the SOLANUM_RDP_* test user out"]
        async fn sign_the_windows_test_user_out() {
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            let (ended, _) = live_driven(login, RdpSettings::default(), new_vault(), true, 3, None, None, None, |d: Driver| async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                d.keys(&[(0xE05B, true), (0x13, true), (0x13, false), (0xE05B, false)]).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                // l o g o f f, Enter
                for key in [0x26, 0x18, 0x22, 0x18, 0x21, 0x21, 0x1C] {
                    d.keys(&[(key, true), (key, false)]).await;
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            })
            .await;
            eprintln!("sign_the_windows_test_user_out: {ended:?}");
        }

        fn nonce() -> String {
            format!("{:08x}", rand::random::<u32>())
        }

        /// Has the xrdp fixture start one of its terminals ("draw", "type").
        async fn start_there(d: &Driver, rec: &Recorder, what: &str) {
            let n = nonce();
            let _ = d.control.send(Control::Clipboard { active: true, content: Some(LocalContent::Text(format!("solanum-{what}:{n}"))) });
            assert!(rec.wait_for(&LocalContent::Text(format!("started:{n}")), Duration::from_secs(20)).await, "the {what} terminal: {:?}", d.log());
        }

        /// The rectangles of these messages, without their pixels.
        fn rects_of(sent: &[Vec<u8>]) -> Vec<Rect> {
            let mut out = Vec::new();
            for m in sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::RECTS) {
                let count = u32::from_le_bytes(m[4..8].try_into().unwrap());
                let mut at = wire::HEADER_LEN;
                for _ in 0..count {
                    let v: Vec<u16> = m[at..at + 8].chunks(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
                    let r = Rect { x: v[0], y: v[1], w: v[2], h: v[3] };
                    at += 8 + r.area() as usize * 4;
                    out.push(r);
                }
                assert_eq!(at, m.len(), "the rectangles are the whole message");
            }
            out
        }

        /// A phone's hidden desktop: nothing more is sent, not even kept (the
        /// fixture's terminal goes on printing); back, the whole desktop comes
        /// at once, in messages of at most the phone's size, and the changes
        /// go on. Twice, the second time as Android says it.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_draws_nothing_while_hidden() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let rec = Arc::new(Recorder::default());
            let recorder = Arc::clone(&rec);
            let settings = RdpSettings { nla: false, ..RdpSettings::default() };
            let (ended, sent) = live_on(Device::PHONE, login, settings, new_vault(), true, 2, Some(rec as Arc<dyn LocalClipboard>), None, None, move |d: Driver| async move {
                start_there(&d, &recorder, "draw").await;
                let count = || d.sent.lock().unwrap().len();
                for by_app in [false, true] {
                    let say = |v| d.control.send(if by_app { Control::AppVisible(v) } else { Control::Visible(v) });
                    let before = count();
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    assert!(count() > before, "the terminal prints");
                    let _ = say(false);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let hidden = count();
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    assert_eq!(kinds_of(&d.sent.lock().unwrap()[hidden..]), Vec::<u32>::new(), "nothing while hidden");
                    let _ = say(true);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let back = rects_of(&d.sent.lock().unwrap()[hidden..]);
                    let rows: u32 = back.iter().filter(|r| r.x == 0 && r.w == 1024).map(|r| u32::from(r.h)).sum();
                    assert!(rows >= 768, "the whole desktop at once: {back:?}");
                    let shown = count();
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    assert!(count() > shown, "the server draws again");
                }
            })
            .await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            let largest = sent.iter().map(Vec::len).max().unwrap();
            assert!(largest <= Device::PHONE.max_message + wire::HEADER_LEN, "{largest}");
        }

        /// A phone's window that stopped taking pictures (a channel message
        /// lost for good): told so after `STALLED_AFTER`, and sent nothing
        /// more.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_gives_up_on_a_stalled_window() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let rec = Arc::new(Recorder::default());
            let recorder = Arc::clone(&rec);
            let settings = RdpSettings { nla: false, ..RdpSettings::default() };
            let (ended, sent) = live_on(Device::PHONE, login, settings, new_vault(), true, 2, Some(rec as Arc<dyn LocalClipboard>), None, None, move |d: Driver| async move {
                start_there(&d, &recorder, "draw").await;
                d.drawing.store(false, Ordering::Relaxed);
                tokio::time::sleep(STALLED_AFTER - Duration::from_secs(2)).await;
                assert!(!d.gate.stalled(), "a slow phone is given time");
                tokio::time::sleep(Duration::from_secs(4)).await;
                assert!(d.gate.stalled());
                let count = d.sent.lock().unwrap().len();
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert_eq!(d.sent.lock().unwrap().len(), count, "nothing more goes there");
            })
            .await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            assert!(!kinds_of(&sent).contains(&wire::ENDED), "a frozen channel is not told the end either");
        }

        /// A phone's other text size, on a server that takes no scale (xrdp
        /// ignores the request): the session goes on with the desktop it has,
        /// the user is told once, the next size is asked for as well, and
        /// another desktop size still starts the desktop again.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_keeps_its_desktop_at_another_text_size() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let rec = Arc::new(Recorder::default());
            let recorder = Arc::clone(&rec);
            let settings = RdpSettings { nla: false, ..RdpSettings::default() };
            fn told(sent: &[Vec<u8>]) -> usize {
                sent.iter().filter(|m| **m == wire::text(wire::NOTICE, wire::LOG_WARN, NO_WORD_ON_SCALE)).count()
            }
            let (ended, sent) = live_on(Device::PHONE, login, settings, new_vault(), true, 2, Some(rec as Arc<dyn LocalClipboard>), None, None, move |d: Driver| async move {
                start_there(&d, &recorder, "draw").await;
                let resize = |width, height, scale| d.control.send(Control::Resize { monitor: 0, width, height, scale }).unwrap();
                let goes_on = |what: &'static str| {
                    let sent = Arc::clone(&d.sent);
                    async move {
                        let before = sent.lock().unwrap().len();
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        let sent = sent.lock().unwrap();
                        assert!(kinds_of(&sent[before..]).contains(&wire::RECTS), "{what}: the desktop is still drawn");
                        assert_eq!(desktops(&sent), [(1024, 768)], "{what}: the same desktop");
                        assert_eq!(told(&sent), 1, "{what}: told once");
                    }
                };
                // The same pixels, in units of another size.
                resize(682, 512, 150);
                let until = tokio::time::Instant::now() + DISPLAY_CONTROL_GRACE + RESIZE_GRACE;
                while told(&d.sent.lock().unwrap()) == 0 {
                    assert!(tokio::time::Instant::now() < until, "nothing was said: {:?}", d.log());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                goes_on("at 150%").await;
                resize(512, 384, 200);
                tokio::time::sleep(RESIZE_GRACE + Duration::from_secs(2)).await;
                goes_on("at 200%").await;
                resize(640, 360, 200);
                let until = tokio::time::Instant::now() + Duration::from_secs(30);
                while desktops(&d.sent.lock().unwrap()).last() != Some(&(1280, 720)) {
                    assert!(tokio::time::Instant::now() < until, "another size is another desktop: {:?}", d.log());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            assert_eq!(desktops(&sent), [(1024, 768), (1280, 720)]);
            let asked: Vec<_> = sent.iter().filter(|m| kinds_of(std::slice::from_ref(*m)) == [wire::LOG]).map(|m| String::from_utf8_lossy(&m[9..]).to_string()).filter(|l| l.starts_with("Asked the server for ")).collect();
            for scale in ["150%", "200%"] {
                assert!(asked.iter().any(|l| l.contains(scale)), "{scale} was asked for: {asked:?}");
            }
        }

        /// Characters typed as such (a phone's keyboard) arrive in a terminal
        /// on the server, with Enter as a key.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_takes_typed_text() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let rec = Arc::new(Recorder::default());
            let recorder = Arc::clone(&rec);
            let settings = RdpSettings { nla: false, ..RdpSettings::default() };
            let (ended, sent) = live_on(Device::PHONE, login, settings, new_vault(), true, 2, Some(rec as Arc<dyn LocalClipboard>), None, None, move |d: Driver| async move {
                start_there(&d, &recorder, "type").await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                // What xrdp's US layout has: it drops the others by itself.
                let line = "Solanum types: a-Z 42 {[\\@#]} aabb";
                d.input.send(vec![InputEvent::Text { text: format!("{line}\n") }]).await.unwrap();
                d.keys(&[(0x1C, true), (0x1C, false)]).await;
                assert!(recorder.wait_for(&LocalContent::Text(format!("typed:{line}")), Duration::from_secs(15)).await, "{:?}", recorder.0.lock().unwrap());
            })
            .await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            let keyboard: Vec<_> = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::KEYBOARD).collect();
            assert_eq!(keyboard, vec![&wire::keyboard(true, 0)], "said once: this server takes characters");
            let k = kinds_of(&sent);
            assert!(k.iter().position(|&k| k == wire::KEYBOARD) < k.iter().position(|&k| k == wire::DESKTOP), "before the desktop: {k:?}");
        }

        /// The clipboard both ways with xrdp: the fixture's desktop answers
        /// text copied here starting `solanum-ping:` by copying `echo:` and
        /// the rest there (its openbox autostart), which lands here. Nothing
        /// is taken while the tab is not in use.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: scripts/rdp-test-server/run-live-tests.sh"]
        async fn live_rdp_xrdp_clipboard_both_ways() {
            let Some(login) = xrdp_login("solanum-rdp-test") else { return skipped("SOLANUM_XRDP_PORT not set") };
            let n = nonce();
            let recorder = Arc::new(Recorder::default());
            let (rec, sent_text) = (Arc::clone(&recorder), format!("solanum-ping:{n}"));
            let echo = LocalContent::Text(format!("echo:{n}"));
            let wanted = echo.clone();
            let settings = RdpSettings { nla: false, ..RdpSettings::default() };
            let (ended, _) = live_driven(login, settings, new_vault(), true, 2, Some(recorder.clone() as Arc<dyn LocalClipboard>), None, None, move |d: Driver| async move {
                // Offered while the tab is in use, which is left at once
                // (before the server can have answered).
                let _ = d.control.send(Control::Clipboard { active: true, content: Some(LocalContent::Text(sent_text)) });
                let _ = d.control.send(Control::Clipboard { active: false, content: None });
                assert!(!rec.wait_for(&wanted, Duration::from_secs(6)).await, "nothing is taken while the tab is not in use");
                let _ = d.control.send(Control::Clipboard { active: true, content: None });
                assert!(rec.wait_for(&wanted, Duration::from_secs(20)).await, "the server's copy arrives once the tab is in use: {:?}", d.log());
            })
            .await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            assert_eq!(recorder.0.lock().unwrap().last(), Some(&echo));
        }

        /// Two monitors with Windows (SOLANUM_RDP_*): the tab's and a window's,
        /// side by side in one desktop; each gets its own part, the window's
        /// at its place; closing the window takes its monitor out.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: needs SOLANUM_RDP_HOST/PORT/USER/PASSWORD (a test Windows server)"]
        async fn live_rdp_windows_two_monitors() {
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            let second: Arc<StdMutex<Vec<Vec<u8>>>> = Arc::default();
            let (log2, watch2) = (Arc::clone(&second), Arc::clone(&second));
            let settings = RdpSettings { monitors: 2, ..RdpSettings::default() };
            let (ended, sent) = live_driven(login, settings, new_vault(), true, 2, None, None, None, move |d: Driver| async move {
                let acks = d.control.clone();
                let sink: Sink = Arc::new(move |m: Vec<u8>| {
                    if u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::RECTS {
                        let _ = acks.send(Control::Ack { monitor: 1, bytes: m.len() as u64 });
                    }
                    log2.lock().unwrap().push(m);
                    true
                });
                let _ = d.control.send(Control::Attach { monitor: 1, sink });
                let until = tokio::time::Instant::now() + Duration::from_secs(20);
                while tokio::time::Instant::now() < until && !kinds_of(&watch2.lock().unwrap()).contains(&wire::RECTS) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                // The window changes size twice in a row: the second layout
                // waits until the server has applied the first.
                let _ = d.control.send(Control::Resize { monitor: 1, width: 800, height: 600, scale: 100 });
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = d.control.send(Control::Resize { monitor: 1, width: 1280, height: 720, scale: 100 });
                let until = tokio::time::Instant::now() + Duration::from_secs(30);
                while tokio::time::Instant::now() < until && !watch2.lock().unwrap().iter().any(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::DESKTOP && m[8..12] == [0x00, 0x05, 0xd0, 0x02]) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                // The window closes: one monitor again.
                let _ = d.control.send(Control::Detach { monitor: 1 });
                let until = tokio::time::Instant::now() + Duration::from_secs(20);
                while tokio::time::Instant::now() < until && !d.log().iter().any(|l| l.contains("(1 monitor)")) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            })
            .await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            let desk = |m: &Vec<u8>| (u16::from_le_bytes([m[8], m[9]]), u16::from_le_bytes([m[10], m[11]]), u16::from_le_bytes([m[14], m[15]]));
            let firsts: Vec<_> = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::DESKTOP).map(desk).collect();
            assert_eq!(firsts.first(), Some(&(1024, 768, 0)), "the tab: its own monitor, not the whole desktop: {firsts:?}");
            let second = second.lock().unwrap();
            let seconds: Vec<_> = second.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::DESKTOP).map(desk).collect();
            assert_eq!(seconds.first(), Some(&(1024, 768, 1024)), "the window: beside the tab, at x 1024");
            assert!(kinds_of(&second).contains(&wire::RECTS), "the window got its part of the picture");
            let resized: Vec<_> = seconds.iter().copied().filter(|&d| d != (1024, 768, 1024)).collect();
            assert_eq!(resized, vec![(800, 600, 1024), (1280, 720, 1024)], "each size in turn, the last one last: {seconds:?}");
            let logs: Vec<String> = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::LOG).map(|m| String::from_utf8_lossy(&m[wire::HEADER_LEN + 1..]).to_string()).collect();
            assert_eq!(logs.iter().filter(|l| l.starts_with("Asked the server for") && l.contains("(2 monitors)")).count(), 2, "one layout per size, the second after the first: {logs:?}");
            assert!(logs.iter().any(|l| l.contains("(1 monitor)")), "closing the window asked for one monitor: {logs:?}");
        }

        /// A shared folder with Windows (SOLANUM_RDP_*): the server takes the
        /// drive once the user is logged on (read-only here).
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: needs SOLANUM_RDP_HOST/PORT/USER/PASSWORD (a test Windows server)"]
        async fn live_rdp_windows_shared_folder() {
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            let dir = std::env::temp_dir().join(format!("solanum-live-share-{:08x}", rand::random::<u32>()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("hello.txt"), b"from Solanum").unwrap();
            let root = crate::rdp_drive::checked_root(dir.to_str().unwrap(), None).unwrap();
            let settings = RdpSettings { drive: dir.to_string_lossy().into_owned(), ..RdpSettings::default() };
            let (ended, sent) = live_driven(login, settings, new_vault(), true, 3, None, None, Some(root), |d: Driver| async move {
                let until = tokio::time::Instant::now() + Duration::from_secs(20);
                while tokio::time::Instant::now() < until && !d.log().iter().any(|l| l.starts_with("Shared folder") || l.contains("refused the shared folder")) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            })
            .await;
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            let logs: Vec<String> = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::LOG).map(|m| String::from_utf8_lossy(&m[wire::HEADER_LEN + 1..]).to_string()).collect();
            let name = crate::rdp_drive::drive_name(&dir);
            assert!(logs.iter().any(|l| l == &format!("Shared folder: \"{name}\" (read-only).")), "{logs:?}");
        }

        /// The shared folder with writing allowed, on Windows (SOLANUM_RDP_*):
        /// in a scratch folder shared for this test, a PowerShell line run
        /// through the Run box (it goes through the clipboard) creates a
        /// file, renames it and deletes another one; the three changes land
        /// here, in that folder. (The read-only filter is tested on its own,
        /// `rdp_drive`; this is IronRDP's Linux backend writing for Windows.)
        /// The drive is found as the shell lists it, and its path, written
        /// there too, must be `\\tsclient\` and the folder's whole name, a
        /// space in it (Windows reads the name as single bytes, as IronRDP
        /// writes it since 0.9.1; its UTF-16 gave `\\tsclient\s`). Then a
        /// second line copies a file of three times
        /// `rdp_drive::MAX_FILESYSTEM_MESSAGE` there into another one: Windows
        /// reads it through the share and writes it back in requests of its
        /// own size, which must stay under that bound (IronRDP's Linux and
        /// macOS backend caps reads only).
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: needs SOLANUM_RDP_HOST/PORT/USER/PASSWORD (a test Windows server)"]
        async fn live_rdp_windows_shared_folder_writable() {
            const WIN: u16 = 0xE05B;
            const CTRL: u16 = 0x1D;
            const R: u16 = 0x13;
            const V: u16 = 0x2F;
            const ENTER: u16 = 0x1C;
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            // A space in the name too: Windows lists the drive under it whole.
            let dir = std::env::temp_dir().join(format!("Solanum share-{:08x}", rand::random::<u32>()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("g.txt"), b"delete me").unwrap();
            let big: Vec<u8> = (0..3 * crate::rdp_drive::MAX_FILESYSTEM_MESSAGE).map(|_| rand::random::<u8>()).collect();
            std::fs::write(dir.join("big.bin"), &big).unwrap();
            let root = crate::rdp_drive::checked_root(dir.to_str().unwrap(), None).unwrap();
            let name = crate::rdp_drive::drive_name(&dir);
            let line = r#"powershell -NoP -C "$d=@((New-Object -Com Shell.Application).NameSpace(17).Items()|?{$_.Path -like '\\tsclient\*'})[0].Path;Set-Content ($d+'\p.txt') $d;Set-Content ($d+'\m.txt') 'from Windows';Rename-Item ($d+'\m.txt') 'r.txt';Remove-Item ($d+'\g.txt')""#.to_string();
            assert!(line.encode_utf16().count() < 259, "the Run box takes 259 characters: {line}");
            let copy = r#"powershell -NoP -C "$d=@((New-Object -Com Shell.Application).NameSpace(17).Items()|?{$_.Path -like '\\tsclient\*'})[0].Path;Copy-Item ($d+'\big.bin') ($d+'\back.bin')""#.to_string();
            assert!(copy.encode_utf16().count() < 259, "the Run box takes 259 characters: {copy}");
            let expected = big.clone();
            let settings = RdpSettings { drive: dir.to_string_lossy().into_owned(), drive_writable: true, ..RdpSettings::default() };
            let recorder = Arc::new(Recorder::default());
            let watched = dir.clone();
            let (ended, sent) = live_driven(login, settings, new_vault(), true, 3, Some(recorder as Arc<dyn LocalClipboard>), None, Some(root), |d: Driver| async move {
                let until = tokio::time::Instant::now() + Duration::from_secs(20);
                while tokio::time::Instant::now() < until && !d.log().iter().any(|l| l.starts_with("Shared folder") || l.contains("refused the shared folder")) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                // Windows maps the drive a moment after it takes it.
                tokio::time::sleep(Duration::from_secs(3)).await;
                let _ = d.control.send(Control::Clipboard { active: true, content: Some(LocalContent::Text(line)) });
                tokio::time::sleep(Duration::from_millis(500)).await;
                d.keys(&[(WIN, true), (R, true), (R, false), (WIN, false)]).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                d.keys(&[(CTRL, true), (V, true), (V, false), (CTRL, false)]).await;
                tokio::time::sleep(Duration::from_millis(600)).await;
                d.keys(&[(ENTER, true), (ENTER, false)]).await;
                let until = tokio::time::Instant::now() + Duration::from_secs(30);
                while tokio::time::Instant::now() < until && (!watched.join("r.txt").exists() || watched.join("g.txt").exists()) {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                // The large copy, once the Run box has closed.
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = d.control.send(Control::Clipboard { active: true, content: Some(LocalContent::Text(copy)) });
                tokio::time::sleep(Duration::from_millis(500)).await;
                d.keys(&[(WIN, true), (R, true), (R, false), (WIN, false)]).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                d.keys(&[(CTRL, true), (V, true), (V, false), (CTRL, false)]).await;
                tokio::time::sleep(Duration::from_millis(600)).await;
                d.keys(&[(ENTER, true), (ENTER, false)]).await;
                // Until the copy is whole (Windows may set its size first).
                let until = tokio::time::Instant::now() + Duration::from_secs(180);
                while tokio::time::Instant::now() < until && !std::fs::read(watched.join("back.bin")).is_ok_and(|b| b == expected) {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            })
            .await;
            let state = (
                std::fs::read_to_string(dir.join("r.txt")).unwrap_or_default(),
                dir.join("m.txt").exists(),
                dir.join("g.txt").exists(),
                std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0),
            );
            let back = std::fs::read(dir.join("back.bin")).unwrap_or_default();
            let seen = std::fs::read_to_string(dir.join("p.txt")).unwrap_or_default().trim().to_string();
            eprintln!("live_rdp_windows_shared_folder_writable: Windows sees the folder as {seen:?}");
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(seen, format!(r"\\tsclient\{name}"), "Windows lists the drive under the folder's whole name");
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            let logs: Vec<String> = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::LOG).map(|m| String::from_utf8_lossy(&m[wire::HEADER_LEN + 1..]).to_string()).collect();
            assert!(logs.iter().any(|l| l == &format!("Shared folder: \"{name}\" (the server may change it).")), "{logs:?}");
            assert!(state.0.contains("from Windows"), "created and renamed there, here: {state:?}");
            assert_eq!((state.1, state.2, state.3), (false, false, 4), "m.txt renamed to r.txt, g.txt deleted, p.txt and back.bin written, big.bin kept, nothing else: {state:?}");
            assert!(back == big, "the copy made through the share is whole: {} of {} bytes", back.len(), big.len());
        }

        /// Sound from Windows (SOLANUM_RDP_*): with no shared folder (the
        /// device redirection channel goes with sound, empty), the server
        /// picks a PCM format and a sound played there reaches the window.
        /// Windows Server's sound scheme is silent: the Run box plays one of
        /// Windows' own wave files through PowerShell (the command goes
        /// through the clipboard).
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: needs SOLANUM_RDP_HOST/PORT/USER/PASSWORD (a test Windows server)"]
        async fn live_rdp_windows_sound() {
            const WIN: u16 = 0xE05B;
            const CTRL: u16 = 0x1D;
            const R: u16 = 0x13;
            const V: u16 = 0x2F;
            const ENTER: u16 = 0x1C;
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            let play = LocalContent::Text("powershell -NoP -C \"(New-Object Media.SoundPlayer (Get-ChildItem $env:windir\\Media\\*.wav)[0].FullName).PlaySync()\"".into());
            let recorder = Arc::new(Recorder::default());
            let (ended, sent) = live_driven(login, RdpSettings::default(), new_vault(), true, 3, Some(recorder as Arc<dyn LocalClipboard>), None, None, |d: Driver| async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let _ = d.control.send(Control::Clipboard { active: true, content: Some(play) });
                tokio::time::sleep(Duration::from_millis(500)).await;
                d.keys(&[(WIN, true), (R, true), (R, false), (WIN, false)]).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                d.keys(&[(CTRL, true), (V, true), (V, false), (CTRL, false)]).await;
                tokio::time::sleep(Duration::from_millis(600)).await;
                d.keys(&[(ENTER, true), (ENTER, false)]).await;
                let until = tokio::time::Instant::now() + Duration::from_secs(20);
                while tokio::time::Instant::now() < until && !kinds_of(&d.sent.lock().unwrap()).contains(&wire::AUDIO) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            let logs: Vec<String> = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::LOG).map(|m| String::from_utf8_lossy(&m[wire::HEADER_LEN + 1..]).to_string()).collect();
            if !logs.iter().any(|l| l.starts_with("Sound: ")) {
                // Windows Server sends sound only with its audio service
                // running and the policy allowing it (neither by default).
                return skipped(&format!("the server did not start sound (Windows Server needs its \"Windows Audio\" service running and the policy \"Allow audio and video playback redirection\", fDisableCam 0). The session's log: {logs:#?}"));
            }
            let blocks = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::AUDIO).count();
            assert!(blocks > 0, "the sound played there reached the window: {logs:?}");
        }

        /// Files both ways with Windows (SOLANUM_RDP_*): a file copied here is
        /// pasted on the server's desktop (Explorer pulls it from Solanum),
        /// copied there again, and lands here with the same bytes.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: needs SOLANUM_RDP_HOST/PORT/USER/PASSWORD (a test Windows server)"]
        async fn live_rdp_windows_files_both_ways() {
            const WIN: u16 = 0xE05B;
            const D: u16 = 0x20;
            const CTRL: u16 = 0x1D;
            const V: u16 = 0x2F;
            const C: u16 = 0x2E;
            const DELETE: u16 = 0xE053;
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            let n = nonce();
            let dir = std::env::temp_dir().join(format!("solanum-live-copy-{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            let name = format!("solanum-clip-{n}.txt");
            let body = format!("files from Solanum {n}\n").repeat(5000).into_bytes();
            std::fs::write(dir.join(&name), &body).unwrap();
            let recorder = Arc::new(Recorder::default());
            let (rec, file, wanted) = (Arc::clone(&recorder), dir.join(&name), body.clone());
            let name2 = name.clone();
            let landed = move |rec: &Recorder| -> Option<std::path::PathBuf> {
                rec.0.lock().unwrap().iter().find_map(|c| match c {
                    LocalContent::Files(paths) => paths.iter().find(|p| p.file_name().is_some_and(|f| f.to_string_lossy() == name2)).cloned(),
                    _ => None,
                })
            };
            let check = landed.clone();
            let (ended, sent) = live_driven(login, RdpSettings::default(), new_vault(), true, 3, Some(recorder.clone() as Arc<dyn LocalClipboard>), None, None, move |d: Driver| async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let _ = d.control.send(Control::Clipboard { active: true, content: Some(LocalContent::Files(vec![file])) });
                tokio::time::sleep(Duration::from_millis(800)).await;
                d.keys(&[(WIN, true), (D, true), (D, false), (WIN, false)]).await;
                tokio::time::sleep(Duration::from_millis(1500)).await;
                // An empty spot of the desktop takes the keyboard.
                let click = vec![
                    InputEvent::Move { x: 700, y: 400 },
                    InputEvent::Button { button: 0, down: true },
                    InputEvent::Button { button: 0, down: false },
                ];
                d.input.send(click).await.unwrap();
                tokio::time::sleep(Duration::from_millis(600)).await;
                d.keys(&[(CTRL, true), (V, true), (V, false), (CTRL, false)]).await;
                tokio::time::sleep(Duration::from_secs(4)).await;
                d.keys(&[(CTRL, true), (C, true), (C, false), (CTRL, false)]).await;
                let until = tokio::time::Instant::now() + Duration::from_secs(30);
                while tokio::time::Instant::now() < until && landed(&rec).is_none() {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                // Read before the session ends (its folder goes with it).
                let got = landed(&rec).and_then(|p| std::fs::read(p).ok());
                assert_eq!(got.as_deref().map(<[u8]>::len), Some(wanted.len()), "the file came back: {:?}", d.log());
                assert!(got.as_deref() == Some(&wanted[..]), "with the same bytes");
                // The pasted copy goes to the server's recycle bin.
                d.keys(&[(DELETE, true), (DELETE, false)]).await;
                tokio::time::sleep(Duration::from_millis(800)).await;
            })
            .await;
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            assert!(check(&recorder).is_some());
            let notices: Vec<String> = sent.iter().filter(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::NOTICE).map(|m| String::from_utf8_lossy(&m[wire::HEADER_LEN + 1..]).to_string()).collect();
            assert!(notices.iter().any(|t| t.contains("ready to paste")), "{notices:?}");
        }

        /// The clipboard both ways with Windows (SOLANUM_RDP_*): text offered
        /// here is pasted into the Run box, selected and copied there, and
        /// comes back.
        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "live: needs SOLANUM_RDP_HOST/PORT/USER/PASSWORD (a test Windows server)"]
        async fn live_rdp_windows_clipboard_both_ways() {
            const WIN: u16 = 0xE05B;
            const CTRL: u16 = 0x1D;
            const R: u16 = 0x13;
            const V: u16 = 0x2F;
            const SHIFT: u16 = 0x2A;
            const HOME: u16 = 0xE047;
            const C: u16 = 0x2E;
            const ESC: u16 = 0x01;
            let Some(login) = windows_login(None) else { return skipped("SOLANUM_RDP_* not set") };
            let text = LocalContent::Text(format!("solanum-clip-{}", nonce()));
            let recorder = Arc::new(Recorder::default());
            let (rec, offered, wanted) = (Arc::clone(&recorder), text.clone(), text.clone());
            let (ended, _) = live_driven(login, RdpSettings::default(), new_vault(), true, 3, Some(recorder.clone() as Arc<dyn LocalClipboard>), None, None, move |d: Driver| async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                // Offered once: an offer lost while the channel starts must
                // still fail the test, so only the keys are tried again.
                let _ = d.control.send(Control::Clipboard { active: true, content: Some(offered) });
                tokio::time::sleep(Duration::from_millis(500)).await;
                // A fresh logon's shell may not take Win+R yet (A-010): the
                // Run-box round trip is tried again until the text comes back,
                // for 30 s. The deadline only stops new rounds; the last one
                // gets its full wait. All of it ends well inside live_driven's
                // 90 s, so the reason for a failure is this assertion's.
                let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
                let mut rounds = 0;
                let back = loop {
                    rounds += 1;
                    d.keys(&[(WIN, true), (R, true), (R, false), (WIN, false)]).await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    // Paste, select back to the start (Ctrl+A selects nothing
                    // in the Run box), copy.
                    d.keys(&[(CTRL, true), (V, true), (V, false), (CTRL, false)]).await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    d.keys(&[(SHIFT, true), (HOME, true), (HOME, false), (SHIFT, false)]).await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    d.keys(&[(CTRL, true), (C, true), (C, false), (CTRL, false)]).await;
                    let back = rec.wait_for(&wanted, Duration::from_secs(5)).await;
                    d.keys(&[(ESC, true), (ESC, false)]).await;
                    if back || tokio::time::Instant::now() >= deadline {
                        break back;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                };
                // A server copy lost once shows only here: as a pass after two rounds.
                eprintln!("the clipboard came back after {rounds} round(s)");
                assert!(back, "the text came back: {:?} {:?}", rec.0.lock().unwrap(), d.log());
            })
            .await;
            assert_eq!(ended.kind, EndKind::Closed, "{ended:?}");
            assert_eq!(recorder.0.lock().unwrap().last(), Some(&text));
        }

        #[tokio::test]
        async fn a_refused_port_is_reported_as_such() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let ssh = crate::ssh_manager::SshState::new();
            let (_c, control) = mpsc::unbounded_channel();
            let (_i, input) = mpsc::channel(1);
            let ended = run(Session {
                login: RdpLogin { host: "127.0.0.1".into(), port, username: "u".into(), domain: None, password: Some("p".into()) },
                settings: RdpSettings::default(),
                display: Display { width: 800, height: 600, scale: 100 },
                device: Device::COMPUTER,
                left_out: Vec::new(),
                shown: Shown::default(),
                gate: Arc::default(),
                db: Arc::new(StdMutex::new(None)),
                fp_txs: Arc::clone(&ssh.fp_txs),
                epoch: ssh.epoch(),
                sink: Arc::new(|_| true),
                inbox: SessionInbox { control, input },
                prompt_timeout: Duration::from_secs(1),
                clipboard: None,
                jump: None,
                drive: None,
                files_dir: None,
                extra: Vec::new(),
                windows: Vec::new(),
            })
            .await;
            assert_eq!(ended.kind, EndKind::Failed);
            assert!(ended.text.contains("refused the connection"), "{}", ended.text);
        }
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// Connects the RDP session `session_id` to the saved server `server_id`. The
/// window gives its size (used when the server has none saved), a password
/// only when none is saved or the saved one was refused (it is not stored),
/// and the channel the session reports on (`wire`). Returns once the session
/// is started; it reports its progress, its picture and its end there.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn rdp_connect(
    state: tauri::State<'_, crate::ssh_manager::SshState>,
    db: tauri::State<'_, crate::DbState>,
    window: tauri::WebviewWindow,
    session_id: String,
    server_id: i64,
    width: u32,
    height: u32,
    scale: u32,
    password: Option<String>,
    keyboard_layout: Option<u32>,
    frames: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
) -> Result<(), String> {
    let device = Device::HERE;
    let epoch = state.epoch();
    if epoch.closing() {
        return Err(crate::ssh_manager::PROFILE_CLOSING_MSG.into());
    }
    let (mut login, settings, jump, name) = {
        let guard = db.conn.lock().map_err(|_| "[STATE] LOCK_FAILED")?;
        let conn = guard.as_ref().ok_or("[STATE] DATABASE_NOT_INITIALIZED")?;
        let name: String = conn.query_row("SELECT COALESCE(name, '') FROM servers WHERE id = ?1", [server_id], |r| r.get(0)).map_err(row_missing)?;
        (login_of_server(conn, server_id)?, settings_of_server(conn, server_id)?, jump_of_server(conn, server_id)?, name)
    };
    let (settings, left_out) = settings.with_layout(keyboard_layout).for_device(&device);
    if let Some(p) = password.filter(|p| !p.is_empty()) {
        login.password = Some(p);
    }
    // A shared folder must be one this computer may share (checked here,
    // at every connect: the profile may come from another computer).
    let drive = if settings.shares_drive() {
        use tauri::Manager as _;
        let data_dir = crate::profiles_dir(window.app_handle()).ok();
        Some(crate::rdp_drive::checked_root(&settings.drive, data_dir.as_deref())?)
    } else {
        None
    };
    // Files copied on the server are fetched into a folder of this
    // session's own (in the app's cache, owner-only).
    #[cfg(not(target_os = "android"))]
    let files_dir = (settings.clipboard && settings.files).then(|| files_dir_of(&window, &session_id)).flatten();
    #[cfg(target_os = "android")]
    let files_dir = None;
    let display = display(&settings, width, height, scale, &device);
    let gate = Arc::new(Gate::default());
    let sink = gate.unless_stalled(Arc::new(move |bytes| frames.send(tauri::ipc::InvokeResponseBody::Raw(bytes)).is_ok()));
    let (db, fp_txs, run_epoch) = (Arc::clone(&db.conn), Arc::clone(&state.fp_txs), epoch.clone());
    let info = SessionInfo { clipboard: settings.clipboard, monitors: settings.monitors.clamp(1, MAX_MONITORS), name, gate: Arc::clone(&gate) };
    let clipboard = settings.clipboard.then(|| Arc::new(AppClipboard(window)) as Arc<dyn crate::rdp_clipboard::LocalClipboard>);
    // The other monitors start at the tab's size, until their windows say.
    let extra = vec![ExtraMonitor { size: monitor_size(display.width, display.height), shown: true }; usize::from(info.monitors) - 1];
    let windows = vec![None; extra.len()];
    state
        .rdp_sessions
        .start(&session_id, info, move |_, inbox| async move {
            let _ = run(Session { login, settings, display, device, left_out, shown: Shown::default(), gate, db, fp_txs, epoch: run_epoch, sink, inbox, prompt_timeout: PROMPT_TIMEOUT, clipboard, jump, drive, files_dir, extra, windows }).await;
        })
        .await;
    // A lock that began meanwhile has stopped the sessions it saw.
    if !epoch.current() {
        state.rdp_sessions.stop(&session_id).await;
        return Err(crate::ssh_manager::PROFILE_CLOSING_MSG.into());
    }
    Ok(())
}

/// What a window that does not show a monitor is told when it calls one of
/// that monitor's commands.
const NOT_THIS_WINDOW: &str = "[RDP] NOT_THIS_WINDOW: this window does not show that monitor.";

/// The calling window's monitor (none given: the tab's), if it shows it.
fn monitor_of_caller(window: &tauri::WebviewWindow, session_id: &str, monitor: Option<u8>) -> Result<u8, String> {
    let monitor = monitor.unwrap_or(0);
    may_drive(window.label(), session_id, monitor).then_some(monitor).ok_or_else(|| NOT_THIS_WINDOW.to_string())
}

/// A monitor's window (none given: the tab) drew `bytes` of the session's
/// pictures.
#[tauri::command]
pub fn rdp_ack(state: tauri::State<'_, crate::ssh_manager::SshState>, window: tauri::WebviewWindow, session_id: String, bytes: u64, monitor: Option<u8>) -> Result<(), String> {
    let monitor = monitor_of_caller(&window, &session_id, monitor)?;
    state.rdp_sessions.ack(&session_id, monitor, bytes);
    Ok(())
}

/// A monitor's window (none given: the tab) changed size (CSS pixels), or
/// moved to a screen of another scale (percent): a desktop that fits the tab
/// follows it.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn rdp_resize(
    state: tauri::State<'_, crate::ssh_manager::SshState>,
    window: tauri::WebviewWindow,
    session_id: String,
    width: u32,
    height: u32,
    scale: u32,
    monitor: Option<u8>,
) -> Result<(), String> {
    let monitor = monitor_of_caller(&window, &session_id, monitor)?;
    state.rdp_sessions.resize(&session_id, monitor, width, height, scale);
    Ok(())
}

/// The window label of monitor `monitor` (1 and on) of a session. The
/// `rdp-monitor-*` labels get their own capability (capabilities/rdp-monitor.json):
/// only these monitors' commands, each of which checks that the caller is
/// that monitor's window (`may_drive`), and full screen.
pub(crate) fn monitor_window_label(session_id: &str, monitor: u8) -> String {
    format!("rdp-monitor-{}-{monitor}", hex::encode(session_id.as_bytes()))
}

/// Whether the window `label` may drive monitor `monitor` of `session_id`:
/// the main window its tabs (monitor 0), a monitor window its own monitor
/// only (D-006: a monitor window's page must not reach another session, nor
/// type into the tab).
pub(crate) fn may_drive(label: &str, session_id: &str, monitor: u8) -> bool {
    if monitor == 0 {
        label == "main"
    } else {
        label == monitor_window_label(session_id, monitor)
    }
}

/// The session and monitor a monitor window shows, from its label.
pub(crate) fn monitor_of_window(label: &str) -> Option<(String, u8)> {
    let (hex_id, n) = label.strip_prefix("rdp-monitor-")?.rsplit_once('-')?;
    let monitor = n.parse::<u8>().ok().filter(|m| (1..MAX_MONITORS).contains(m))?;
    let id = String::from_utf8(hex::decode(hex_id).ok()?).ok()?;
    (monitor_window_label(&id, monitor) == label).then_some((id, monitor))
}

/// Closes the monitor windows of one session, or of every session: their
/// pages have no permission to close themselves (D-006). Closing one takes
/// its monitor out of the session (`run`'s window events).
pub(crate) fn close_monitor_windows(app: &tauri::AppHandle, session_id: Option<&str>) {
    use tauri::Manager as _;
    for (label, window) in app.webview_windows() {
        if monitor_of_window(&label).is_some_and(|(id, _)| session_id.is_none_or(|s| s == id)) {
            let _ = window.destroy();
        }
    }
}

/// Opens the windows of the session's monitors beside the tab that are not
/// open (once connected, and from the tab's toolbar); an open one comes to
/// the front. Each window learns its session and monitor from a script run
/// before the page (the page then shows that monitor only), and attaches.
/// Returns how many opened.
#[tauri::command]
pub async fn rdp_open_monitors(app: tauri::AppHandle, state: tauri::State<'_, crate::ssh_manager::SshState>, session_id: String) -> Result<u8, String> {
    #[cfg(target_os = "android")]
    {
        let _ = (&app, &state, &session_id);
        Err(NOT_ON_ANDROID.into())
    }
    #[cfg(not(target_os = "android"))]
    {
        use tauri::Manager as _;
        let info = state.rdp_sessions.info(&session_id).ok_or("[RDP] NOT_CONNECTED: this session is not connected.")?;
        let mut opened = 0;
        for monitor in 1..info.monitors {
            let label = monitor_window_label(&session_id, monitor);
            if let Some(window) = app.get_webview_window(&label) {
                let _ = window.set_focus();
                continue;
            }
            let init = format!("window.__SOLANUM_RDP_MONITOR__ = {};", serde_json::json!({ "session": session_id, "monitor": monitor }));
            tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::App("index.html".into()))
                .title(format!("{} · monitor {}", crate::open_guard::visible_text(&info.name), monitor + 1))
                .inner_size(1024.0, 768.0)
                .min_inner_size(400.0, 300.0)
                .initialization_script(&init)
                .build()
                .map_err(|e| format!("[RDP] MONITOR_WINDOW: the window of monitor {} could not open ({e}).", monitor + 1))?;
            opened += 1;
        }
        Ok(opened)
    }
}

/// A monitor window (`rdp-monitor-*`) opened: its part of the session's
/// desktop goes to `frames`. Only that monitor's own window may attach.
/// (Closing it detaches it: `run`'s window events, not the page.)
#[tauri::command]
pub async fn rdp_monitor_attach(
    state: tauri::State<'_, crate::ssh_manager::SshState>,
    window: tauri::WebviewWindow,
    session_id: String,
    monitor: u8,
    frames: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
) -> Result<(), String> {
    let monitor = monitor_of_caller(&window, &session_id, Some(monitor))?;
    let sink: Sink = Arc::new(move |bytes| frames.send(tauri::ipc::InvokeResponseBody::Raw(bytes)).is_ok());
    state.rdp_sessions.attach(&session_id, monitor, sink)
}

/// The session's desktop is shown in its tab, or no longer is (another tab, or
/// Solanum in the background): while it is not, nothing is drawn or played, and
/// the server is asked to stop drawing.
#[tauri::command]
pub fn rdp_visible(state: tauri::State<'_, crate::ssh_manager::SshState>, session_id: String, visible: bool) -> Result<(), String> {
    state.rdp_sessions.visible(&session_id, visible)
}

/// Mouse and keyboard input for a session, from the window of its monitor
/// (none given: the tab).
#[tauri::command]
pub fn rdp_input(
    state: tauri::State<'_, crate::ssh_manager::SshState>,
    window: tauri::WebviewWindow,
    session_id: String,
    events: Vec<InputEvent>,
    monitor: Option<u8>,
) -> Result<(), String> {
    monitor_of_caller(&window, &session_id, monitor)?;
    state.rdp_sessions.input(&session_id, events)
}

/// This process's own folder for files copied on RDP servers,
/// `<base>/proc-<random>`, with `proc-<random>.lock` beside it, made first and
/// held locked for the process's life: another Solanum (another profile, its
/// session ids starting over) never empties it, and the start-up sweep removes
/// only the folders of processes that are gone (D-007).
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) struct ProcessRoot {
    pub dir: std::path::PathBuf,
    _lock: std::fs::File,
}

#[cfg_attr(target_os = "android", allow(dead_code))]
impl ProcessRoot {
    pub(crate) fn create(base: &std::path::Path) -> std::io::Result<ProcessRoot> {
        // A few times: a failure is kept for the process's life (`files_dir_of`),
        // and a rename can fail for a moment on Windows (a scanner holding the
        // new file for a moment), so a short pause after a failure. A
        // `.locking` file left by a crash stays; it is empty.
        let mut last = None;
        for attempt in 0..4 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            match Self::create_with(base, &mut || {}) {
                Ok(root) => return Ok(root),
                Err(e) => last = Some(e),
            }
        }
        Err(last.expect("tried at least once"))
    }

    /// `create`, with `between` run after each step (a test sweeps there).
    pub(crate) fn create_with(base: &std::path::Path, between: &mut dyn FnMut()) -> std::io::Result<ProcessRoot> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(base)?;
        let name = format!("proc-{:016x}", rand::random::<u64>());
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        // Made as `.locking`, locked, then renamed: under its final name it
        // was unlocked for a moment, and another Solanum's sweep in that
        // moment removed it (A-016). The sweep ignores the `.locking` name.
        let locking = base.join(format!("{name}.locking"));
        let lock = options.open(&locking)?;
        between();
        // Where the system has no file locks, the sweep cannot tell this
        // process is alive, and leaves the folder alone.
        if let Err(std::fs::TryLockError::WouldBlock) = lock.try_lock() {
            let _ = std::fs::remove_file(&locking);
            return Err(std::io::ErrorKind::AlreadyExists.into());
        }
        between();
        if let Err(e) = std::fs::rename(&locking, base.join(format!("{name}.lock"))) {
            let _ = std::fs::remove_file(&locking);
            return Err(e);
        }
        between();
        let dir = base.join(name);
        builder.recursive(false).create(&dir)?;
        between();
        Ok(ProcessRoot { dir, _lock: lock })
    }
}

/// Removes what processes that are gone left under `base` (a crash, a kill):
/// a `proc-*` folder whose lock can be taken, or that has no lock file (the
/// lock is made first), with its lock; and the session folders (hex names)
/// that builds before the per-process folder made directly there. A folder a
/// live process holds, or whose lock this system cannot tell about, stays;
/// anything else is not Solanum's and stays too.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn sweep_files_roots(base: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(base) else { return };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else { continue };
        let path = entry.path();
        let is_plain_dir = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
        if let Some(root) = name.strip_suffix(".lock").filter(|r| r.starts_with("proc-")) {
            let Ok(lock) = std::fs::OpenOptions::new().read(true).write(true).open(&path) else { continue };
            if lock.try_lock().is_ok() {
                let dir = base.join(root);
                if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
                    let _ = std::fs::remove_dir_all(&dir);
                }
                let _ = std::fs::remove_file(&path);
            }
        } else if is_plain_dir && name.starts_with("proc-") {
            if std::fs::symlink_metadata(base.join(format!("{name}.lock"))).is_err() {
                let _ = std::fs::remove_dir_all(&path);
            }
        } else if is_plain_dir && !name.is_empty() && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// The folder files copied on the server go to for `session_id`:
/// `<app cache>/rdp-files/proc-<random>/<hex of the id>` (`ProcessRoot`).
#[cfg(not(target_os = "android"))]
fn files_dir_of(window: &tauri::WebviewWindow, session_id: &str) -> Option<std::path::PathBuf> {
    use tauri::Manager as _;
    static ROOT: std::sync::OnceLock<Option<ProcessRoot>> = std::sync::OnceLock::new();
    let base = window.app_handle().path().app_cache_dir().ok()?.join("rdp-files");
    let root = ROOT.get_or_init(|| ProcessRoot::create(&base).ok()).as_ref()?;
    Some(root.dir.join(hex::encode(session_id.as_bytes())))
}

/// The one clipboard handle that reads and writes lists of files (the
/// plugin has no such call). Kept for the process's life: on Linux the files
/// put in the clipboard are served by it.
#[cfg(not(target_os = "android"))]
fn file_clipboard() -> Option<&'static StdMutex<arboard::Clipboard>> {
    static CLIPBOARD: std::sync::OnceLock<Option<StdMutex<arboard::Clipboard>>> = std::sync::OnceLock::new();
    CLIPBOARD.get_or_init(|| arboard::Clipboard::new().ok().map(StdMutex::new)).as_ref()
}

/// This device's clipboard for a session: the clipboard plugin (files:
/// `file_clipboard`), written only while Solanum's window has the focus.
struct AppClipboard(tauri::WebviewWindow);

impl crate::rdp_clipboard::LocalClipboard for AppClipboard {
    fn write(&self, content: crate::rdp_clipboard::LocalContent) -> Result<(), String> {
        use crate::rdp_clipboard::LocalContent;
        use tauri::Manager as _;
        use tauri_plugin_clipboard_manager::ClipboardExt;
        if !crate::window_in_use(&self.0) {
            return Err("Solanum's window does not have the focus".into());
        }
        let clipboard = self.0.app_handle().clipboard();
        match content {
            LocalContent::Text(t) => clipboard.write_text(t).map_err(|e| e.to_string()),
            #[cfg(target_os = "android")]
            LocalContent::Image(_) | LocalContent::Files(_) => Err("only text can go there on Android".into()),
            #[cfg(not(target_os = "android"))]
            LocalContent::Image(i) => clipboard.write_image(&tauri::image::Image::new(&i.pixels, i.width, i.height)).map_err(|e| e.to_string()),
            #[cfg(not(target_os = "android"))]
            LocalContent::Files(paths) => {
                let files = file_clipboard().ok_or("the clipboard cannot hold files here")?;
                let mut files = files.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                files.set().file_list(&paths).map_err(|e| e.to_string())
            }
            LocalContent::Empty => Ok(()),
        }
    }
}

/// What this computer's clipboard holds, for a session: files, or else text,
/// or else a picture; anything too large is nothing.
#[cfg(not(target_os = "android"))]
fn read_local_clipboard(window: &tauri::WebviewWindow) -> crate::rdp_clipboard::LocalContent {
    use crate::rdp_clipboard::{LocalContent, Rgba};
    use tauri::Manager as _;
    use tauri_plugin_clipboard_manager::ClipboardExt;
    if let Some(files) = file_clipboard() {
        let listed = files.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get().file_list();
        if let Ok(paths) = listed.map(|p| p.into_iter().filter(|p| p.is_absolute()).collect::<Vec<_>>()) {
            if !paths.is_empty() {
                return LocalContent::Files(paths);
            }
        }
    }
    let clipboard = window.app_handle().clipboard();
    if let Ok(t) = clipboard.read_text() {
        if !t.is_empty() {
            return LocalContent::Text(t).bounded();
        }
    }
    match clipboard.read_image() {
        Ok(i) => LocalContent::Image(Rgba { width: i.width(), height: i.height(), pixels: i.rgba().to_vec() }).bounded(),
        Err(_) => LocalContent::Empty,
    }
}

/// The session's tab became (`active`) or stopped being the one in use in the
/// window: its canvas took or lost the focus, which it also does when the
/// window does. Taking it, the clipboard here is read (only while Solanum's
/// window has the focus: the terminal's rule) and offered to the server if it
/// changed, and a copy made on the server meanwhile comes here. Nothing is
/// read for a server that does not share the clipboard. `turn` orders the
/// window's words (`RdpSessions::clipboard`).
#[tauri::command]
pub async fn rdp_clipboard(state: tauri::State<'_, crate::ssh_manager::SshState>, window: tauri::WebviewWindow, session_id: String, turn: u64, active: bool) -> Result<(), String> {
    if !state.rdp_sessions.shares_clipboard(&session_id) {
        return Ok(());
    }
    let active = active && crate::window_in_use(&window);
    let content = if !active {
        None
    } else {
        // Off the async workers, as the terminal's paste does: the system's
        // clipboard can take a moment to answer.
        #[cfg(not(target_os = "android"))]
        {
            let w = window.clone();
            Some(tokio::task::spawn_blocking(move || read_local_clipboard(&w)).await.map_err(|e| e.to_string())?)
        }
        // Android's clipboard not read is not an empty one: what the server
        // was offered stays.
        #[cfg(target_os = "android")]
        {
            use tauri::Manager as _;
            crate::android::clipboard_text(window.app_handle()).await.ok().flatten().map(crate::rdp_clipboard::LocalContent::Text)
        }
    };
    state.rdp_sessions.clipboard(&session_id, turn, active, content);
    Ok(())
}

/// "Save to…" for files copied on the server that were too many to fetch by
/// themselves: the folder is picked here, in Rust, and checked as a
/// download's folder is; the session then fetches them into it (each name
/// checked, nothing overwritten). False when no folder was picked.
#[tauri::command]
pub async fn rdp_save_files(state: tauri::State<'_, crate::ssh_manager::SshState>, session_id: String, offer: u32) -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        let _ = (&state, &session_id, offer);
        Err(NOT_ON_ANDROID.into())
    }
    #[cfg(not(target_os = "android"))]
    {
        let Some(picked) = rfd::AsyncFileDialog::new().set_title("Save the files copied on the server").pick_folder().await else { return Ok(false) };
        let picked = picked.path().to_path_buf();
        let dir = crate::on_disk(move || {
            // The link the user may have picked is followed here, once; the folder is
            // held from now to the end.
            let dir = crate::inside::real_path(&picked).and_then(|real| crate::inside::reach(&real));
            let dir = dir.map_err(|e| format!("That folder cannot be used ({e})."))?;
            crate::local_path::may_save_in(&dir, &crate::local_path::Rules::here())?;
            Ok(dir)
        });
        state.rdp_sessions.save_files(&session_id, dir.await?, offer)?;
        Ok(true)
    }
}

/// Ends a session as closing the Windows client does: the server keeps it,
/// signed in, until it is signed out there. Its monitor windows close (they
/// may be waiting for a session that ended before).
#[tauri::command]
pub async fn rdp_disconnect(app: tauri::AppHandle, state: tauri::State<'_, crate::ssh_manager::SshState>, session_id: String) -> Result<(), String> {
    state.rdp_sessions.stop(&session_id).await;
    close_monitor_windows(&app, Some(&session_id));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> rusqlite::Connection {
        let conn = crate::open_vault_memory_db().unwrap();
        crate::create_vault_schema(&conn).unwrap();
        conn
    }

    #[test]
    fn settings_need_both_sides_of_the_size_in_range() {
        assert_eq!(RdpSettings::default().problem(), None);
        for (w, h) in [(1920, 0), (0, 1080)] {
            assert!(RdpSettings { width: w, height: h, nla: true, ..RdpSettings::default() }.problem().unwrap().contains("both"), "{w}x{h}");
        }
        for (w, h) in [(199, 600), (800, 8193), (9000, 9000)] {
            assert!(RdpSettings { width: w, height: h, nla: true, ..RdpSettings::default() }.problem().unwrap().contains("200 to 8192"), "{w}x{h}");
        }
        assert_eq!(RdpSettings { width: 200, height: 8192, nla: false, ..RdpSettings::default() }.problem(), None);
    }

    /// A shared folder is saved as a full path of any system (a profile moves
    /// between computers); anything else is refused before it is saved.
    #[test]
    fn a_shared_folder_is_saved_only_as_a_full_path() {
        let with = |drive: &str| RdpSettings { drive: drive.into(), ..RdpSettings::default() }.problem();
        for ok in ["", "/home/alice/share", "C:\\Users\\someone\\Share", "d:/data", "\\\\nas\\share"] {
            assert_eq!(with(ok), None, "{ok}");
        }
        for bad in ["share", "./share", "~/share", "C:share", "/tmp/a\nb", "/tmp/\u{7f}x"] {
            assert!(with(bad).is_some(), "{bad:?}");
        }
        assert!(with(&format!("/{}", "a".repeat(MAX_DRIVE_PATH))).unwrap().contains("not valid"));
        assert!(!RdpSettings::default().shares_drive());
    }

    #[test]
    fn the_desktop_takes_the_tab_unless_a_size_is_saved() {
        let d = |w, h, s| Display { width: w, height: h, scale: s };
        let fit = RdpSettings::default();
        assert_eq!(display(&fit, 1951, 991, 100, &Device::COMPUTER), d(1950, 991, 100), "an even width");
        assert_eq!(display(&fit, 50, 9000, 100, &Device::COMPUTER), d(200, 8192, 100), "within range");
        let fixed = RdpSettings { width: 1280, height: 720, nla: true, ..RdpSettings::default() };
        assert_eq!(display(&fixed, 333, 444, 100, &Device::COMPUTER), d(1280, 720, 100));
        assert_eq!(display(&fixed, 333, 444, 200, &Device::COMPUTER), d(1280, 720, 100), "a saved size is used as it is");
    }

    /// On a scaled screen a desktop that fits the tab is sized in the
    /// screen's pixels and told the scale; not with `hidpi` off, nor below
    /// 100 %, and never beyond 500 %.
    #[test]
    fn a_scaled_screen_gets_a_desktop_in_its_own_pixels() {
        let d = |w, h, s| Display { width: w, height: h, scale: s };
        let fit = RdpSettings::default();
        assert_eq!(display(&fit, 1000, 700, 150, &Device::COMPUTER), d(1500, 1050, 150));
        assert_eq!(display(&fit, 1000, 700, 200, &Device::COMPUTER), d(2000, 1400, 200));
        assert_eq!(display(&fit, 1000, 700, 90, &Device::COMPUTER), d(1000, 700, 100), "a zoomed-out page is not a scaled screen");
        assert_eq!(display(&fit, 1000, 700, 900, &Device::COMPUTER), d(5000, 3500, 500), "Windows' largest scale");
        assert_eq!(display(&fit, 5000, 5000, 200, &Device::COMPUTER), d(8192, 8192, 200), "within range");
        let off = RdpSettings { hidpi: false, ..RdpSettings::default() };
        assert_eq!(display(&off, 1000, 700, 200, &Device::COMPUTER), d(1000, 700, 100));
        assert_eq!((device_scale(100), device_scale(125), device_scale(150), device_scale(175), device_scale(200), device_scale(300)), (100, 100, 140, 140, 180, 180));
    }

    /// A phone's desktop stays within what it can hold, with its shape kept,
    /// whatever the tab, the saved size and the scale say.
    #[test]
    fn a_phones_desktop_is_bounded_and_keeps_its_shape() {
        let phone = Device::PHONE;
        let fit = RdpSettings::default();
        assert_eq!(display(&fit, 2400, 1080, 150, &phone).scale, 150, "the scale is the page's to choose");
        assert_eq!(display(&fit, 1600, 720, 100, &phone), Display { width: 1600, height: 720, scale: 100 }, "within the limits: as asked");
        let sizes = [(8192, 8192), (8192, 200), (200, 8192), (5120, 2880), (3840, 2160), (4096, 2304), (200, 200), (u32::MAX, u32::MAX)];
        for (w, h) in sizes {
            let settings = RdpSettings { width: w, height: h, ..RdpSettings::default() };
            let d = display(&settings, 800, 600, 100, &phone);
            let (dw, dh) = (u32::from(d.width), u32::from(d.height));
            assert!(dw.max(dh) <= phone.max_side && u64::from(dw) * u64::from(dh) <= phone.max_area, "{w} x {h} gave {d:?}");
            assert!(dw >= MIN_SIZE && dh >= MIN_SIZE && dw % 2 == 0, "{w} x {h} gave {d:?}");
            assert!(desktop_fits(1, (d.width, d.height), &phone), "what is asked for is taken: {d:?}");
        }
        let wide = RdpSettings { width: 5120, height: 2880, ..RdpSettings::default() };
        let d = display(&wide, 800, 600, 100, &phone);
        let shape = f64::from(d.width) / f64::from(d.height);
        assert!((shape - 16.0 / 9.0).abs() < 0.01, "{d:?}");
        assert!(!desktop_fits(1, (4096, 4096), &phone), "each side fits, not the whole");
        assert!(!desktop_fits(1, (5000, 200), &phone), "a side too long");
        assert!(desktop_fits(1, (3840, 2160), &phone));
    }

    /// The saved settings a phone has nothing for are left out of the session
    /// and named; a computer keeps every one.
    #[test]
    fn a_phone_leaves_out_what_it_does_not_have() {
        let saved = RdpSettings { drive: "/srv/share".into(), drive_writable: true, monitors: 3, ..RdpSettings::default() };
        assert!(saved.files, "on by default");
        let (here, left_out) = saved.clone().for_device(&Device::COMPUTER);
        assert_eq!((here, left_out), (saved.clone(), vec![]));
        let (here, left_out) = saved.clone().for_device(&Device::PHONE);
        assert_eq!(left_out, vec!["the shared folder", "the other monitors"]);
        assert_eq!(here, RdpSettings { files: false, drive: String::new(), drive_writable: false, monitors: 1, ..saved });
        let (_, left_out) = RdpSettings::default().for_device(&Device::PHONE);
        assert!(left_out.is_empty(), "nothing to say about a server's usual settings: {left_out:?}");
    }

    #[test]
    fn a_domain_comes_apart_from_the_user_only_with_a_backslash() {
        assert_eq!(split_user("CORP\\alice"), ("alice".into(), Some("CORP".into())));
        assert_eq!(split_user(" corp.example \\ bob "), ("bob".into(), Some("corp.example".into())));
        assert_eq!(split_user("alice@corp.example"), ("alice@corp.example".into(), None));
        assert_eq!(split_user("alice"), ("alice".into(), None));
        assert_eq!(split_user("\\alice"), ("\\alice".into(), None));
        assert_eq!(split_user("CORP\\"), ("CORP\\".into(), None));
    }

    #[test]
    fn fingerprints_follow_the_ssh_format_and_thumbprints_windows() {
        // SHA-256 and SHA-1 of "abc".
        assert_eq!(cert_fingerprint(b"abc"), "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0");
        assert_eq!(cert_thumbprint(b"abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D");
    }

    fn rdp_row(conn: &rusqlite::Connection, auth: &str, user: Option<&str>, pass: Option<&str>, cred: Option<i64>) -> i64 {
        conn.execute(
            "INSERT INTO servers (name, host, port, auth_type, username, password, credential_id, connection_type) VALUES ('w', ' win.example ', 3390, ?1, ?2, ?3, ?4, 'rdp')",
            rusqlite::params![auth, user, pass, cred],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    /// The jump host is read from the vault at each connect, with its own
    /// login, as a session to it would log in; one that is gone, or is not an
    /// SSH server, is said plainly.
    #[test]
    fn the_jump_host_comes_from_the_vault() {
        let conn = vault();
        let rdp = rdp_row(&conn, "custom_pass", Some("alice"), Some("pw"), None);
        assert!(jump_of_server(&conn, rdp).unwrap().is_none());
        conn.execute(
            "INSERT INTO servers (id, name, host, port, auth_type, username, password, connection_type, compression) VALUES (40, 'bastion', 'bastion.example', 2222, 'custom_pass', 'ops', 'hop-pw', 'ssh', 1)",
            [],
        )
        .unwrap();
        conn.execute("UPDATE servers SET jump_host_id = 40 WHERE id = ?1", [rdp]).unwrap();
        let hop = jump_of_server(&conn, rdp).unwrap().unwrap();
        assert_eq!((hop.host.as_str(), hop.port, hop.username.as_str(), hop.password.as_deref()), ("bastion.example", 2222, "ops", Some("hop-pw")));
        assert!(hop.jump.is_none());
        assert!(!hop.policy.compress, "it carries TLS, whatever its own setting");
        // Reached through another one, which is not compressed either.
        conn.execute("INSERT INTO servers (id, name, host, port, auth_type, username, password, compression) VALUES (41, 'outer', 'outer.example', 22, 'custom_pass', 'ops', 'pw', 1)", []).unwrap();
        conn.execute("UPDATE servers SET jump_host_id = 41 WHERE id = 40", []).unwrap();
        let hop = jump_of_server(&conn, rdp).unwrap().unwrap();
        assert!(!hop.policy.compress && !hop.jump.expect("the outer one").policy.compress);
        conn.execute("UPDATE servers SET jump_host_id = NULL WHERE id = 40", []).unwrap();

        conn.execute("UPDATE servers SET connection_type = 'serial' WHERE id = 40", []).unwrap();
        assert!(jump_of_server(&conn, rdp).err().unwrap().contains("JUMP_HOST"), "not an SSH server");
        // Only a hand-edited vault can lose a jump host still in use.
        conn.execute_batch("PRAGMA foreign_keys = OFF; DELETE FROM servers WHERE id = 40; PRAGMA foreign_keys = ON;").unwrap();
        assert!(jump_of_server(&conn, rdp).err().unwrap().contains("NO_JUMP_HOST"));
        assert!(jump_of_server(&conn, 1234).err().unwrap().contains("NO_SERVER"));
    }

    #[test]
    fn the_login_comes_from_the_vault_by_the_ssh_rules() {
        let conn = vault();
        let own = rdp_row(&conn, "custom_pass", Some("CORP\\alice"), Some("pw"), None);
        let l = login_of_server(&conn, own).unwrap();
        assert_eq!((l.host.as_str(), l.port, l.username.as_str(), l.domain.as_deref(), l.password.as_deref()), ("win.example", 3390, "alice", Some("CORP"), Some("pw")));

        conn.execute("INSERT INTO credentials (id, name, auth_type, username, password) VALUES (7, 'admin', 'password', 'administrator', 'secret')", []).unwrap();
        let saved = rdp_row(&conn, "vault", Some("ignored"), Some("ignored"), Some(7));
        let l = login_of_server(&conn, saved).unwrap();
        assert_eq!((l.username.as_str(), l.password.as_deref()), ("administrator", Some("secret")));

        let no_pass = rdp_row(&conn, "custom_pass", Some("bob"), Some(""), None);
        assert_eq!(login_of_server(&conn, no_pass).unwrap().password, None, "the window asks for it");

        conn.execute("INSERT INTO ssh_keys (id, name, private_key) VALUES (3, 'k', 'x')", []).unwrap();
        conn.execute("INSERT INTO credentials (id, name, auth_type, username, key_id) VALUES (8, 'key', 'key', 'ops', 3)", []).unwrap();
        let key_login = rdp_row(&conn, "vault", None, None, Some(8));
        assert!(login_of_server(&conn, key_login).err().unwrap().contains("KEY_LOGIN"));
        let custom_key = rdp_row(&conn, "custom_key", Some("ops"), None, None);
        assert!(login_of_server(&conn, custom_key).err().unwrap().contains("KEY_LOGIN"));
        let gone = rdp_row(&conn, "vault", None, None, None);
        assert!(login_of_server(&conn, gone).err().unwrap().contains("NO_LOGIN"));
        let nobody = rdp_row(&conn, "custom_pass", Some("  "), Some("pw"), None);
        assert!(login_of_server(&conn, nobody).err().unwrap().contains("NO_USER"));

        conn.execute("INSERT INTO servers (id, name, host, port, connection_type) VALUES (99, 's', 'h', 22, 'ssh')", []).unwrap();
        assert!(login_of_server(&conn, 99).err().unwrap().contains("NOT_RDP"));
        assert!(login_of_server(&conn, 1234).err().unwrap().contains("NO_SERVER"));
    }

    #[test]
    fn settings_are_read_from_the_vault_and_checked() {
        let conn = vault();
        let id = rdp_row(&conn, "custom_pass", Some("u"), Some("p"), None);
        assert_eq!(settings_of_server(&conn, id).unwrap(), RdpSettings::default());
        conn.execute("UPDATE servers SET rdp_width = 1600, rdp_height = 900, rdp_nla = 0 WHERE id = ?1", [id]).unwrap();
        assert_eq!(settings_of_server(&conn, id).unwrap(), RdpSettings { width: 1600, height: 900, nla: false, ..RdpSettings::default() });
        conn.execute("UPDATE servers SET rdp_width = -5 WHERE id = ?1", [id]).unwrap();
        assert!(settings_of_server(&conn, id).err().unwrap().contains("BAD_SETTINGS"));
        assert!(is_rdp_server(&conn, id) && !is_rdp_server(&conn, 4242));
    }

    /// The keyboard layout (schema 12): the server's own (0) or one of the
    /// list, read from the vault and refused otherwise; the form's list names
    /// the same layouts.
    #[test]
    fn a_keyboard_layout_is_the_servers_own_or_one_of_the_list() {
        assert_eq!(RdpSettings::default().keyboard_layout, 0);
        for ok in KEYBOARD_LAYOUTS {
            assert_eq!(RdpSettings { keyboard_layout: ok, ..RdpSettings::default() }.problem(), None, "{ok:#x}");
        }
        for bad in [1, 0x0C0C, 0x0001_040C, u32::MAX] {
            let p = RdpSettings { keyboard_layout: bad, ..RdpSettings::default() }.problem();
            assert!(p.as_deref().unwrap_or("").contains("keyboard layout"), "{bad:#x}: {p:?}");
        }

        let conn = vault();
        let id = rdp_row(&conn, "custom_pass", Some("u"), Some("p"), None);
        conn.execute("UPDATE servers SET rdp_keyboard_layout = ?1 WHERE id = ?2", rusqlite::params![0x040C, id]).unwrap();
        assert_eq!(settings_of_server(&conn, id).unwrap(), RdpSettings { keyboard_layout: 0x040C, ..RdpSettings::default() });
        for bad in [-1i64, 7, 1 << 40] {
            conn.execute("UPDATE servers SET rdp_keyboard_layout = ?1 WHERE id = ?2", rusqlite::params![bad, id]).unwrap();
            assert!(settings_of_server(&conn, id).err().unwrap().contains("BAD_SETTINGS"), "{bad}");
        }

        let form = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../src/util/rdpSettings.ts")).unwrap();
        let list = &form[form.find("export const KEYBOARD_LAYOUTS").expect("the form's list")..];
        let list = &list[..list.find("];").unwrap()];
        let ids: Vec<u32> = list
            .split("id: 0x")
            .skip(1)
            .map(|rest| u32::from_str_radix(&rest[..rest.find(|c: char| !c.is_ascii_hexdigit()).unwrap()], 16).unwrap())
            .collect();
        assert_eq!(ids, KEYBOARD_LAYOUTS, "the form offers the layouts Rust accepts, in the same order");
    }

    #[test]
    fn rectangles_are_cut_to_the_desktop_and_merged_when_they_cover_most() {
        assert_eq!(Rect::from_inclusive(10, 20, 2000, 30, 1280, 800), Some(Rect { x: 10, y: 20, w: 1270, h: 11 }));
        assert_eq!(Rect::from_inclusive(1300, 0, 1400, 10, 1280, 800), None);
        assert_eq!(Rect::from_inclusive(0, 0, 0, 0, 0, 0), None);

        let mut p = Pending::default();
        p.add(Rect { x: 0, y: 0, w: 10, h: 10 });
        p.add(Rect { x: 2, y: 2, w: 3, h: 3 });
        assert_eq!(p.take(), vec![Rect { x: 0, y: 0, w: 10, h: 10 }], "a contained one adds nothing");
        assert!(p.is_empty());
        p.add(Rect { x: 0, y: 0, w: 10, h: 10 });
        p.add(Rect { x: 500, y: 500, w: 10, h: 10 });
        assert_eq!(p.take().len(), 2, "far apart: sent as they are");
        p.add(Rect { x: 0, y: 0, w: 10, h: 10 });
        p.add(Rect { x: 10, y: 0, w: 10, h: 10 });
        assert_eq!(p.take(), vec![Rect { x: 0, y: 0, w: 20, h: 10 }], "side by side: their box");
        for i in 0..40 {
            p.add(Rect { x: i * 20, y: 0, w: 1, h: 1 });
        }
        assert_eq!(p.take().len(), 1, "many: their box");
    }

    /// A phone's pictures go in messages of a bounded size: cut into rows,
    /// every pixel once, nothing left behind.
    #[test]
    fn a_large_change_is_cut_into_messages_of_a_bounded_size() {
        let (width, height) = (1600u16, 720u16);
        let sets = [
            vec![Rect { x: 0, y: 0, w: width, h: height }],
            vec![Rect { x: 0, y: 0, w: 300, h: 200 }, Rect { x: 1000, y: 500, w: 600, h: 220 }, Rect { x: 700, y: 10, w: 1, h: 700 }],
            vec![Rect { x: 1599, y: 719, w: 1, h: 1 }],
        ];
        for max in [1, 7, 6_408, 100_000, Device::PHONE.max_message, usize::MAX] {
            for set in &sets {
                let mut p = Pending::default();
                for r in set {
                    p.add(*r);
                }
                let mut seen = vec![0u8; usize::from(width) * usize::from(height)];
                let mut messages = 0;
                while !p.is_empty() {
                    let part = p.take_up_to(max);
                    messages += 1;
                    assert!(!part.is_empty() && messages <= 3 * 720, "{max}: each message moves on");
                    let bytes: usize = part.iter().map(|r| 8 + r.area() as usize * 4).sum();
                    let one_row = part.len() == 1 && part[0].h == 1;
                    assert!(bytes <= max || one_row, "{max}: {bytes} bytes in {part:?}");
                    for r in &part {
                        assert!(r.w > 0 && r.h > 0, "{part:?}");
                        for y in r.y..r.y + r.h {
                            for x in r.x..r.x + r.w {
                                seen[usize::from(y) * usize::from(width) + usize::from(x)] += 1;
                            }
                        }
                    }
                }
                let wanted: u64 = set.iter().map(Rect::area).sum();
                assert_eq!(seen.iter().map(|&n| u64::from(n)).sum::<u64>(), wanted, "{max}: every pixel sent");
                assert!(seen.iter().all(|&n| n <= 1), "{max}: none twice");
                if max == usize::MAX {
                    assert_eq!(messages, 1, "a computer sends it at once");
                }
            }
        }
    }

    /// Monitors sit side by side, even-width; a change to the desktop is cut
    /// into each monitor's part, in that monitor's own coordinates.
    #[test]
    fn monitors_lie_side_by_side_and_changes_are_cut_per_monitor() {
        let mons = layout(&[(1281, 720), (1024, 768), (100, 9000)]);
        assert_eq!(mons, vec![
            Monitor { x: 0, y: 0, width: 1280, height: 720 },
            Monitor { x: 1280, y: 0, width: 1024, height: 768 },
            Monitor { x: 2304, y: 0, width: 200, height: 8192 },
        ]);
        assert_eq!(bounds(&mons), (2504, 8192));
        let across = Rect { x: 1200, y: 700, w: 200, h: 100 };
        assert_eq!(across.within(&mons[0]), Some(Rect { x: 1200, y: 700, w: 80, h: 20 }));
        assert_eq!(across.within(&mons[1]), Some(Rect { x: 0, y: 700, w: 120, h: 68 }));
        assert_eq!(across.within(&mons[2]), None);
        assert_eq!(Rect { x: 0, y: 0, w: 5, h: 5 }.within(&mons[1]), None);
        assert_eq!(bounds(&[]), (0, 0));
    }

    /// D-001: the desktop a server answers with is held to what Solanum could
    /// ask for (`MAX_SIZE` a monitor), and a pointer to MS-RDPBCGR's largest.
    #[test]
    fn a_desktop_or_pointer_larger_than_solanum_asks_for_is_refused() {
        assert!(!desktop_fits(1, (65535, 65535), &Device::COMPUTER), "16 GiB");
        assert!(desktop_fits(1, (8192, 8192), &Device::COMPUTER));
        assert!(desktop_fits(1, (1920, 1080), &Device::COMPUTER));
        assert!(!desktop_fits(1, (8193, 600), &Device::COMPUTER));
        assert!(!desktop_fits(1, (800, 8193), &Device::COMPUTER));
        assert!(!desktop_fits(2, (2 * 8192 + 1, 8192), &Device::COMPUTER), "two monitors");
        assert!(desktop_fits(2, (2 * 8192, 8192), &Device::COMPUTER));
        assert!(desktop_fits(usize::from(MAX_MONITORS), (u16::try_from(4 * 8192 - 2).unwrap(), 8192), &Device::COMPUTER));
        assert!(!desktop_fits(1, (0, 600), &Device::COMPUTER) && !desktop_fits(1, (800, 0), &Device::COMPUTER), "a desktop of no size");
        assert!(wire::pointer(384, 384, 0, 0, &vec![0; 384 * 384 * 4]).is_some());
        assert!(wire::pointer(385, 1, 0, 0, &vec![0; 385 * 4]).is_none(), "wider than a large pointer");
        assert!(wire::pointer(1, 385, 0, 0, &vec![0; 385 * 4]).is_none());
    }

    /// D-012: pointer images a server sends faster than the windows should
    /// take them wait, the newest one only, until the budget allows.
    #[test]
    fn pointers_faster_than_the_windows_take_them_wait() {
        let t0 = std::time::Instant::now();
        let big = vec![0u8; 600 << 10];
        let mut pace = PointerPace::default();
        for n in 0..3 {
            assert!(pace.offer(t0, big.clone()).is_some(), "{n}: within the budget");
        }
        assert!(pace.offer(t0, big.clone()).is_none(), "held");
        assert!(pace.holds());
        assert_eq!(pace.offer(t0, vec![1; 16]), Some(vec![1; 16]), "the newest replaces it");
        assert!(!pace.holds());
        assert!(pace.offer(t0, big.clone()).is_none());
        assert_eq!(pace.take(t0 + Duration::from_millis(100)), None);
        assert_eq!(pace.take(t0 + Duration::from_millis(300)).map(|m| m.len()), Some(big.len()));
    }

    #[test]
    fn rectangles_go_out_with_their_pixels_opaque() {
        // A 3x2 image, 4 bytes a pixel, alpha 0.
        let data: Vec<u8> = (0..24).map(|i| if i % 4 == 3 { 0 } else { i as u8 }).collect();
        let m = wire::rects(&data, 12, &[Rect { x: 1, y: 0, w: 2, h: 2 }], (0, 0));
        assert_eq!(&m[..8], &[1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&m[8..16], &[1, 0, 0, 0, 2, 0, 2, 0]);
        assert_eq!(&m[16..], &[4, 5, 6, 255, 8, 9, 10, 255, 16, 17, 18, 255, 20, 21, 22, 255]);
        // The same pixels as the second monitor's (1, 0) sees them.
        let m = wire::rects(&data, 12, &[Rect { x: 0, y: 0, w: 2, h: 2 }], (1, 0));
        assert_eq!(&m[8..16], &[0, 0, 0, 0, 2, 0, 2, 0]);
        assert_eq!(&m[16..], &[4, 5, 6, 255, 8, 9, 10, 255, 16, 17, 18, 255, 20, 21, 22, 255]);
        assert!(wire::pointer(2, 2, 0, 0, &[0; 15]).is_none(), "size and data must agree");
        assert_eq!(wire::pointer(1, 1, 0, 0, &[1, 2, 3, 4]).unwrap().len(), 8 + 8 + 4);
    }

    /// D-006: the main window drives its tabs (monitor 0); a monitor window
    /// only its own monitor of its own session.
    #[test]
    fn a_window_drives_only_its_own_monitor() {
        let own = monitor_window_label("tab-1", 2);
        assert!(may_drive("main", "tab-1", 0));
        assert!(may_drive(&own, "tab-1", 2));
        assert!(!may_drive(&own, "tab-2", 2), "another session's monitor");
        assert!(!may_drive(&monitor_window_label("tab-2", 2), "tab-1", 2), "another session's window");
        assert!(!may_drive(&own, "tab-1", 1), "another monitor of its session");
        assert!(!may_drive(&own, "tab-1", 0), "the tab's monitor");
        assert!(!may_drive("main", "tab-1", 1), "the main window shows no other monitor");
        assert!(!may_drive("rdp-monitor-x", "tab-1", 0));
        assert_eq!(monitor_of_window(&own), Some(("tab-1".into(), 2)));
        for not_one in ["main", "rdp-monitor-", "rdp-monitor-zz-1", &monitor_window_label("tab-1", 0), &monitor_window_label("tab-1", MAX_MONITORS), "rdp-monitor-7461622d31-02"] {
            assert_eq!(monitor_of_window(not_one), None, "{not_one}");
        }
    }

    #[test]
    fn windows_logon_refusals_read_plainly_and_say_whether_to_retype() {
        assert_eq!(logon_status(0xC000_006D).unwrap().0, EndKind::AuthFailed, "STATUS_LOGON_FAILURE");
        assert_eq!(logon_status(0xC000_006A).unwrap().0, EndKind::AuthFailed, "STATUS_WRONG_PASSWORD");
        for (code, words) in [
            (0xC000_0234, "locked out"),
            (0xC000_0072, "disabled"),
            (0xC000_0224, "must be changed"),
            (0xC000_015B, "Remote Desktop Users"),
        ] {
            let (kind, text) = logon_status(code).unwrap();
            assert_eq!(kind, EndKind::Failed, "{code:#x}: typing again cannot help");
            assert!(text.contains(words), "{code:#x}: {text}");
        }
        assert_eq!(logon_status(0xC000_0001), None);
    }

    #[test]
    fn only_set_one_scancodes_pass() {
        for ok in [0x01, 0x1E, 0x7F, 0xE01C, 0xE05B, 0xE07F] {
            assert!(valid_scancode(ok), "{ok:#x}");
        }
        for bad in [0x00, 0x80, 0xFF, 0x1E01, 0xE000, 0xE080, 0xE100, 0xFFFF] {
            assert!(!valid_scancode(bad), "{bad:#x}");
        }
        assert_eq!((wheel_units(-900), wheel_units(120), wheel_units(400)), (-255, 120, 255));
    }

    fn sink_into(log: &Arc<StdMutex<Vec<Vec<u8>>>>) -> Sink {
        let log = Arc::clone(log);
        Arc::new(move |m| {
            log.lock().unwrap().push(m);
            true
        })
    }

    fn kinds(log: &Arc<StdMutex<Vec<Vec<u8>>>>) -> Vec<u32> {
        log.lock().unwrap().iter().map(|m| u32::from_le_bytes(m[..4].try_into().unwrap())).collect()
    }

    fn prompt_of(log: &Arc<StdMutex<Vec<Vec<u8>>>>) -> serde_json::Value {
        let log = log.lock().unwrap();
        let m = log.iter().find(|m| u32::from_le_bytes(m[..4].try_into().unwrap()) == wire::PROMPT).expect("a prompt");
        serde_json::from_slice(&m[wire::HEADER_LEN + 1..]).unwrap()
    }

    /// Answers the next prompt that appears in `fp_txs`.
    fn answer(fp_txs: &FpTxs, accept: bool) -> tokio::task::JoinHandle<()> {
        let fp_txs = Arc::clone(fp_txs);
        tokio::spawn(async move {
            loop {
                // Its own statement: a guard in an `if let` would be held
                // through the block.
                let waiting = {
                    let mut map = fp_txs.lock().await;
                    let nonce = map.keys().next().cloned();
                    nonce.and_then(|n| map.remove(&n))
                };
                if let Some(tx) = waiting {
                    let _ = tx.send(accept);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    }

    /// Trust on first use, as for SSH host keys: a new certificate is asked
    /// about and saved when accepted; then it passes silently; a changed one
    /// is asked about again, marked as a change, with the old one shown, and
    /// refusing it ends the connection.
    #[tokio::test]
    async fn certificates_are_trusted_on_first_use_and_changes_are_flagged() {
        let ssh = crate::ssh_manager::SshState::new();
        let db: Db = Arc::new(StdMutex::new(Some(vault())));
        let log = Arc::new(StdMutex::new(Vec::new()));
        let sink = sink_into(&log);
        let epoch = ssh.epoch();
        let check = CertCheck { host: "win.example", port: 3389, db: &db, fp_txs: &ssh.fp_txs, sink: &sink, epoch: &epoch, timeout: Duration::from_secs(5) };

        let helper = answer(&ssh.fp_txs, true);
        check_certificate(&check, b"cert one", "CN=WIN").await.unwrap();
        helper.await.unwrap();
        let p = prompt_of(&log);
        assert_eq!(p["mismatch"], false);
        assert_eq!(p["fingerprint"], format!("SHA256:{}", cert_fingerprint(b"cert one")));
        assert_eq!(p["thumbprint"], cert_thumbprint(b"cert one"));
        assert_eq!(p["subject"], "CN=WIN");
        let stored: (String, String, i64) = db.lock().unwrap().as_ref().unwrap()
            .query_row("SELECT fingerprint, key_type, port FROM known_hosts WHERE host = 'win.example'", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap();
        assert_eq!(stored, (cert_fingerprint(b"cert one"), KEY_TYPE.to_string(), 3389));

        log.lock().unwrap().clear();
        check_certificate(&check, b"cert one", "CN=WIN").await.unwrap();
        assert!(!kinds(&log).contains(&wire::PROMPT), "a known certificate is not asked about");

        log.lock().unwrap().clear();
        let helper = answer(&ssh.fp_txs, false);
        let refused = check_certificate(&check, b"cert two", "CN=WIN").await.unwrap_err();
        helper.await.unwrap();
        assert_eq!(refused.kind, EndKind::CertificateRefused);
        let p = prompt_of(&log);
        assert_eq!(p["mismatch"], true);
        assert_eq!(p["priorFingerprints"][0], format!("SHA256:{}", cert_fingerprint(b"cert one")));
        assert!(kinds(&log).contains(&wire::PROMPT_DISMISS));

        let helper = answer(&ssh.fp_txs, true);
        check_certificate(&check, b"cert two", "CN=WIN").await.unwrap();
        helper.await.unwrap();
        let count: i64 = db.lock().unwrap().as_ref().unwrap()
            .query_row("SELECT COUNT(*) FROM known_hosts WHERE host = 'win.example' AND port = 3389", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1, "the new certificate replaced the old one");
        assert!(ssh.fp_txs.lock().await.is_empty(), "no prompt is left waiting");
    }

    /// No answer, an unreadable store, or a lock while the prompt waits: the
    /// connection ends and nothing is saved.
    #[tokio::test]
    async fn certificate_checks_fail_closed() {
        let ssh = crate::ssh_manager::SshState::new();
        let log = Arc::new(StdMutex::new(Vec::new()));
        let sink = sink_into(&log);
        let epoch = ssh.epoch();

        let closed: Db = Arc::new(StdMutex::new(None));
        let c = CertCheck { host: "h", port: 3389, db: &closed, fp_txs: &ssh.fp_txs, sink: &sink, epoch: &epoch, timeout: Duration::from_millis(50) };
        assert_eq!(check_certificate(&c, b"x", "").await.unwrap_err().kind, EndKind::Failed);
        assert!(!kinds(&log).contains(&wire::PROMPT), "no store, no prompt");

        let db: Db = Arc::new(StdMutex::new(Some(vault())));
        let c = CertCheck { db: &db, ..c };
        let timed_out = check_certificate(&c, b"x", "").await.unwrap_err();
        assert_eq!(timed_out.kind, EndKind::CertificateRefused);
        assert!(ssh.fp_txs.lock().await.is_empty(), "the timed-out prompt is forgotten");

        let helper = answer(&ssh.fp_txs, true);
        ssh.next_epoch();
        let c = CertCheck { timeout: Duration::from_secs(5), ..c };
        assert_eq!(check_certificate(&c, b"x", "").await.unwrap_err().kind, EndKind::Closed);
        helper.await.unwrap();
        let count: i64 = db.lock().unwrap().as_ref().unwrap().query_row("SELECT COUNT(*) FROM known_hosts", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0, "nothing saved after a lock");
    }

    /// A session starts only once registered; its end forgets it unless a
    /// newer one took the id; stopping waits for it, or aborts it.
    /// D-007: a session stuck where it does not see Stop (a server that takes
    /// the connection and never answers the negotiation) is aborted after
    /// `STOP_TIMEOUT`; its fetched files still go and its windows (the tab, a
    /// monitor window) are still told it ended. A session that panics is
    /// forgotten all the same.
    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn an_aborted_or_panicked_session_still_ends_cleanly() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted_tx, accepted_rx) = oneshot::channel();
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            std::future::pending::<()>().await;
        });
        let files_dir = std::env::temp_dir().join(format!("solanum-aborted-{:016x}", rand::random::<u64>()));
        let tab: Arc<StdMutex<Vec<Vec<u8>>>> = Arc::default();
        let monitor: Arc<StdMutex<Vec<Vec<u8>>>> = Arc::default();
        let ssh = crate::ssh_manager::SshState::new();
        let sessions = Arc::new(RdpSessions::new());
        let (sink, window, dir, fp_txs, epoch) = (sink_into(&tab), sink_into(&monitor), files_dir.clone(), Arc::clone(&ssh.fp_txs), ssh.epoch());
        sessions
            .start("session-1", SessionInfo { monitors: 2, ..SessionInfo::default() }, move |_, inbox| async move {
                let _ = run(Session {
                    login: RdpLogin { host: "127.0.0.1".into(), port, username: "u".into(), domain: None, password: Some("p".into()) },
                    settings: RdpSettings::default(),
                    display: Display { width: 800, height: 600, scale: 100 },
                    device: Device::COMPUTER,
                    left_out: Vec::new(),
                    shown: Shown::default(),
                    gate: Arc::default(),
                    db: Arc::new(StdMutex::new(None)),
                    fp_txs,
                    epoch,
                    sink,
                    inbox,
                    prompt_timeout: Duration::from_secs(1),
                    clipboard: None,
                    jump: None,
                    drive: None,
                    files_dir: Some(dir),
                    extra: vec![ExtraMonitor { size: (800, 600), shown: true }],
                    windows: vec![Some(window)],
                })
                .await;
            })
            .await;
        accepted_rx.await.unwrap();
        // Something fetched for the clipboard meanwhile.
        std::fs::create_dir_all(files_dir.join("1")).unwrap();
        std::fs::write(files_dir.join("1/a.txt"), b"theirs").unwrap();
        sessions.stop_all().await;
        let gone = !files_dir.exists();
        let _ = std::fs::remove_dir_all(&files_dir);
        assert!(gone, "the session's files are removed");
        assert!(kinds(&monitor).contains(&wire::ENDED), "the monitor window is told: {:?}", kinds(&monitor));
        assert!(kinds(&tab).contains(&wire::ENDED), "and the tab");

        sessions.start("session-2", SessionInfo::default(), |_, _inbox| async move { panic!("a bug in a session (expected by this test)") }).await;
        let until = tokio::time::Instant::now() + Duration::from_secs(2);
        while sessions.is_running("session-2") && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!sessions.is_running("session-2"), "a session that panicked is forgotten");
    }

    /// D-007: at start-up, the folders of processes that are gone are
    /// removed (and an older build's session folders); a live process's
    /// folder, its lock held, stays.
    #[test]
    fn files_a_gone_process_left_are_swept() {
        let base = std::env::temp_dir().join(format!("solanum-rdp-files-{:016x}", rand::random::<u64>()));
        let live = ProcessRoot::create(&base).unwrap();
        std::fs::write(live.dir.join("kept"), b"x").unwrap();
        let gone = base.join("proc-00000000000000aa");
        std::fs::create_dir_all(gone.join("73657373696f6e2d31/1")).unwrap();
        std::fs::write(base.join("proc-00000000000000aa.lock"), b"").unwrap();
        let older = base.join("73657373696f6e2d32");
        std::fs::create_dir_all(older.join("1")).unwrap();
        let other = base.join("not-ours.txt");
        std::fs::write(&other, b"x").unwrap();
        sweep_files_roots(&base);
        let state = (live.dir.join("kept").exists(), gone.exists(), base.join("proc-00000000000000aa.lock").exists(), older.exists(), other.exists());
        drop(live);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(state, (true, false, false, false, true), "(live kept, gone removed, its lock removed, older removed, other kept)");
    }

    /// A-016: another Solanum's start-up sweep at any moment of `create`
    /// leaves the new folder and its lock alone (the lock file is made under a
    /// name the sweep ignores, and locked before it takes its own); a
    /// `.locking` file a crash left behind is ignored too.
    #[test]
    fn a_sweep_during_create_leaves_the_new_root_alone() {
        let base = std::env::temp_dir().join(format!("solanum-rdp-files-{:016x}", rand::random::<u64>()));
        let swept = base.clone();
        let root = ProcessRoot::create_with(&base, &mut || sweep_files_roots(&swept)).unwrap();
        sweep_files_roots(&base);
        let name = root.dir.file_name().unwrap().to_string_lossy().into_owned();
        let state = (root.dir.is_dir(), base.join(format!("{name}.lock")).exists(), base.join(format!("{name}.locking")).exists());
        let leftover = base.join("proc-00000000000000bb.locking");
        std::fs::write(&leftover, b"").unwrap();
        sweep_files_roots(&base);
        let leftover_kept = leftover.exists();
        drop(root);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(state, (true, true, false), "(folder kept, lock kept, no .locking left)");
        assert!(leftover_kept, "a .locking file was swept");
    }

    /// D-019: an input batch longer than the window ever sends is refused
    /// before it is queued.
    #[test]
    fn an_input_batch_has_a_bound() {
        let sessions = RdpSessions::new();
        let err = sessions.input("session-9", vec![InputEvent::ReleaseAll; MAX_INPUT_EVENTS + 1]).unwrap_err();
        assert!(err.contains("TOO_MUCH_INPUT"), "{err}");
        assert!(sessions.input("session-9", vec![InputEvent::ReleaseAll; MAX_INPUT_EVENTS]).unwrap_err().contains("NOT_CONNECTED"));
        let text = |n: usize| InputEvent::Text { text: "é".repeat(n) };
        assert!(sessions.input("session-9", vec![text(MAX_TEXT_INPUT / 4), text(MAX_TEXT_INPUT / 4 + 1)]).unwrap_err().contains("TOO_MUCH_INPUT"), "counted together");
        assert!(sessions.input("session-9", vec![text(MAX_TEXT_INPUT / 4); 2]).unwrap_err().contains("NOT_CONNECTED"));
    }

    /// Hidden by its page, or by Android: either is enough, and a page that
    /// says it is shown runs again, whatever Android said last.
    #[test]
    fn a_desktop_is_shown_when_its_page_and_the_app_are() {
        let mut shown = Shown::default();
        assert!(shown.both());
        shown.page(false);
        assert!(!shown.both());
        shown.app = false;
        shown.page(true);
        assert!(shown.both(), "the app's word came late");
        shown.app = false;
        assert!(!shown.both(), "a page put to sleep before it could say so");
        shown.app = true;
        assert!(shown.both());
    }

    /// Nothing goes to a stalled window, and only sound is held back from a
    /// hidden one here (pictures and pointers are the loop's).
    #[test]
    fn a_stalled_window_gets_nothing_and_a_hidden_one_no_sound() {
        let sent: Arc<StdMutex<Vec<u32>>> = Arc::default();
        let log = Arc::clone(&sent);
        let gate = Arc::new(Gate::default());
        let sink = gate.unless_stalled(Arc::new(move |m: Vec<u8>| {
            log.lock().unwrap().push(u32::from_le_bytes(m[..4].try_into().unwrap()));
            true
        }));
        let sound = gate.unless_hidden(Arc::clone(&sink));
        let audio = || wire::audio(2, 48_000, &[0; 8]);
        let line = || wire::text(wire::LOG, wire::LOG_INFO, "Sound: 48000 Hz, stereo.");
        assert!(sound(audio()));
        gate.hidden.store(true, Ordering::Relaxed);
        assert!(sound(audio()) && sound(line()) && sink(audio()));
        assert_eq!(*sent.lock().unwrap(), [wire::AUDIO, wire::LOG, wire::AUDIO], "only the sound channel's blocks are held back");
        gate.hidden.store(false, Ordering::Relaxed);
        assert!(sound(audio()));
        gate.stalled.store(true, Ordering::Relaxed);
        assert!(sound(audio()) && sink(line()), "not an error: the session goes on until its page connects again");
        assert_eq!(sent.lock().unwrap().len(), 4);
    }

    /// Hidden, the windows get nothing and what they missed is kept: the
    /// newest pointer, and that the desktop changed size. A session that
    /// starts hidden (or starts again at another size) hears it at once.
    #[test]
    fn a_hidden_desktop_keeps_what_its_windows_missed() {
        let mut c = Curtain::default();
        assert_eq!(c.turn(true), None, "shown from the start");
        assert_eq!(c.pointer(Some(vec![1])), Some(vec![1]));
        assert!(!c.reactivated());
        assert_eq!(c.turn(false), Some(Turn::Hidden));
        assert_eq!(c.turn(false), None);
        assert_eq!(c.pointer(Some(vec![2])), None);
        assert_eq!(c.pointer(Some(vec![3])), None);
        assert_eq!(c.pointer(None), None, "a pointer that could not be read replaces nothing");
        assert!(c.reactivated(), "the server is told again not to draw");
        assert_eq!(c.turn(true), Some(Turn::Shown { resized: true, pointer: Some(vec![3]) }));
        assert_eq!(c.turn(false), Some(Turn::Hidden));
        assert_eq!(c.turn(true), Some(Turn::Shown { resized: false, pointer: None }), "each once");

        let mut shown = Shown::default();
        shown.page(false);
        assert_eq!(Curtain::default().turn(shown.both()), Some(Turn::Hidden));
    }

    /// Reading the clipboard takes a moment: "in use" that arrives after the
    /// "no longer" that followed it is dropped.
    #[tokio::test]
    async fn an_older_word_about_the_clipboard_is_dropped() {
        let sessions = Arc::new(RdpSessions::new());
        let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
        let info = SessionInfo { clipboard: true, ..SessionInfo::default() };
        sessions
            .start("session-1", info, move |_, inbox| async move {
                let SessionInbox { mut control, input: _input } = inbox;
                while let Some(c) = control.recv().await {
                    let _ = seen_tx.send(format!("{c:?}"));
                    if matches!(c, Control::Stop) {
                        return;
                    }
                }
            })
            .await;
        for (turn, active) in [(1, true), (3, false), (2, true), (4, true)] {
            sessions.clipboard("session-1", turn, active, None);
        }
        sessions.stop("session-1").await;
        let mut seen = Vec::new();
        while let Some(s) = seen_rx.recv().await {
            seen.push(s);
        }
        assert_eq!(seen, ["Clipboard(active: true)", "Clipboard(active: false)", "Clipboard(active: true)", "Stop"]);
    }

    /// What is typed may be a password: no debug output holds it.
    #[test]
    fn typed_text_is_never_printed() {
        let events = vec![InputEvent::Text { text: "hunter2é".into() }, InputEvent::Key { code: 0x1E, down: true }];
        assert_eq!(format!("{events:?}"), "[Text(9 bytes), Key(down: true)]");
    }

    /// The window's and Android's word reach the session; a session that
    /// starts while the app is in the background knows it from the start; a
    /// stalled window is told, whatever it sends.
    #[tokio::test]
    async fn a_session_hears_whether_it_is_shown() {
        let sessions = Arc::new(RdpSessions::new());
        assert!(sessions.visible("session-1", true).unwrap_err().contains("NOT_CONNECTED"));
        sessions.app_visible(false);
        let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
        let gate = Arc::new(Gate::default());
        let info = SessionInfo { gate: Arc::clone(&gate), ..SessionInfo::default() };
        sessions
            .start("session-1", info, move |_, inbox| async move {
                let SessionInbox { mut control, input: _input } = inbox;
                while let Some(c) = control.recv().await {
                    let _ = seen_tx.send(format!("{c:?}"));
                    if matches!(c, Control::Stop) {
                        return;
                    }
                }
            })
            .await;
        assert_eq!(seen_rx.recv().await.unwrap(), "AppVisible(false)", "from the start");
        sessions.app_visible(true);
        assert_eq!(seen_rx.recv().await.unwrap(), "AppVisible(true)");
        sessions.visible("session-1", false).unwrap();
        assert_eq!(seen_rx.recv().await.unwrap(), "Visible(false)");
        gate.stalled.store(true, Ordering::Relaxed);
        for refused in [sessions.visible("session-1", true), sessions.input("session-1", vec![InputEvent::ReleaseAll])] {
            assert!(refused.unwrap_err().contains("WINDOW_STALLED"));
        }
        sessions.stop("session-1").await;
        assert_eq!(seen_rx.recv().await.unwrap(), "Stop");
    }

    /// The layout a phone's shortcuts use is told only to a server whose
    /// saved one is its own, and only one Solanum knows.
    #[test]
    fn a_phones_layout_never_replaces_the_saved_one() {
        let with = |saved, told| RdpSettings { keyboard_layout: saved, ..RdpSettings::default() }.with_layout(told).keyboard_layout;
        assert_eq!(with(0, Some(0x040C)), 0x040C);
        assert_eq!(with(0x0407, Some(0x040C)), 0x0407);
        assert_eq!(with(0, None), 0);
        assert_eq!(with(0, Some(0xDEAD_BEEF)), 0);
    }

    #[tokio::test]
    async fn sessions_are_registered_replaced_and_stopped() {
        let sessions = Arc::new(RdpSessions::new());
        let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
        let s = Arc::clone(&sessions);
        let info = SessionInfo { monitors: 3, name: "desk".into(), ..SessionInfo::default() };
        let first = sessions
            .start("session-1", info, move |_, inbox| async move {
                // Bound whole: an async block would capture only the field it uses.
                let SessionInbox { mut control, input: _input } = inbox;
                let _ = seen_tx.send(format!("registered {}", s.is_running("session-1")));
                while let Some(c) = control.recv().await {
                    let stop = matches!(c, Control::Stop);
                    let _ = seen_tx.send(format!("{c:?}"));
                    if stop {
                        return;
                    }
                }
            })
            .await;
        assert_eq!(seen_rx.recv().await.unwrap(), "registered true", "a session runs only once registered");
        sessions.ack("session-1", 0, 42);
        assert_eq!(seen_rx.recv().await.unwrap(), "Ack(0, 42)");
        // Monitor windows: only those the session has, never the tab's.
        assert_eq!(sessions.info("session-1").map(|i| (i.monitors, i.name)), Some((3, "desk".to_string())));
        assert!(sessions.attach("session-1", 2, Arc::new(|_| true)).is_ok());
        assert_eq!(seen_rx.recv().await.unwrap(), "Attach(2)");
        for no in [0, 3, 200] {
            assert!(sessions.attach("session-1", no, Arc::new(|_| true)).unwrap_err().contains("NO_SUCH_MONITOR"), "{no}");
        }
        assert!(sessions.attach("session-9", 1, Arc::new(|_| true)).unwrap_err().contains("NOT_CONNECTED"));
        sessions.detach("session-1", 0);
        sessions.detach("session-1", 2);
        assert_eq!(seen_rx.recv().await.unwrap(), "Detach(2)", "the tab is never detached");
        sessions.resize("session-1", 1, 800, 600, 100);
        assert_eq!(seen_rx.recv().await.unwrap(), "Resize(1: 800 x 600 at 100)");
        assert!(sessions.input("session-1", vec![InputEvent::ReleaseAll]).is_ok());
        assert!(sessions.input("session-9", vec![]).unwrap_err().contains("NOT_CONNECTED"));

        // A newer session under the same id stops the first one.
        let second = sessions
            .start("session-1", SessionInfo::default(), |_, inbox| async move {
                // Never reads its input, and ignores Stop: aborted.
                let SessionInbox { mut control, input: _input } = inbox;
                let _keep = control.recv().await;
                std::future::pending::<()>().await;
            })
            .await;
        assert_eq!(seen_rx.recv().await.unwrap(), "Stop");
        assert!(second > first);
        sessions.forget("session-1", first);
        assert!(sessions.is_running("session-1"), "an old generation does not forget a newer session");
        for _ in 0..INPUT_QUEUE {
            sessions.input("session-1", vec![]).unwrap();
        }
        assert!(sessions.input("session-1", vec![]).unwrap_err().contains("BUSY"));
        let started = std::time::Instant::now();
        sessions.stop_all().await;
        assert!(started.elapsed() < STOP_TIMEOUT + Duration::from_secs(2));
        assert!(!sessions.is_running("session-1"));
    }
}
