//! Folder listings with limits (A-002). russh-sftp's `read_dir` reads a folder
//! until the server says EOF and keeps everything, re-collecting the whole
//! list each round: a server that never says EOF, or sends one name at a
//! time, would make Solanum hold memory and spin without end. Every listing
//! Solanum makes goes through `list_dir` here instead, on the session's raw
//! side (the vendored crate's `raw()`), and stops at the first limit reached.
//!
//! Walks (a folder deleted or downloaded with what it holds, the mirror's
//! scans) also share one `WalkBudget`: every entry every listing returned
//! counts, so the listings an unfinished walk holds stay bounded too.

use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, StatusCode};
use std::time::{Duration, Instant};

/// Entries one listing for the file pane keeps at most, `.` and `..` aside
/// (the pane renders only the rows on screen; measured on desktop, WebKit
/// +117 MiB at 200,000). Lower on Android, where the app and its WebView
/// share a phone's memory (a 32-bit process on armv7) and the pane has not
/// been measured yet (2b-ii-c: the emulator could not run). Walks, whose
/// listings never reach the window, use `WALK_LISTED` instead.
#[cfg(not(target_os = "android"))]
pub(crate) const MAX_LISTED: usize = 200_000;
#[cfg(target_os = "android")]
pub(crate) const MAX_LISTED: usize = 50_000;
/// READDIR answers one listing reads at most: OpenSSH sends up to 100 names
/// in each, so 200,000 honest entries need 2,000; a server sending one name
/// at a time stops here.
pub(crate) const MAX_ROUNDS: usize = 20_000;
/// What one listing's entries may cost in the JSON the window gets (lower on
/// Android, as `MAX_LISTED`; walks use `WALK_LISTING_BYTES`).
#[cfg(not(target_os = "android"))]
pub(crate) const MAX_LISTING_BYTES: usize = 64 << 20;
#[cfg(target_os = "android")]
pub(crate) const MAX_LISTING_BYTES: usize = 16 << 20;
/// How long one listing may take in all (each answer has its own 10 s).
pub(crate) const LISTING_DEADLINE: Duration = Duration::from_secs(300);
/// A folder path longer than this is refused (every entry's path repeats it).
pub(crate) const MAX_PATH_BYTES: usize = 64 << 10;
/// What an entry costs in the window's JSON beyond its name and path: its
/// keys, flag and numbers at their longest (146 bytes, checked against
/// serde_json in lib.rs's tests), with room.
pub(crate) const ENTRY_OVERHEAD: usize = 160;
/// The longest handle a server may give (SFTP v3: "MUST NOT exceed 256 data
/// bytes"); a longer one would be sent back with every READDIR.
const MAX_HANDLE: usize = 256;
/// What one problem keeps of a server's text (a path, an error message).
pub(crate) const MAX_PROBLEM_CHARS: usize = 512;

/// One folder's listing within a walk (a folder deleted or downloaded with
/// what it holds, a mirror's scan), on every system: it never reaches the
/// window, and the walk's own budget bounds the total.
pub(crate) const WALK_LISTED: usize = 200_000;
pub(crate) const WALK_LISTING_BYTES: usize = 64 << 20;
/// Entries a walk may see in all, every listing's every entry counted
/// (lower on Android, as `MAX_LISTED`).
#[cfg(not(target_os = "android"))]
pub(crate) const MAX_WALK_ENTRIES: usize = 1_000_000;
#[cfg(target_os = "android")]
pub(crate) const MAX_WALK_ENTRIES: usize = 250_000;
/// What a walk's entries may cost in all (names and paths, as above).
#[cfg(not(target_os = "android"))]
pub(crate) const MAX_WALK_BYTES: usize = 256 << 20;
#[cfg(target_os = "android")]
pub(crate) const MAX_WALK_BYTES: usize = 64 << 20;
/// How deep a walk goes below its root. (Less in Windows' unit tests: each folder is
/// reached from the top anew, and there a tree this deep took five minutes.)
pub(crate) const MAX_WALK_DEPTH: usize = if cfg!(all(test, windows)) { 64 } else { 256 };

/// One entry as the server listed it (what russh-sftp's `DirEntry` offers).
pub(crate) struct Entry {
    pub name: String,
    pub attrs: FileAttributes,
}

impl Entry {
    pub(crate) fn file_name(&self) -> String {
        self.name.clone()
    }
    pub(crate) fn file_type(&self) -> russh_sftp::protocol::FileType {
        self.attrs.file_type()
    }
    pub(crate) fn metadata(&self) -> &FileAttributes {
        &self.attrs
    }
}

/// Why a listing stopped before the server's end, with the limit it met
/// (a walk's are not the file pane's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cut {
    Entries(usize),
    Rounds(usize),
    Bytes(usize),
    Time(Duration),
}

/// A count with thousands separators: 200000 → "200,000".
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl Cut {
    pub(crate) fn describe(self) -> String {
        match self {
            Cut::Entries(limit) => format!("it holds more than {} entries", grouped(limit)),
            Cut::Rounds(limit) => format!("the server sent its names in more than {} parts", grouped(limit)),
            Cut::Bytes(limit) => format!("its names take more than {} MiB", limit >> 20),
            Cut::Time(limit) => format!("the server took more than {} minutes to list it", limit.as_secs() / 60),
        }
    }
}

/// At most `max` characters of a server's text, cut on a character boundary
/// with "…" (a problem's path or reason: A-002, the server picks them).
pub(crate) fn short(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_string(),
    }
}

pub(crate) struct Listing {
    /// In the server's order, `.` and `..` included as it sent them.
    pub entries: Vec<Entry>,
    pub cut: Option<Cut>,
}

/// What an entry costs in the window's JSON: its name and its path (the
/// folder, a slash, the name), each as `serde_json` writes it (a control
/// character takes six bytes), and the rest of the entry.
pub(crate) fn json_cost(dir: &str, name: &str) -> usize {
    let escaped = |s: &str| -> usize {
        s.chars()
            .map(|c| match c {
                '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
                c if (c as u32) < 0x20 => 6,
                c => c.len_utf8(),
            })
            .sum()
    };
    escaped(dir).saturating_add(1).saturating_add(escaped(name).saturating_mul(2)).saturating_add(ENTRY_OVERHEAD)
}

/// A walk's shared budget.
pub(crate) struct WalkBudget {
    entries: usize,
    bytes: usize,
}

impl Default for WalkBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl WalkBudget {
    pub(crate) fn new() -> Self {
        WalkBudget { entries: MAX_WALK_ENTRIES, bytes: MAX_WALK_BYTES }
    }
    #[cfg(test)]
    pub(crate) fn with(entries: usize, bytes: usize) -> Self {
        WalkBudget { entries, bytes }
    }
    fn take(&mut self, cost: usize) -> bool {
        if self.entries == 0 || self.bytes < cost {
            return false;
        }
        self.entries -= 1;
        self.bytes -= cost;
        true
    }
}

/// Why a walk stopped.
pub(crate) fn walk_too_large(root: &str) -> String {
    format!(
        "{} holds more than Solanum lists in one go ({} entries, {} MiB of names, {} levels deep)",
        short(root, MAX_PROBLEM_CHARS),
        grouped(MAX_WALK_ENTRIES),
        MAX_WALK_BYTES >> 20,
        MAX_WALK_DEPTH
    )
}

#[derive(Debug)]
pub(crate) enum ListError {
    /// The server's own refusal or a failed request.
    Sftp(SftpError),
    /// The folder's path is longer than `MAX_PATH_BYTES`.
    PathTooLong,
    /// The server's handle for the folder is longer than SFTP allows.
    HandleTooLong,
    /// The walk's budget ran out during this listing.
    WalkTooLarge,
    /// The caller stopped it (a download's Cancel).
    Stopped,
}

/// Lists `dir`, stopping at the first limit reached. The handle is always
/// closed. With a walk budget, every entry also draws from it.
pub(crate) async fn list_dir(sftp: &SftpSession, dir: &str, walk: Option<&mut WalkBudget>) -> Result<Listing, ListError> {
    let limits = Limits::for_listing(walk.is_some());
    list_dir_within(sftp, dir, walk, limits, &|| false).await
}

/// `list_dir` that also ends, closing its handle, once `stopped` says so
/// (checked between the server's answers).
pub(crate) async fn list_dir_unless(
    sftp: &SftpSession,
    dir: &str,
    walk: Option<&mut WalkBudget>,
    stopped: &(dyn Fn() -> bool + Sync),
) -> Result<Listing, ListError> {
    let limits = Limits::for_listing(walk.is_some());
    list_dir_within(sftp, dir, walk, limits, stopped).await
}

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub entries: usize,
    pub rounds: usize,
    pub bytes: usize,
    pub deadline: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { entries: MAX_LISTED, rounds: MAX_ROUNDS, bytes: MAX_LISTING_BYTES, deadline: LISTING_DEADLINE }
    }
}

impl Limits {
    /// A listing within a walk (see `WALK_LISTED`).
    pub(crate) fn walk() -> Self {
        Limits { entries: WALK_LISTED, bytes: WALK_LISTING_BYTES, ..Limits::default() }
    }

    fn for_listing(walk: bool) -> Self {
        if walk { Limits::walk() } else { Limits::default() }
    }
}

pub(crate) async fn list_dir_within(
    sftp: &SftpSession,
    dir: &str,
    mut walk: Option<&mut WalkBudget>,
    limits: Limits,
    stopped: &(dyn Fn() -> bool + Sync),
) -> Result<Listing, ListError> {
    if dir.len() > MAX_PATH_BYTES {
        return Err(ListError::PathTooLong);
    }
    let raw = sftp.raw();
    let handle = raw.opendir(dir).await.map_err(ListError::Sftp)?.handle;
    let deadline = Instant::now() + limits.deadline;
    let mut entries = Vec::new();
    let (mut rounds, mut bytes, mut named) = (0usize, 0usize, 0usize);
    let (mut seen_dot, mut seen_dotdot) = (false, false);
    let mut cut = None;
    let mut failed = if handle.len() > MAX_HANDLE { Some(ListError::HandleTooLong) } else { None };
    'reading: while failed.is_none() {
        if stopped() {
            failed = Some(ListError::Stopped);
            break;
        }
        if rounds >= limits.rounds {
            cut = Some(Cut::Rounds(limits.rounds));
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let answer = match tokio::time::timeout(left, raw.readdir(handle.as_str())).await {
            Ok(answer) => answer,
            Err(_) => {
                cut = Some(Cut::Time(limits.deadline));
                break;
            }
        };
        rounds += 1;
        match answer {
            Ok(name) => {
                for file in name.files {
                    let cost = json_cost(dir, &file.filename);
                    if let Some(walk) = walk.as_deref_mut() {
                        if !walk.take(cost) {
                            failed = Some(ListError::WalkTooLarge);
                            break 'reading;
                        }
                    }
                    // The first `.` and the first `..` count against the walk
                    // and the bytes, not against the entries kept ("more than
                    // N entries" is then true of the folder itself); a repeat
                    // counts like any name, so a listing still holds at most
                    // `limits.entries` + 2.
                    let exempt = match file.filename.as_str() {
                        "." => !std::mem::replace(&mut seen_dot, true),
                        ".." => !std::mem::replace(&mut seen_dotdot, true),
                        _ => false,
                    };
                    if !exempt && named >= limits.entries {
                        cut = Some(Cut::Entries(limits.entries));
                        break 'reading;
                    }
                    if !exempt {
                        named += 1;
                    }
                    if bytes.saturating_add(cost) > limits.bytes {
                        cut = Some(Cut::Bytes(limits.bytes));
                        break 'reading;
                    }
                    bytes += cost;
                    entries.push(Entry { name: file.filename, attrs: file.attrs });
                }
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => break,
            Err(e) => {
                failed = Some(ListError::Sftp(e));
                break;
            }
        }
    }
    // Bounded: a server that does not answer the close must not hold the walk.
    let _ = tokio::time::timeout(Duration::from_secs(10), raw.close(handle)).await;
    match failed {
        Some(e) => Err(e),
        None => Ok(Listing { entries, cut }),
    }
}

impl ListError {
    /// What to tell the user (a server's own text kept short).
    pub(crate) fn describe(&self, dir: &str) -> String {
        match self {
            ListError::Sftp(e) => short(&e.to_string(), MAX_PROBLEM_CHARS),
            ListError::PathTooLong => format!("The server folder's path is longer than {} KiB", MAX_PATH_BYTES >> 10),
            ListError::HandleTooLong => format!("The server's handle for the folder is longer than SFTP allows ({MAX_HANDLE} bytes)"),
            ListError::WalkTooLarge => walk_too_large(dir),
            ListError::Stopped => "cancelled".to_string(),
        }
    }
}

/// A minimal SFTP version 3 server for tests, on an in-memory pipe, that
/// answers each request as a script says (what a hostile server may send
/// included: names without end, huge names, nothing at all).
#[cfg(test)]
pub(crate) mod test_sftp {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    pub(crate) const OPEN: u8 = 3;
    pub(crate) const CLOSE: u8 = 4;
    pub(crate) const LSTAT: u8 = 7;
    pub(crate) const OPENDIR: u8 = 11;
    pub(crate) const READDIR: u8 = 12;
    pub(crate) const REMOVE: u8 = 13;
    pub(crate) const RMDIR: u8 = 15;
    pub(crate) const EXTENDED: u8 = 200;

    /// One request after INIT: its type, its id, and what follows the id.
    pub(crate) struct Request {
        pub kind: u8,
        pub id: u32,
        pub body: Vec<u8>,
    }

    impl Request {
        /// The first string after the id: a path or a handle.
        pub(crate) fn first_string(&self) -> String {
            let len = u32::from_be_bytes(self.body[..4].try_into().unwrap()) as usize;
            String::from_utf8_lossy(&self.body[4..4 + len]).into_owned()
        }
    }

    pub(crate) fn string(s: &[u8]) -> Vec<u8> {
        let mut v = (s.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(s);
        v
    }

    /// A packet: its length, type, id (or version) and body.
    pub(crate) fn packet(kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
        let mut p = ((1 + 4 + body.len()) as u32).to_be_bytes().to_vec();
        p.push(kind);
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(body);
        p
    }

    pub(crate) fn status(id: u32, code: u32) -> Vec<u8> {
        packet(101, id, &[code.to_be_bytes().to_vec(), string(b""), string(b"")].concat())
    }

    pub(crate) fn handle(id: u32, h: &str) -> Vec<u8> {
        packet(102, id, &string(h.as_bytes()))
    }

    /// A folder's (0o40755) or a file's (0o100644) attributes.
    pub(crate) fn attrs(dir: bool) -> Vec<u8> {
        let mode: u32 = if dir { 0o40755 } else { 0o100644 };
        [4u32.to_be_bytes(), mode.to_be_bytes()].concat()
    }

    pub(crate) fn names(id: u32, entries: &[(&str, bool)]) -> Vec<u8> {
        let mut body = (entries.len() as u32).to_be_bytes().to_vec();
        for (name, dir) in entries {
            body.extend(string(name.as_bytes()));
            body.extend(string(name.as_bytes()));
            body.extend(attrs(*dir));
        }
        packet(104, id, &body)
    }

    pub(crate) fn attrs_reply(id: u32, dir: bool) -> Vec<u8> {
        packet(105, id, &attrs(dir))
    }

    /// The reply to `limits@openssh.com` with `open_handles` handles at most.
    pub(crate) fn limits_reply(id: u32, open_handles: u64) -> Vec<u8> {
        let data: Vec<u8> = [262_144u64, 261_120, 261_120, open_handles].iter().flat_map(|n| n.to_be_bytes()).collect();
        packet(201, id, &data)
    }

    /// Serves one SFTP session: INIT is answered with VERSION 3 and
    /// `extensions`, every later request by `script` (`None`: no answer).
    /// Returns the client's end and the kinds of the requests seen, in order.
    pub(crate) fn serve(
        extensions: &[(&str, &str)],
        mut script: impl FnMut(&Request) -> Option<Vec<u8>> + Send + 'static,
    ) -> (DuplexStream, Arc<Mutex<Vec<u8>>>) {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let kinds = Arc::clone(&seen);
        let ext: Vec<u8> = extensions.iter().flat_map(|(k, v)| [string(k.as_bytes()), string(v.as_bytes())].concat()).collect();
        tokio::spawn(async move {
            let Ok(len) = server.read_u32().await else { return };
            let mut init = vec![0u8; len as usize];
            if server.read_exact(&mut init).await.is_err() {
                return;
            }
            if server.write_all(&packet(2, 3, &ext)).await.is_err() {
                return;
            }
            while let Ok(len) = server.read_u32().await {
                let mut raw = vec![0u8; len as usize];
                if server.read_exact(&mut raw).await.is_err() {
                    break;
                }
                let request = Request { kind: raw[0], id: u32::from_be_bytes(raw[1..5].try_into().unwrap()), body: raw[5..].to_vec() };
                kinds.lock().unwrap().push(request.kind);
                if let Some(answer) = script(&request) {
                    if server.write_all(&answer).await.is_err() {
                        break;
                    }
                }
            }
        });
        (client, seen)
    }
}

#[cfg(test)]
mod tests {
    use super::test_sftp::*;
    use super::*;

    async fn session(stream: tokio::io::DuplexStream) -> SftpSession {
        crate::new_sftp_session(stream).await.expect("init")
    }

    /// Answers OPENDIR and CLOSE; READDIR as `readdir` says.
    fn folder(mut readdir: impl FnMut(u32) -> Option<Vec<u8>> + Send + 'static) -> impl FnMut(&Request) -> Option<Vec<u8>> + Send + 'static {
        move |r: &Request| match r.kind {
            OPENDIR => Some(handle(r.id, "d")),
            READDIR => readdir(r.id),
            CLOSE => Some(status(r.id, 0)),
            _ => Some(status(r.id, 4)),
        }
    }

    async fn closed(seen: &std::sync::Mutex<Vec<u8>>) -> bool {
        for _ in 0..100 {
            if seen.lock().unwrap().contains(&CLOSE) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// A-002: a server that sends one name at a time without end is cut at
    /// the round limit, within seconds, and the handle is closed.
    #[tokio::test]
    async fn one_name_at_a_time_without_end_is_cut_at_the_round_limit() {
        let (stream, seen) = serve(&[], folder(|id| Some(names(id, &[("f", false)]))));
        let sftp = session(stream).await;
        let started = Instant::now();
        let listing = list_dir(&sftp, "/d", None).await.unwrap();
        assert_eq!(listing.cut, Some(Cut::Rounds(MAX_ROUNDS)));
        assert_eq!(listing.entries.len(), MAX_ROUNDS);
        assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
        assert!(closed(&seen).await, "the handle is closed");
    }

    /// A folder of exactly MAX_LISTED entries, `.` and `..` with them, is
    /// listed whole: the dots do not count against the entries.
    #[tokio::test]
    async fn a_folder_of_exactly_the_limit_is_listed_whole() {
        let mut sent = 0usize;
        let (stream, _) = serve(&[], folder(move |id| {
            if sent == 0 {
                sent = 1;
                return Some(names(id, &[(".", true), ("..", true)]));
            }
            if sent > MAX_LISTED {
                return Some(status(id, 1));
            }
            let batch: Vec<String> = (sent..(sent + 100).min(MAX_LISTED + 1)).map(|n| format!("f{n:06}")).collect();
            sent += batch.len();
            let refs: Vec<(&str, bool)> = batch.iter().map(|n| (n.as_str(), false)).collect();
            Some(names(id, &refs))
        }));
        let sftp = session(stream).await;
        let listing = list_dir(&sftp, "/d", None).await.unwrap();
        assert_eq!(listing.cut, None);
        assert_eq!(listing.entries.len(), MAX_LISTED + 2);
    }

    /// Only the first `.` and the first `..` are exempt from the entries cap:
    /// a server sending nothing but `.` is cut at the limit like any other.
    #[tokio::test]
    async fn repeated_dots_count_like_any_name() {
        let (stream, _) = serve(&[], folder(|id| {
            let dots: Vec<(&str, bool)> = std::iter::repeat_n((".", true), 100).collect();
            Some(names(id, &dots))
        }));
        let sftp = session(stream).await;
        let listing = list_dir(&sftp, "/d", None).await.unwrap();
        assert_eq!(listing.cut, Some(Cut::Entries(MAX_LISTED)));
        assert_eq!(listing.entries.len(), MAX_LISTED + 1, "the first `.` exempt, the rest counted");
    }

    /// A walk's cut is at the walk's per-folder limit, and says so.
    #[tokio::test]
    async fn a_walks_cut_names_the_walks_limit() {
        let mut sent = 0usize;
        let (stream, _) = serve(&[], folder(move |id| {
            let batch: Vec<String> = (sent..sent + 100).map(|n| format!("f{n:06}")).collect();
            sent += 100;
            let refs: Vec<(&str, bool)> = batch.iter().map(|n| (n.as_str(), false)).collect();
            Some(names(id, &refs))
        }));
        let sftp = session(stream).await;
        let mut budget = WalkBudget::new();
        let listing = list_dir(&sftp, "/d", Some(&mut budget)).await.unwrap();
        assert_eq!(listing.cut, Some(Cut::Entries(WALK_LISTED)));
        assert!(listing.cut.unwrap().describe().contains(&grouped(WALK_LISTED)));
    }

    /// Walks list a folder with their own per-folder limits, the same on
    /// every system (their listings never reach the window).
    #[test]
    fn walks_have_their_own_per_folder_limits() {
        let walk = Limits::walk();
        assert_eq!((walk.entries, walk.bytes), (WALK_LISTED, WALK_LISTING_BYTES));
        assert_eq!(Limits::for_listing(false).entries, MAX_LISTED);
    }

    /// A-002: past MAX_LISTED entries the listing is cut there.
    #[tokio::test]
    async fn more_entries_than_the_limit_are_cut_at_it() {
        let mut sent = 0usize;
        let (stream, _) = serve(&[], folder(move |id| {
            if sent >= 250_000 {
                return Some(status(id, 1));
            }
            let batch: Vec<String> = (sent..sent + 100).map(|n| format!("f{n:06}")).collect();
            sent += 100;
            let refs: Vec<(&str, bool)> = batch.iter().map(|n| (n.as_str(), false)).collect();
            Some(names(id, &refs))
        }));
        let sftp = session(stream).await;
        let listing = list_dir(&sftp, "/d", None).await.unwrap();
        assert_eq!(listing.cut, Some(Cut::Entries(MAX_LISTED)));
        assert_eq!(listing.entries.len(), MAX_LISTED);
        assert_eq!(listing.entries[0].name, "f000000");
        assert_eq!(listing.entries[MAX_LISTED - 1].name, format!("f{:06}", MAX_LISTED - 1), "in the server's order");
    }

    /// A-002: long names are cut by what they would cost the window.
    #[tokio::test]
    async fn long_names_are_cut_by_bytes() {
        let long = "x".repeat(60_000);
        let (stream, _) = serve(&[], folder(move |id| Some(names(id, &[(long.as_str(), false)]))));
        let sftp = session(stream).await;
        let listing = list_dir(&sftp, "/d", None).await.unwrap();
        assert_eq!(listing.cut, Some(Cut::Bytes(MAX_LISTING_BYTES)));
        let kept: usize = listing.entries.iter().map(|e| json_cost("/d", &e.name)).sum();
        assert!(kept <= MAX_LISTING_BYTES && kept + json_cost("/d", &"x".repeat(60_000)) > MAX_LISTING_BYTES);
    }

    /// A folder path past MAX_PATH_BYTES is refused before anything is sent.
    #[tokio::test]
    async fn a_folder_path_past_its_limit_is_refused() {
        let (stream, seen) = serve(&[], folder(|id| Some(status(id, 1))));
        let sftp = session(stream).await;
        let dir = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        assert!(matches!(list_dir(&sftp, &dir, None).await, Err(ListError::PathTooLong)));
        assert!(!seen.lock().unwrap().contains(&OPENDIR));
    }

    /// An ordinary folder: every entry, in the server's order, not cut, closed.
    #[tokio::test]
    async fn an_ordinary_folder_is_listed_whole_and_closed() {
        let mut round = 0;
        let (stream, seen) = serve(&[], folder(move |id| {
            round += 1;
            Some(match round {
                1 => names(id, &[(".", true), ("..", true), ("b", false)]),
                2 => names(id, &[("a", true)]),
                _ => status(id, 1),
            })
        }));
        let sftp = session(stream).await;
        let listing = list_dir(&sftp, "/d", None).await.unwrap();
        assert_eq!(listing.cut, None);
        let names: Vec<_> = listing.entries.iter().map(|e| (e.name.as_str(), e.file_type().is_dir())).collect();
        assert_eq!(names, vec![(".", true), ("..", true), ("b", false), ("a", true)]);
        assert!(closed(&seen).await);
    }

    /// Every entry the server sent counts against a walk's budget, `.` and
    /// `..` included; past it the listing fails, and the handle is closed.
    #[tokio::test]
    async fn a_walk_budget_counts_every_entry_sent() {
        let five = || folder({
            let mut done = false;
            move |id| {
                if std::mem::replace(&mut done, true) {
                    return Some(status(id, 1));
                }
                Some(names(id, &[(".", true), ("..", true), ("a", false), ("b/c", false), ("d", false)]))
            }
        });
        let (stream, _) = serve(&[], five());
        let sftp = session(stream).await;
        let mut budget = WalkBudget::with(5, usize::MAX);
        assert!(list_dir(&sftp, "/d", Some(&mut budget)).await.is_ok(), "five entries, a budget of five");
        let (stream, seen) = serve(&[], five());
        let sftp = session(stream).await;
        let mut budget = WalkBudget::with(4, usize::MAX);
        assert!(matches!(list_dir(&sftp, "/d", Some(&mut budget)).await, Err(ListError::WalkTooLarge)));
        assert!(closed(&seen).await);
        // And by bytes.
        let (stream, _) = serve(&[], five());
        let sftp = session(stream).await;
        let mut budget = WalkBudget::with(100, json_cost("/d", ".") * 3);
        assert!(matches!(list_dir(&sftp, "/d", Some(&mut budget)).await, Err(ListError::WalkTooLarge)));
    }

    /// A server that stops answering ends the listing at its deadline, and
    /// the handle is still closed.
    #[tokio::test]
    async fn a_silent_server_ends_the_listing_at_its_deadline() {
        let (stream, seen) = serve(&[], folder(|_| None));
        let sftp = session(stream).await;
        let limits = Limits { deadline: Duration::from_millis(300), ..Limits::default() };
        let started = Instant::now();
        let listing = list_dir_within(&sftp, "/d", None, limits, &|| false).await.unwrap();
        assert_eq!(listing.cut, Some(Cut::Time(Duration::from_millis(300))));
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(closed(&seen).await);
    }

    /// A handle longer than SFTP allows is refused, and closed.
    #[tokio::test]
    async fn a_handle_longer_than_sftp_allows_is_refused() {
        let long = "h".repeat(MAX_HANDLE + 1);
        let (stream, seen) = serve(&[], move |r: &Request| match r.kind {
            OPENDIR => Some(handle(r.id, &long)),
            CLOSE => Some(status(r.id, 0)),
            _ => Some(names(r.id, &[("f", false)])),
        });
        let sftp = session(stream).await;
        assert!(matches!(list_dir(&sftp, "/d", None).await, Err(ListError::HandleTooLong)));
        assert!(closed(&seen).await);
        assert!(!seen.lock().unwrap().contains(&READDIR), "nothing read with it");
    }

    /// A caller's stop ends the listing between answers, and closes it.
    #[tokio::test]
    async fn a_stopped_listing_ends_between_answers() {
        let (stream, seen) = serve(&[], folder(|id| Some(names(id, &[("f", false)]))));
        let sftp = session(stream).await;
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let stop = || asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 3;
        assert!(matches!(list_dir_unless(&sftp, "/d", None, &stop).await, Err(ListError::Stopped)));
        assert!(closed(&seen).await);
    }

    /// The messages give the limits as the constants say, and a server's
    /// text is kept short.
    #[test]
    fn messages_follow_the_limits_and_keep_server_text_short() {
        assert!(Cut::Entries(MAX_LISTED).describe().contains(&grouped(MAX_LISTED)));
        assert!(Cut::Entries(WALK_LISTED).describe().contains(&grouped(WALK_LISTED)), "a walk's cut names the walk's limit");
        assert_eq!(grouped(200_000), "200,000");
        assert_eq!(grouped(1_000_000), "1,000,000");
        assert_eq!(grouped(999), "999");
        assert!(walk_too_large("/r").contains(&format!("{} entries", grouped(MAX_WALK_ENTRIES))));
        assert_eq!(short("abc", 5), "abc");
        assert_eq!(short("abcdef", 3), "abc…");
        assert_eq!(short("ééé漢漢", 4), "ééé漢…", "on a character boundary");
        let huge = "\u{1}".repeat(300_000);
        assert!(short(&huge, MAX_PROBLEM_CHARS).chars().count() <= MAX_PROBLEM_CHARS + 1);
    }

    /// What an entry costs is what serde_json writes for its name and path.
    #[test]
    fn json_cost_counts_escapes_as_serde_writes_them() {
        for name in ["plain", "a\"b\\c", "tab\there", "nul\u{0}bell\u{7}", "é漢🙂", "\u{1f}"] {
            let written = serde_json::to_string(name).unwrap().len() - 2;
            let dir = format!("/d{name}");
            let dir_written = serde_json::to_string(&dir).unwrap().len() - 2;
            assert_eq!(json_cost(&dir, name), dir_written + 1 + 2 * written + ENTRY_OVERHEAD, "{name:?}");
        }
    }

    /// 3.0.1's fix, kept by the vendored copy: the CLOSE a dropped file sends
    /// lowers the client's open-handle count, so a server announcing
    /// `max-open-handles` (OpenSSH does) does not see opens refused past it
    /// (3.0.0 refused the one after the limit, locally, until a reconnect).
    #[tokio::test]
    async fn dropped_files_give_their_handles_back() {
        let (stream, _) = serve(&[("limits@openssh.com", "1")], |r: &Request| match r.kind {
            EXTENDED => Some(limits_reply(r.id, 2)),
            OPEN => Some(handle(r.id, &format!("f{}", r.id))),
            CLOSE => Some(status(r.id, 0)),
            _ => Some(status(r.id, 4)),
        });
        let sftp = session(stream).await;
        for i in 0..3 {
            let file = sftp.open(format!("/f{i}")).await.unwrap_or_else(|e| panic!("open {i}: {e}"));
            drop(file);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
