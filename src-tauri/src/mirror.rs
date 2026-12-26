//! One-way live mirror, with a two-way initial reconciliation.
//!
//! Steady-state the mirror is unidirectional: a debounced local FS watcher
//! pushes every change up to a matching directory on the SSH server, and
//! we never read remote events back. SFTP has no push channel, so a fully
//! bidirectional live sync would mean polling — slow, racy, and
//! conflict-prone — which is why we don't.
//!
//! The *initial* sync is two-way though: we walk both sides, copy what is
//! missing on one side across, and settle files that differ by the mirror's
//! `conflict_resolution` ("local" wins by default; "remote"; "newer"). This
//! is what the user actually wants on "start mirror" — they have a folder
//! with some files locally and some files on the server, and the answer
//! "merge them" matches expectation. After this one-shot reconciliation
//! the watcher takes over and the rest of the session is push-only.
//!
//! Lifecycle of a single mirror:
//!
//!   1. `dry_run` walks both trees and reports what *would* move in either
//!      direction, and what it could not check (left alone). The UI uses
//!      this for the "N files to upload, M files to download — continue?"
//!      confirmation step. No FS state changes.
//!
//!   2. `start` checks both folders (F-008), performs the initial sync,
//!      attaches a debounced FS watcher, then looks for what changed here
//!      while the sync ran (`catch_up`). Each event reduces to a single
//!      action — Upload if the path still exists locally, Delete if it
//!      vanished — because the debouncer collapses bursts and the actual
//!      operation we want depends only on the *current* state of the path.
//!      Deletions are judged as a burst by the mass-delete guard, which may
//!      hold them until the user resumes (`resume`).
//!
//!   3. `stop` asks the worker to end. A transfer in progress sees it at its
//!      next chunk and removes its partial file; whatever has not finished
//!      `CANCEL_GRACE` later is dropped, and a worker still running after
//!      `STOP_TIMEOUT` is aborted (F-009). Nothing waits on a dead link.
//!
//! Server files are replaced through `atomic_transfer` (owner, group, mode
//! and links kept; through a part file, except the files it may only rewrite
//! in place, which a stop lets finish), downloads written through a part
//! file, and nothing is read or written through a symbolic link inside the
//! mirrored folder. Deletes go to a `.solanum-trash/<stamp>/<path>` folder on
//! the remote by default (rename instead of remove), so a fat-fingered local
//! `rm -rf` doesn't nuke the remote copy; the initial sync puts the server
//! versions it replaces there too (or keeps them beside the file when the
//! trash cannot take them). The trash is never emptied automatically.
//! The user can flip `soft_delete = false` per mirror if they actually want
//! hard deletes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use notify_debouncer_mini::{new_debouncer, notify::RecursiveMode, DebouncedEventKind};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinSet;

use crate::atomic_transfer::{self, CommitError, CommitOverError, Exact, ReplaceError, ReplaceOptions, Replaced, Source, Stamp};
use crate::file_id::FileId;
use crate::inside::{self, Entry, Folder, Kind, Root};
use crate::local_path::{place_below, Rules};

/// The SSH connection a mirror works over (any russh client handler: the
/// app's, or a test's).
pub type SshHandle<H> = Arc<crate::ssh_connect::Conn<H>>;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MirrorSpec {
    /// Absolute local directory. Watcher binds here and walks it for
    /// initial sync.
    pub local: String,
    /// Absolute remote directory. All local paths are translated against
    /// this prefix when computing the remote path.
    pub remote: String,
    /// When true (default), remote deletes go to `<remote>/.solanum-trash/`
    /// via rename instead of `remove_file`. Single point of recovery if the
    /// user accidentally `rm`'s something locally.
    #[serde(default = "default_true")]
    pub soft_delete: bool,
    /// Substring + `*.<ext>` filters. Match against the relative path; any
    /// hit skips upload / delete propagation.
    #[serde(default)]
    pub excludes: Vec<String>,
    /// How to resolve initial-sync conflicts (file exists on both sides
    /// with different content). Values:
    ///   - "local"  → local content overwrites remote (default; matches
    ///                rsync's source-wins convention and the live watcher's
    ///                push-only direction)
    ///   - "remote" → remote content overwrites local
    ///   - "newer"  → file with the later mtime wins
    /// Files missing on one side are always copied across (no conflict).
    #[serde(default = "default_conflict")]
    pub conflict_resolution: String,
}

fn default_true() -> bool { true }
fn default_conflict() -> String { "local".to_string() }

#[derive(Debug, Clone, Serialize)]
pub struct MirrorStatus {
    pub id: String,
    pub session_id: String,
    pub local: String,
    pub remote: String,
    /// "starting" | "scanning" | "initial-sync" | "watching" | "paused" |
    /// "error" | "stopped". "paused": deletions are held (mass-delete guard);
    /// uploads go on.
    pub state: String,
    /// Pending FS events queued for the worker.
    pub queue_depth: u32,
    pub uploaded: u32,
    /// Only incremented during the initial reconciliation; the watcher
    /// phase is push-only so it stays at the initial-sync value afterwards.
    pub downloaded: u32,
    pub deleted: u32,
    /// Files visited so far during the scan/compare phase. Lets the UI
    /// show "Scanning… (N files checked)" instead of an opaque spinner
    /// on big trees where compare_files can take a while.
    pub scanned: u32,
    /// Total transfers the initial sync will do (uploads + downloads).
    /// 0 until the scan completes.
    pub transfer_total: u32,
    /// Transfers finished so far during the initial sync — uploaded +
    /// downloaded combined. Lets the UI render a progress bar.
    pub transfer_done: u32,
    /// Wall-clock time (ms since epoch) of the most recent successful action.
    pub last_event_ms: u128,
    pub error: Option<String>,
    /// Local deletions held by the mass-delete guard (F-008).
    pub held_deletes: u32,
    /// Why deletions are held, while they are.
    pub pause_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DryRunEntry {
    pub path: String,
    pub size: u64,
    /// "upload-new" | "upload-modified" | "download-new" | "download-modified"
    pub action: String,
}

/// A path the scan could not check (a stat, listing or read that failed for
/// another reason than "no such file"): it is left alone on both sides
/// (F-046).
#[derive(Debug, Clone, Serialize)]
pub struct DryRunProblem {
    pub path: String,
    pub reason: String,
}

/// What the window gets of a dry run: the counts, and the first
/// `REPORT_ENTRIES` entries and problems (it shows the first 200 and 50).
#[derive(Debug, Clone, Serialize)]
pub struct DryRunReport {
    pub entries: Vec<DryRunEntry>,
    pub total_bytes: u64,
    pub problems: Vec<DryRunProblem>,
    /// All the transfers planned, of which `entries` is the start.
    pub entry_count: u64,
    /// Of them, the downloads that would replace a local file.
    pub download_modified: u64,
    /// All the paths that could not be checked, of which `problems` is the start.
    pub problem_count: u64,
    /// Names what Rust keeps of this preview (`Previews`): the start gives it
    /// back, and nothing else.
    pub preview_id: String,
    /// Where the local folder really is, if a link leads there: that is where a
    /// mirror reads and writes, and somebody else may have made the link.
    pub really: Option<String>,
}

/// Entries and problems a dry-run report carries at most (MirrorsPanel shows
/// the first 200 entries and 50 problems).
const REPORT_ENTRIES: usize = 200;
/// Problems a scan keeps (each is a log line at the first sync); the rest are
/// counted.
const MAX_PROBLEMS: usize = 1_000;

impl DryRunReport {
    fn of(scan: Scan, preview_id: String, really: Option<String>) -> Self {
        let entry_count = scan.entries.len() as u64;
        let download_modified = scan.entries.iter().filter(|e| e.action == "download-modified").count() as u64;
        let problem_count = (scan.problems.len() as u64).saturating_add(scan.more_problems);
        let mut entries = scan.entries;
        entries.truncate(REPORT_ENTRIES);
        let mut problems = scan.problems;
        problems.truncate(REPORT_ENTRIES);
        DryRunReport { entries, total_bytes: scan.total, problems, entry_count, download_modified, problem_count, preview_id, really }
    }
}

/// The local files a preview said the server's version would replace, as they
/// were when it looked.
pub(crate) type Listed = HashMap<String, Exact>;

/// What a preview was asked and what it found, for the start it leads to.
#[derive(Debug)]
pub(crate) struct Preview {
    pub(crate) spec: MirrorSpec,
    pub(crate) seen: Seen,
}

/// What a preview saw of the local folder, and which one that was: the start
/// works on no other, and replaces no file that is not listed.
#[derive(Debug)]
#[cfg_attr(test, derive(Default))]
pub(crate) struct Seen {
    pub(crate) root: Root,
    pub(crate) replaced: Listed,
}

struct Kept {
    id: String,
    session_id: String,
    generation: u64,
    preview: Preview,
}

/// The last preview, until its start takes it, another one replaces it or the
/// profile is locked. One for the window: a start whose preview was replaced by
/// another tab's asks for a new one. A disconnect or a reconnect leaves it here,
/// but no start can take it then: the session's generation has moved on.
/// A std mutex: never held across an await.
#[derive(Default)]
pub(crate) struct Previews(std::sync::Mutex<Option<Kept>>);

/// Refused: the start names no preview that is here.
pub(crate) const NO_PREVIEW: &str = "This preview is out of date. Start the mirror again to see a new one.";

impl Previews {
    /// Keep a preview made while `epoch` and `generation` were current. `false`:
    /// the profile was locked since, and nothing is kept.
    pub(crate) fn keep(&self, epoch: &crate::ssh_manager::ProfileEpoch, session_id: &str, generation: u64, id: &str, preview: Preview) -> bool {
        // Under the lock: `clear` comes after the epoch has moved.
        let mut kept = locked(&self.0);
        if !epoch.current() {
            return false;
        }
        *kept = Some(Kept { id: id.to_string(), session_id: session_id.to_string(), generation, preview });
        true
    }

    /// The preview a start names, once, and only for the connection it was made on.
    pub(crate) fn take(&self, session_id: &str, generation: u64, id: &str) -> Result<Preview, String> {
        locked(&self.0)
            .take_if(|kept| kept.id == id && kept.session_id == session_id && kept.generation == generation)
            .map(|kept| kept.preview)
            .ok_or_else(|| NO_PREVIEW.into())
    }

    pub(crate) fn clear(&self) {
        *locked(&self.0) = None;
    }
}

/// What a scan of both trees finds: the transfers to make, the local files
/// it visited (so the remote walk adds only remote-only files), and what it
/// could not check.
#[derive(Default)]
struct Scan {
    entries: Vec<DryRunEntry>,
    total: u64,
    known: HashMap<String, Known>,
    /// Which folder each local one walked was (`""`: the mirrored one). A file
    /// system mounted in the mirrored folder that went away (a USB stick, a
    /// network mount, a bind mount, a gocryptfs folder) leaves another folder
    /// under the name, and so does one made again. Not seen this way: a folder
    /// locked by the file system's own encryption (fscrypt).
    folders: HashMap<String, FileId>,
    /// Local folders that could not be listed, or not to their end.
    blind: HashSet<String>,
    /// Server folders that could not be listed, or not to their end.
    unlisted: HashSet<String>,
    scanned: u32,
    problems: Vec<DryRunProblem>,
    /// Problems past MAX_PROBLEMS: counted, not kept.
    more_problems: u64,
    /// What the server walk may list in all (A-002).
    budget: crate::sftp_list::WalkBudget,
}

impl Scan {
    /// A path left alone, and why. Both are kept short: the server picks
    /// names and its error texts (up to 256 KiB each), and every problem goes
    /// to the window (A-002).
    fn problem(&mut self, path: &str, reason: impl std::fmt::Display) {
        use crate::sftp_list::{short, MAX_PROBLEM_CHARS};
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(DryRunProblem { path: short(path, MAX_PROBLEM_CHARS), reason: short(&reason.to_string(), MAX_PROBLEM_CHARS) });
        } else {
            self.more_problems = self.more_problems.saturating_add(1);
        }
    }

    /// The first sync's log of what it left alone: each kept problem, then a
    /// line for the rest; and how many in all.
    fn left_alone(problems: &[DryRunProblem], more: u64) -> (Vec<(Option<String>, String)>, u64) {
        let mut lines: Vec<(Option<String>, String)> = problems.iter().map(|p| (Some(p.path.clone()), p.reason.clone())).collect();
        if more > 0 {
            lines.push((None, format!("and {more} more paths that could not be checked")));
        }
        (lines, (problems.len() as u64).saturating_add(more))
    }

    fn add(&mut self, path: String, size: u64, action: &str) {
        self.entries.push(DryRunEntry { path, size, action: action.into() });
        self.total = self.total.saturating_add(size);
    }
}

/// What the first sync knows of a local file. Once the watcher is armed,
/// `changed_since` compares the folder with it (BACKLOG 31): nobody saw a
/// change made meanwhile. A file is `LeftAlone` until something is proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    /// The same on both sides, or its upload landed.
    Same(Stamp),
    /// To go up over the server's version, which has not happened (yet).
    Ours(Stamp),
    /// To go up; the server had none, and it has not happened (yet).
    New(Stamp),
    /// To be replaced by the server's version, which has not happened (yet).
    Theirs(Exact),
    /// The server's version was to replace it, and did not: it is not as the
    /// preview or the scan saw it, or the preview did not say so. With the
    /// server file's time.
    Conflict(Option<u32>),
    /// The first sync downloaded it.
    Downloaded(Stamp),
    /// Not compared, or not transferred: neither side is touched.
    LeftAlone,
}

impl Known {
    /// Its upload landed, with the content of `stamp`.
    fn uploaded(&mut self, stamp: Stamp) {
        if let Known::Same(_) | Known::Ours(_) | Known::New(_) = *self {
            *self = Known::Same(stamp);
        }
    }

    /// Whether the server may hold a version at this name that never was here.
    fn unsettled(&self) -> bool {
        !matches!(self, Known::Same(_) | Known::Downloaded(_))
    }

    /// Whether the server's file goes when this one is deleted.
    fn counts_as_here(&self) -> bool {
        matches!(self, Known::Same(_) | Known::Ours(_) | Known::Downloaded(_))
    }

    /// Whether the server may have a version that is to stay there, so that its
    /// folder must stay too.
    fn is_the_servers_own(&self) -> bool {
        matches!(self, Known::Theirs(_) | Known::Conflict(_) | Known::LeftAlone)
    }
}

/// The files the mirror knows were here in the version the server has, or one it was
/// to replace, and the folders they or the walks were in. Only their deletion goes
/// to the server. That something was reported at a name is no proof that it was
/// here: a program made and deleted a file between two looks, or the folder was
/// another one when the watcher was set on it.
#[derive(Default)]
struct WasHere(BTreeSet<String>);

impl WasHere {
    /// With the folders it is in.
    fn add(&mut self, rel: &str) {
        let mut rel = rel;
        while !rel.is_empty() && self.0.insert(rel.to_string()) {
            rel = rel.rsplit_once('/').map_or("", |(folder, _)| folder);
        }
    }

    fn add_scan<'a>(&mut self, known: &'a HashMap<String, Known>, folders: impl Iterator<Item = &'a String>) {
        for rel in known.iter().filter(|(_, file)| file.counts_as_here()).map(|(rel, _)| rel).chain(folders) {
            self.add(rel);
        }
    }

    fn holds(&self, rel: &str) -> bool {
        self.0.contains(rel)
    }

    /// Deleted on the server, with what is in it.
    fn remove(&mut self, rel: &str) {
        self.0.remove(rel);
        let below = format!("{rel}/");
        while let Some(inner) = self.0.range(below.clone()..).next().filter(|inner| inner.starts_with(&below)).cloned() {
            self.0.remove(&inner);
        }
    }
}

/// Where the server may hold a version the user never had: what the first sync
/// left alone. A watcher upload keeps no copy of what it replaces, because
/// that is the user's own previous version (owner decision). Here it is not,
/// so the first upload of such a path keeps it.
#[derive(Default)]
struct Unsettled {
    /// Files, with `Known::is_the_servers_own`.
    paths: BTreeMap<String, bool>,
    /// Folders whose files were not all compared (`""`: the mirrored one).
    folders: BTreeSet<String>,
    /// Paths in `folders` uploaded since.
    settled: HashSet<String>,
    /// Those of `folders` the log has named.
    named: HashSet<String>,
}

impl Unsettled {
    /// Add what a scan, and the transfers it led to, left alone. `walked`: the
    /// folders found here. What the server has further down in one it did not list
    /// nobody knows either.
    fn add<'a>(&mut self, known: &HashMap<String, Known>, blind: &HashSet<String>, unlisted: HashSet<String>, walked: impl Iterator<Item = &'a String>) {
        self.paths.extend(known.iter().filter(|(_, k)| k.unsettled()).map(|(rel, file)| (rel.clone(), file.is_the_servers_own())));
        self.folders.extend(blind.iter().cloned().chain(unlisted));
        let below: Vec<_> = walked.filter(|dir| self.folder_of(dir).is_some()).cloned().collect();
        self.folders.extend(below);
    }

    /// The outermost of `folders` that `rel` is in, or is.
    fn folder_of<'a>(&self, rel: &'a str) -> Option<&'a str> {
        let above = std::iter::once("").chain(rel.match_indices('/').map(|(at, _)| &rel[..at]));
        above.chain(std::iter::once(rel)).find(|dir| self.folders.contains(*dir))
    }

    fn holds(&self, rel: &str) -> bool {
        self.paths.contains_key(rel) || (self.folder_of(rel).is_some() && !self.settled.contains(rel))
    }

    /// Why the folder `dir`, gone here, stays on the server: something the server
    /// may have its own version of. `dir` itself: not all in it was compared.
    fn own_in(&self, dir: &str) -> Option<String> {
        let below = format!("{dir}/");
        let folder = self.folders.get(dir).or_else(|| self.folders.range(below.clone()..).next().filter(|rel| rel.starts_with(&below)));
        let file = || self.paths.range(below.clone()..).take_while(|(rel, _)| rel.starts_with(&below)).find(|(_, own)| **own).map(|(rel, _)| rel);
        folder.or_else(file).cloned()
    }

    /// `rel` went up: what the server has there now is the user's.
    fn settle(&mut self, rel: &str) {
        self.paths.remove(rel);
        if self.folder_of(rel).is_some() {
            self.settled.insert(rel.to_string());
        }
    }
}

/// Why the server's version does not replace this file, though it wins: the
/// user agreed to the preview's list, and to these files as they were then.
/// `previewed` `None`: there was no preview (the preview itself, and tests).
fn not_as_previewed(previewed: Option<&Listed>, rel: &str, now: Exact) -> Option<&'static str> {
    match previewed?.get(rel) {
        Some(seen) if *seen == now => None,
        Some(_) => Some("changed here since the preview: both versions are kept"),
        None => Some("the preview did not list it, one side changed since: both versions are kept"),
    }
}

/// `rel` as a path of this system, under `root`.
fn local_path_of(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR))
}

/// Whether the mirror can name this file: a backslash in a name, or bytes that
/// are not UTF-8 (not on Windows), would be another file's name on the server.
fn names_itself(root: &Path, path: &Path, rel: &str) -> bool {
    local_path_of(root, rel) == path
}

/// A path under `root` as the mirror writes it: relative, with `/`.
fn rel_of(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/")
}

/// The same as the user sees it, for a name the mirror cannot use.
fn as_named(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).to_string_lossy().into_owned()
}

/// Walk both trees: `walk_local` decides upload-* / download-* / skip for
/// every local file via compare_files (size, mtime, hash-on-tie);
/// `walk_remote` then only fills in the remote-only files (not in `known`).
/// This split avoids hashing each ambiguous file twice. `previewed`: the
/// server's version replaces no other local file (`not_as_previewed`).
async fn scan_trees(sftp: &SftpSession, local_root: &Root, spec: &MirrorSpec, previewed: Option<&Listed>) -> Result<Scan, String> {
    // A missing server folder is created by the first upload; anything else
    // there must be a folder.
    match sftp.metadata(&spec.remote).await {
        Ok(attr) if attr.permissions.is_some() && !attr.is_dir() => {
            return Err(format!("The server path is not a folder: {}", spec.remote));
        }
        Ok(_) => {
            // A link to `/` would map the mirror onto the whole server.
            if let Ok(real) = sftp.canonicalize(&spec.remote).await {
                if real.trim_end_matches('/').is_empty() {
                    return Err(format!("The server folder {} is the server's root folder", spec.remote));
                }
            }
        }
        Err(e) if atomic_transfer::is_not_found(&e) => {}
        Err(e) => return Err(format!("Could not check the server folder {}: {}", spec.remote, e)),
    }
    let mut scan = Scan::default();
    walk_local(local_root, local_root, spec, sftp, previewed, &mut scan).await?;
    walk_remote(sftp, &spec.remote, &spec.remote, &spec.excludes, &mut scan, 0).await?;
    Ok(scan)
}

pub struct ActiveMirror {
    pub status: Arc<Mutex<MirrorStatus>>,
    /// `true` asks the worker to stop; a transfer in progress reads it
    /// between chunks.
    pub stop: watch::Sender<bool>,
    pub join: Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
    /// For the final `stopped` report when the worker had to be aborted.
    pub events: MirrorEvents,
    /// Asks a paused worker to apply its held deletions.
    pub resume: tokio::sync::mpsc::UnboundedSender<()>,
}

pub type MirrorMap = Arc<Mutex<HashMap<String, ActiveMirror>>>;

/// How long a stopped mirror's worker gets before it is aborted.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the operation in progress gets, once a stop is asked, to notice it
/// (a transfer does at its next chunk) and clean up before it is dropped.
const CANCEL_GRACE: Duration = Duration::from_secs(2);

/// Resolves once the mirror is asked to stop (or its entry is gone).
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|asked| *asked).await;
}

/// Whether a stop was asked; for the per-chunk checks.
fn stopping(stop: &watch::Receiver<bool>) -> bool {
    *stop.borrow() || stop.has_changed().is_err()
}

/// Runs `work` unless the mirror is asked to stop. Then `work` gets
/// `CANCEL_GRACE` to see the stop and clean up, and is dropped. `None`: stopped.
async fn unless_stopped<T>(work: impl std::future::Future<Output = T>, stop: &watch::Receiver<bool>) -> Option<T> {
    tokio::pin!(work);
    let mut stop = stop.clone();
    tokio::select! {
        out = &mut work => Some(out),
        _ = stopped(&mut stop) => {
            let _ = tokio::time::timeout(CANCEL_GRACE, &mut work).await;
            None
        }
    }
}

// ---------------------------------------------------------------------------
// IDs + helpers
// ---------------------------------------------------------------------------

/// An id of a mirror or of a preview, unique in this process.
fn next_id(kind: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    format!("{kind}-{ms}-{n}")
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

/// Folder names never mirrored, at any depth (with everything inside).
const EXCLUDED_DIRS: &[&str] = &[".git", "node_modules"];
/// Names never mirrored: system clutter, and vim's write test file.
/// All the default lists are lower case and compared without case: on a disk
/// that ignores case (macOS, Windows) a server's `.GIT/hooks` is `.git/hooks`.
const EXCLUDED_NAMES: &[&str] = &[".ds_store", "thumbs.db", "4913"];
/// Name beginnings: Office lock files, Emacs lock links, GIO's save temporaries.
const EXCLUDED_PREFIXES: &[&str] = &["~$", ".#", ".goutputstream-"];
/// Name endings: editor swap and backup files, downloads in progress, and
/// Solanum's own temporary, part and aside files (F-047).
const EXCLUDED_SUFFIXES: &[&str] =
    &["~", ".swp", ".swo", ".tmp", ".part", ".solanum-tmp", ".solanum-part", ".solanum-old"];

/// True if `rel` (a relative path under the mirror root) is not mirrored. The
/// defaults match whole names, at any folder level (an excluded folder takes
/// what it holds with it); the trash only at the top. User patterns: `*.<ext>`
/// is a suffix, anything else a substring of the relative path.
fn is_excluded(rel: &str, user_excludes: &[String]) -> bool {
    let rel_norm = rel.replace('\\', "/");
    let names: Vec<&str> = rel_norm.split('/').filter(|n| !n.is_empty()).collect();
    if names.first() == Some(&TRASH) {
        return true;
    }
    let default_hit = |name: &&str| {
        let name = name.to_ascii_lowercase();
        EXCLUDED_DIRS.contains(&name.as_str())
            || EXCLUDED_NAMES.contains(&name.as_str())
            || EXCLUDED_PREFIXES.iter().any(|p| name.starts_with(p))
            || EXCLUDED_SUFFIXES.iter().any(|s| name.ends_with(s))
    };
    if names.iter().any(default_hit) {
        return true;
    }
    for p in user_excludes {
        let p = p.trim();
        if p.is_empty() { continue; }
        if let Some(ext) = p.strip_prefix("*.") {
            if rel_norm.ends_with(&format!(".{}", ext)) { return true; }
            continue;
        }
        if rel_norm.contains(p) { return true; }
    }
    false
}

/// The local folder the worker walks and watches, as it is now. On macOS the
/// watcher (FSEvents) reports canonical paths, so a folder reached through a
/// link (`/tmp` is `/private/tmp`) or typed in another case is used under its
/// canonical name, or no event would match it. Elsewhere events come under
/// the watched path as given.
/// It must be one files may be written into (`local_path::mirror_root_problem`,
/// F-008), judged by where it really is: that is what everything works in.
async fn working_root(local: &str) -> Result<Root, String> {
    let given = PathBuf::from(local);
    if !given.is_absolute() {
        return Err(format!("The local folder must be an absolute path: {local}"));
    }
    let root = inside::aside(move || {
        crate::local_path::check_way(&given).map_err(std::io::Error::other)?;
        Root::at(if cfg!(target_os = "macos") { given.canonicalize().unwrap_or(given) } else { given })
    });
    let root = root
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotADirectory => format!("The local path is not a folder: {local}"),
            _ => format!("The local folder cannot be used ({e}): {local}"),
        })?;
    match crate::local_path::mirror_root_problem(root.real()) {
        Some(why) => Err(why),
        None => Ok(root),
    }
}

/// The mirrored folder, open, if it still is the one it was. Kept open, it stays
/// that one also on a file system that makes up its identities (FAT) and may
/// give a folder nobody uses another one.
async fn hold(root: &Root) -> Result<Folder, String> {
    let held = root.clone();
    inside::aside(move || held.hold()).await.map_err(|e| format!("local folder {:?}: {e}", &**root))
}

/// Where the folder the user gave really is, as the window shows it, if that is
/// not what they gave.
fn really_at(root: &Root, given: &str) -> Option<String> {
    let shown = crate::open_guard::shown_path(root.real());
    (Path::new(&shown) != Path::new(given)).then_some(shown)
}

/// Refuse server folders a mirror must not work on (F-008): it must be an
/// absolute path below `/` made of plain names. The local one: `working_root`.
fn check_server_folder(spec: &MirrorSpec) -> Result<(), String> {
    let remote = spec.remote.trim_end_matches('/');
    let plain = remote.split('/').skip(1).all(|c| !c.is_empty() && c != "." && c != "..");
    if !spec.remote.starts_with('/') || remote.is_empty() || !plain || spec.remote.contains('\0') {
        return Err(format!("The server folder must be an absolute path below / made of plain names: {:?}", spec.remote));
    }
    Ok(())
}

/// Translate a local path under `local_root` into the corresponding remote
/// path under `remote_root`. POSIX-style ('/') separators on the remote
/// regardless of host platform.
fn local_to_remote(local: &Path, local_root: &Path, remote_root: &str) -> Option<String> {
    let rel = local.strip_prefix(local_root).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    let trimmed = remote_root.trim_end_matches('/');
    Some(if rel_str.is_empty() {
        trimmed.to_string()
    } else {
        format!("{}/{}", trimmed, rel_str)
    })
}

// ---------------------------------------------------------------------------
// Status + log emission
// ---------------------------------------------------------------------------

/// Where a mirror reports. Built from the `AppHandle` only in `lib.rs`
/// (`mirror_events`), so the mirror runs in tests without the Tauri runtime.
#[derive(Clone)]
pub struct MirrorEvents {
    /// Receives every status change (the `mirror-update-<session>` event).
    pub update: Arc<dyn Fn(&MirrorStatus) + Send + Sync>,
    /// Receives the session id and a log entry (`mirror-log-<session>`).
    pub log: Arc<LogSink>,
}

pub type LogSink = dyn Fn(&str, &MirrorLogEntry<'_>) + Send + Sync;

#[cfg(test)]
impl MirrorEvents {
    /// Reports nowhere.
    pub fn quiet() -> Self {
        MirrorEvents { update: Arc::new(|_: &MirrorStatus| {}), log: Arc::new(|_: &str, _: &MirrorLogEntry<'_>| {}) }
    }
}

async fn emit_update(events: &MirrorEvents, status: &MirrorStatus) {
    (events.update)(status);
}

#[derive(Debug, Clone, Serialize)]
pub struct MirrorLogEntry<'a> {
    pub mirror_id: &'a str,
    pub ts_ms: u128,
    pub level: &'a str,
    pub event: &'a str,
    pub path: Option<String>,
    pub message: Option<String>,
}

fn emit_log(
    events: &MirrorEvents,
    session_id: &str,
    mirror_id: &str,
    level: &str,
    event: &str,
    path: Option<String>,
    message: Option<String>,
) {
    // A server picks names and error texts: each log line keeps them short.
    use crate::sftp_list::{short, MAX_PROBLEM_CHARS};
    let path = path.map(|p| short(&p, MAX_PROBLEM_CHARS));
    let message = message.map(|m| short(&m, MAX_PROBLEM_CHARS));
    let entry = MirrorLogEntry { mirror_id, ts_ms: now_ms(), level, event, path, message };
    (events.log)(session_id, &entry);
}

async fn set_state(events: &MirrorEvents, status: &Arc<Mutex<MirrorStatus>>, new: &str, err: Option<String>) {
    let snapshot = {
        let mut s = status.lock().await;
        s.state = new.into();
        if let Some(e) = err { s.error = Some(e); }
        s.clone()
    };
    emit_update(events, &snapshot).await;
}

// ---------------------------------------------------------------------------
// SFTP helpers
// ---------------------------------------------------------------------------

/// Open a dedicated SFTP session on the SSH handle. Each mirror gets its
/// own subsystem channel so it doesn't contend with the file browser or
/// another mirror task on a shared one. The commands that start a mirror have
/// checked the connection's gate (`refuse_if_terminal_only`); a refusal here
/// only fails this mirror.
async fn open_sftp<H: russh::client::Handler>(handle: &SshHandle<H>) -> Result<SftpSession, String> {
    let channel = crate::ssh_connect::open_feature_channel(handle, &Default::default())
        .await
        .map_err(|e| format!("open session: {}", e))?;
    channel.request_subsystem(true, "sftp").await
        .map_err(|e| format!("request sftp subsystem: {}", e))?;
    crate::new_sftp_session(channel.into_stream()).await
        .map_err(|e| format!("sftp init: {}", e))
}

/// Equivalent of `mkdir -p` over SFTP. Walks the path components and
/// creates each missing intermediate directory. Treats AlreadyExists as
/// success since two mirror tasks may race to create the same parent.
pub(crate) async fn sftp_mkdir_p(sftp: &SftpSession, path: &str) -> Result<(), String> {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').filter(|p| !p.is_empty()).collect();
    let mut cur = String::from("/");
    for p in parts {
        if cur != "/" { cur.push('/'); }
        cur.push_str(p);
        // Stat first so we don't churn through CREATE errors on every level.
        if sftp.metadata(&cur).await.is_ok() { continue; }
        match sftp.create_dir(&cur).await {
            Ok(_) => {}
            Err(e) => {
                // Another transfer may have created it meanwhile. OpenSSH
                // reports that as a bare "Failure", so look again (N-021).
                if sftp.metadata(&cur).await.map(|m| m.is_dir()).unwrap_or(false) { continue; }
                return Err(format!("mkdir {}: {}", cur, e));
            }
        }
    }
    Ok(())
}

/// Upload `local` over `remote` through the shared helper (F-007): a hidden
/// part file beside it, the server file's owner, group and mode kept, a link
/// kept as a link, the part file removed on every error and when a stop is
/// seen between chunks. A server file the helper may only rewrite in place
/// (see `atomic_transfer`) is finished despite a stop, since stopping would
/// cut it short; only a broken connection can leave it partial. A file the
/// server did not have gets the local file's permission bits, as the
/// server's umask allows (owner). The file is sent only if it is still one of
/// the folder's own when it is opened (`inside::open`). `replace` false: a file
/// that appeared at the name since the scan is not replaced. `keep_at`: where
/// the replaced version is kept, a place in the trash, whose folders are made
/// first. Then the server file gets the local modification time (F-046).
/// Answers with the local file's stamp from before it was read (a save made
/// meanwhile differs from it), and what the log says about it.
///
/// Callers run it as a task of its own and, on a stop, stop waiting for it
/// rather than drop it: a dropped future could stop between the renames of
/// a replace and leave the name missing (review of batch 8).
async fn upload_file(
    sftp: &SftpSession,
    root: &Root,
    local: &Path,
    remote: &str,
    replace: bool,
    keep_at: Option<&str>,
    stop: &watch::Receiver<bool>,
) -> Result<(Stamp, Vec<String>), TransferError> {
    let mut notes = Vec::new();
    if let Some((parent, _)) = keep_at.and_then(|at| at.rsplit_once('/')) {
        // Then the rename into it is refused, and the version stays beside the
        // file under a hidden name instead (`replace_remote_file_with`).
        if let Err(e) = sftp_mkdir_p(sftp, parent).await {
            notes.push(format!("the trash cannot take it: {e}"));
        }
    }
    if let Some((parent, _)) = remote.rsplit_once('/') {
        if !parent.is_empty() {
            sftp_mkdir_p(sftp, parent).await?;
        }
    }
    let before = inside::look_async(root, local).await.map_err(|e| format!("local stat {:?}: {}", local, e))?;
    let before = before.filter(|there| there.kind == Kind::File).ok_or_else(|| "no longer a regular file here".to_string())?;
    let options = ReplaceOptions {
        allow_replace: replace,
        keep_mode: true,
        keep_previous: keep_at,
        finish_in_place: true,
    };
    let replaced = atomic_transfer::replace_remote_file_with(sftp, remote, Source::Inside { root, path: local }, &options, &mut |_: u64, _: &[u8]| {
        !stopping(stop)
    })
    .await
    .map_err(|e| match e {
        ReplaceError::Cancelled => TransferError::Failed("stopped".into()),
        ReplaceError::Exists => TransferError::Conflict {
            why: "a server file appeared at this name since the scan and was not replaced; start the mirror again to compare",
            server_time: None,
        },
        ReplaceError::Failed(m) => TransferError::Failed(m),
    })?;
    keep_local_times(sftp, root, local, remote, &before).await;
    notes.extend(upload_notes(&replaced, keep_at.is_some()));
    Ok((Stamp::of(&before), notes))
}

/// A log line's text, with the notes on how it went.
fn with_notes(mut message: String, notes: Vec<String>) -> String {
    for note in notes {
        message.push_str("; ");
        message.push_str(&note);
    }
    message
}

fn unix_secs(time: Option<SystemTime>) -> Option<u32> {
    time?.duration_since(UNIX_EPOCH).ok()?.as_secs().try_into().ok()
}

/// Give the uploaded file the local file's times, so the next start finds it
/// in sync without reading it again (F-046). Only if the local file did not
/// change while it was uploaded: stamping older content with the new time
/// would hide the change from that check. Times only (a SETSTAT with the size
/// would truncate a file that grew). Best effort: a file written in place
/// that belongs to someone else cannot take them, and is then compared by
/// content as before.
async fn keep_local_times(sftp: &SftpSession, root: &Root, local: &Path, remote: &str, before: &Entry) {
    let Ok(Some(after)) = inside::look_async(root, local).await else { return };
    if Stamp::of(&after) != Stamp::of(before) {
        return;
    }
    let Some(mtime) = unix_secs(before.modified) else { return };
    let mut times = FileAttributes::empty();
    times.atime = Some(unix_secs(before.accessed).unwrap_or(mtime));
    times.mtime = Some(mtime);
    let _ = sftp.set_metadata(remote, times).await;
}

/// What the log says about how an upload replaced the server file.
/// `keeping`: the previous version was to be kept in the trash.
fn upload_notes(replaced: &Replaced, keeping: bool) -> Vec<String> {
    let mut notes = Vec::new();
    match replaced {
        Replaced::KeptPrevious { at } => notes.push(format!("the previous server version is kept as {at}")),
        Replaced::InPlace(why) => {
            notes.push(format!("written in place because {why}"));
            if keeping {
                notes.push("the previous server version could not be kept".into());
            }
        }
        Replaced::Renamed | Replaced::MovedAside { .. } if keeping => {
            notes.push("the previous server version could not be moved to the trash".into());
        }
        _ => {}
    }
    notes.extend(replaced.note());
    notes
}

/// Where a soft delete, or an initial sync replacing a server file, puts the
/// server's version: `<root>/.solanum-trash/<stamp>/<relative path>`.
fn trash_path(remote_root: &str, stamp: u128, rel: &str) -> String {
    format!("{}/{}/{}/{}", remote_root.trim_end_matches('/'), TRASH, stamp, rel)
}

const TRASH: &str = ".solanum-trash";

/// Where the local file `rel` goes under `root`, for a download
/// (`local_path::place_below`).
async fn local_target_for_write(root: &Root, rel: &str, rules: &Arc<Rules>) -> Result<(Folder, OsString), String> {
    let (root, rel, rules) = (root.clone(), rel.to_string(), Arc::clone(rules));
    let placed = inside::aside(move || Ok(place_below(&root.hold()?, root.real(), &rel, &rules))).await;
    placed.map_err(|e| e.to_string())?.map_err(|no| no.why())
}

/// Stream a remote file down into a local path through `LocalPart`
/// (F-047): a part file beside the target, removed on any error and on a
/// stop, renamed into place only when complete. Only a regular file is
/// downloaded (following a server link), and never more than the size it
/// had when it was looked at: a link to `/dev/zero` must not fill the disk,
/// and a file that grew meanwhile is refused rather than written cut short.
/// `target`: the open folder and the name `local_target_for_write` gave, so that
/// a folder swapped for a link meanwhile gets nothing.
/// `over`: the local file it was decided about, which is replaced ("↓ mod")
/// only while it still is that very file; `None`: there was none, and one that
/// appeared meanwhile is kept and the download refused. The local file has the
/// server's mtime from the moment it is there, so the next start does not see
/// it as "newer". Answers with the stamp of what is there now.
async fn sftp_download_file(
    sftp: &SftpSession,
    remote: &str,
    (folder, name): (Folder, OsString),
    over: Option<Exact>,
    stop: &watch::Receiver<bool>,
) -> Result<Stamp, TransferError> {
    let attr = sftp.metadata(remote).await
        .map_err(|e| format!("sftp stat {}: {}", remote, e))?;
    if attr.permissions.is_some() && !attr.is_regular() {
        return Err(TransferError::Failed("not a regular file on the server".into()));
    }
    let size = attr.size.ok_or_else(|| "the server does not report the file's size".to_string())?;
    let mut handle = sftp.open(remote).await
        .map_err(|e| format!("sftp open {}: {}", remote, e))?;
    let local = folder.path().join(&name);
    let mut part = atomic_transfer::LocalPart::create(folder, &name, over).await
        .map_err(|e| format!("local create {:?}: {}", local, e))?;
    let mut buf = vec![0u8; atomic_transfer::CHUNK];
    let mut received: u64 = 0;
    loop {
        let n = handle.read(&mut buf).await.map_err(|e| format!("sftp read: {}", e))?;
        if n == 0 { break; }
        received += n as u64;
        if received > size {
            return Err(TransferError::Failed("the server file grew while it was downloaded; nothing was written".into()));
        }
        if stopping(stop) { return Err(TransferError::Failed("stopped".into())); }
        part.write(&buf[..n]).await.map_err(|e| format!("local write: {}", e))?;
    }
    part.commit_over(over, attr.mtime).await.map_err(|e| match e {
        CommitOverError::Changed => TransferError::Conflict {
            why: "changed here since it was compared: both versions are kept",
            server_time: attr.mtime,
        },
        CommitOverError::Gone => TransferError::Conflict {
            why: "deleted here since it was compared: the server's version is kept",
            server_time: attr.mtime,
        },
        CommitOverError::Commit(CommitError::Exists) => TransferError::Conflict {
            why: "a file appeared here meanwhile: both versions are kept",
            server_time: attr.mtime,
        },
        CommitOverError::Commit(CommitError::Io(m)) => TransferError::Failed(format!("local rename {:?}: {}", local, m)),
    })
}

/// Why a transfer did not land.
#[derive(Debug)]
enum TransferError {
    /// What is here is not what its download was decided about any more, or the
    /// server has a file where an upload was to make one: both versions stay.
    Conflict { why: &'static str, server_time: Option<u32> },
    Failed(String),
}

impl std::fmt::Display for TransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict { why, .. } => f.write_str(why),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl From<String> for TransferError {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

/// Move the server copy of `rel` to `<remote_root>/.solanum-trash/<stamp>/<rel>`
/// (F-047: the relative path is kept, so it can be put back where it was).
/// Cheaper than a delete and recoverable without server-side support.
/// `Ok(false)`: it was not there (a folder moved earlier in the same batch
/// took it along).
async fn sftp_soft_delete(sftp: &SftpSession, remote_root: &str, rel: &str, stamp: u128) -> Result<bool, String> {
    let target = format!("{}/{}", remote_root.trim_end_matches('/'), rel);
    let dest = trash_path(remote_root, stamp, rel);
    if let Some((parent, _)) = dest.rsplit_once('/') {
        sftp_mkdir_p(sftp, parent).await?;
    }
    match sftp.rename(&target, &dest).await {
        Ok(()) => Ok(true),
        Err(e) if atomic_transfer::is_not_found(&e) => Ok(false),
        Err(e) => Err(format!("sftp soft-delete {}: {}", target, e)),
    }
}

/// Remove the server copy for good. A folder is removed only once empty
/// (its children come first in a batch); a link is removed, not followed.
/// `Ok(false)`: it was not there.
async fn sftp_hard_delete(sftp: &SftpSession, target: &str) -> Result<bool, String> {
    // OpenSSH answers `remove` on a folder with a bare "Failure" (N-022),
    // so look at what is there first.
    let meta = match sftp.symlink_metadata(target).await {
        Ok(m) => m,
        Err(e) if atomic_transfer::is_not_found(&e) => return Ok(false),
        Err(e) => return Err(format!("stat {}: {}", target, e)),
    };
    if meta.file_type().is_dir() {
        sftp.remove_dir(target).await.map_err(|e| format!("rmdir {}: {}", target, e))?;
    } else {
        sftp.remove_file(target).await.map_err(|e| format!("rm {}: {}", target, e))?;
    }
    Ok(true)
}

/// The order a batch of watcher events is applied in. Soft delete: parents
/// first, so a removed folder moves to the trash in one rename, its children
/// with it. Hard delete: children first, so a folder is empty when it goes.
fn order_batch(paths: &mut [PathBuf], soft_delete: bool) {
    paths.sort_by(|a, b| depth_order(a, b, soft_delete));
}

fn depth_order(a: &Path, b: &Path, soft_delete: bool) -> std::cmp::Ordering {
    let by_depth = a.components().count().cmp(&b.components().count());
    (if soft_delete { by_depth } else { by_depth.reverse() }).then_with(|| a.cmp(b))
}

// ---------------------------------------------------------------------------
// Content comparison
// ---------------------------------------------------------------------------
//
// rsync's default "quick check" treats two files as equal when both their
// size and mtime match. That's wrong in the strict sense — a file edited
// in-place that preserves its size and gets `touch -m`-ed back to the old
// mtime would slip through — but it's correct in every practical scenario
// and cheap. For the cases where the quick check *can't* decide (same
// size, different mtimes) we fall back to a full SHA-256 of both sides
// so we don't get fooled by a server with skewed clocks or an editor
// that touches mtime without changing content.
//
// Different sizes always mean different content; we don't bother hashing.
// "Newer wins" is then a stable rule for picking the direction of the
// transfer.

enum CompareResult {
    Identical,
    LocalNewer,
    RemoteNewer,
}

async fn local_sha256(root: &Root, path: &Path) -> Result<[u8; 32], String> {
    let mut f = inside::open_async(root, path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).await.map_err(|e| format!("local read: {}", e))?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// The server file's SHA-256, read no further than its listed `size`: a
/// server that keeps sending would keep the scan hashing (A-002), so more
/// than listed is an error (that path is then left alone).
async fn sftp_sha256(sftp: &SftpSession, remote: &str, size: u64) -> Result<[u8; 32], String> {
    let mut h = sftp.open(remote).await
        .map_err(|e| format!("sftp open {}: {}", remote, e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut read: u64 = 0;
    loop {
        let n = h.read(&mut buf).await.map_err(|e| format!("sftp read: {}", e))?;
        if n == 0 { break; }
        read = read.saturating_add(n as u64);
        if read > size {
            return Err(format!("{} is longer than the {} bytes the server listed", remote, size));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

async fn compare_files(
    sftp: &SftpSession,
    root: &Root,
    local: &Path,
    remote: &str,
    here: &Entry,
    remote_attr: &FileAttributes,
) -> Result<CompareResult, String> {
    let local_size = here.len;
    let remote_size = remote_attr.size.unwrap_or(0);
    let local_secs = here.modified
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs()).unwrap_or(0);
    let remote_secs = remote_attr.mtime.map(|t| t as u64).unwrap_or(0);

    if local_size != remote_size {
        return Ok(if local_secs >= remote_secs { CompareResult::LocalNewer }
                  else { CompareResult::RemoteNewer });
    }
    // Same size, same mtime → call it equal. Empty files we also call equal
    // because the hash is degenerate and would just confirm what we know.
    if local_secs == remote_secs {
        return Ok(CompareResult::Identical);
    }
    // Same size, different mtime — the only ambiguous bucket. Hash both
    // sides and trust the digests. If they actually match, the difference
    // was clock drift / a metadata-only touch and there's nothing to move.
    let lh = local_sha256(root, local).await?;
    let rh = sftp_sha256(sftp, remote, remote_size).await?;
    if lh == rh {
        return Ok(CompareResult::Identical);
    }
    Ok(if local_secs >= remote_secs { CompareResult::LocalNewer }
       else { CompareResult::RemoteNewer })
}

// ---------------------------------------------------------------------------
// Dry-run: walk both trees and report what to move
// ---------------------------------------------------------------------------

pub async fn dry_run<H: russh::client::Handler>(
    handle: SshHandle<H>,
    spec: MirrorSpec,
) -> Result<(DryRunReport, Preview), String> {
    check_server_folder(&spec)?;
    let root = working_root(&spec.local).await?;
    let _held = hold(&root).await?;
    let sftp = open_sftp(&handle).await?;
    let mut scan = scan_trees(&sftp, &root, &spec, None).await?;
    let known = std::mem::take(&mut scan.known);
    let replaced = known.into_iter().filter_map(|(rel, file)| if let Known::Theirs(here) = file { Some((rel, here)) } else { None }).collect();
    let really = really_at(&root, &spec.local);
    Ok((DryRunReport::of(scan, next_id("pre"), really), Preview { spec, seen: Seen { root, replaced } }))
}

/// The LOCAL tree from `dir` down, folder by folder (`walk_folder`): not one inside
/// the other, which a tree without end would turn into a crash.
async fn walk_local(
    root: &Root,
    dir: &Path,
    spec: &MirrorSpec,
    sftp: &SftpSession,
    previewed: Option<&Listed>,
    scan: &mut Scan,
) -> Result<(), String> {
    let mut folders = vec![dir.to_path_buf()];
    while let Some(dir) = folders.pop() {
        folders.extend(walk_folder(root, &dir, spec, sftp, previewed, scan).await?);
    }
    Ok(())
}

/// Whether the folder at `rel` is further down than any walk goes, here and on the
/// server: each one is reached from the top anew.
fn too_deep(rel: &str) -> bool {
    rel.matches('/').count() >= crate::sftp_list::MAX_WALK_DEPTH
}

/// One folder of the LOCAL tree; answers with those in it. For each file we ask compare_files
/// whether the remote copy is missing / equal / newer / older, then pick a
/// direction using the mirror's `conflict_resolution` setting. Every
/// visited rel path goes into `known` so walk_remote can identify which
/// remote files weren't covered here and need a download-new entry.
/// `scanned` increments once per file visited (for progress UI). Only "no
/// such file" makes a server file missing; any other failure leaves that
/// path (or folder) alone and records a problem (F-046). The root itself
/// failing to list is an error. `previewed`: see `scan_trees`.
async fn walk_folder(
    root: &Root,
    dir: &Path,
    spec: &MirrorSpec,
    sftp: &SftpSession,
    previewed: Option<&Listed>,
    scan: &mut Scan,
) -> Result<Vec<PathBuf>, String> {
    let MirrorSpec { remote: remote_root, excludes, conflict_resolution, .. } = spec;
    let dir_rel = rel_of(root, dir);
    let is_root = dir_rel.is_empty();
    // Its turn may come long after it was seen, so the way to it is gone anew.
    let listed = inside::aside({
        let (root, dir) = (root.clone(), dir.to_path_buf());
        move || {
            let folder = inside::folder(&root, &dir)?;
            // The names read before an error are looked at all the same.
            let (mut names, mut cut) = (Vec::new(), None);
            for name in folder.names()? {
                match name {
                    Ok(name) => names.push(name),
                    Err(e) => cut = Some(e),
                }
            }
            Ok((Arc::new(folder), names, cut))
        }
    });
    let (folder, names, cut) = match listed.await {
        Ok(listed) => listed,
        Err(e) if is_root => return Err(format!("read_dir {:?}: {}", dir, e)),
        Err(e) => {
            scan.problem(&dir_rel, format!("could not list the local folder: {e}"));
            scan.blind.insert(dir_rel);
            return Ok(Vec::new());
        }
    };
    scan.folders.extend(folder.id().map(|id| (dir_rel.clone(), id)));
    match cut {
        None => {}
        Some(e) if is_root => return Err(format!("read_dir {:?}: {}", dir, e)),
        Some(e) => {
            scan.problem(&dir_rel, format!("could not list the local folder: {e}"));
            scan.blind.insert(dir_rel);
        }
    }
    let mut folders = Vec::new();
    for name in names {
        let path = dir.join(&name);
        let rel = rel_of(root, &path);
        if is_excluded(&rel, excludes) { continue; }
        if !names_itself(root, &path, &rel) {
            scan.problem(&as_named(root, &path), NOT_ON_THE_SERVER);
            continue;
        }
        let looked = inside::aside({
            let folder = Arc::clone(&folder);
            move || folder.look(&name)
        });
        let there = match looked.await {
            Ok(there) => there,
            Err(e) => {
                scan.problem(&rel, format!("could not read the local file's details: {e}"));
                scan.known.insert(rel, Known::LeftAlone);
                continue;
            }
        };
        match there.kind {
            Kind::File => {}
            Kind::Folder if too_deep(&rel) => {
                scan.problem(&rel, "too many folders inside each other");
                scan.blind.insert(rel);
                continue;
            }
            Kind::Folder => {
                folders.push(path);
                continue;
            }
            Kind::Link | Kind::Other => continue,
        }
        scan.scanned = scan.scanned.saturating_add(1);
        let remote_path = match local_to_remote(&path, root, remote_root) {
            Some(r) => r, None => continue,
        };
        scan.known.insert(rel.clone(), Known::LeftAlone);
        let here = Stamp::of(&there);
        let size = there.len;
        let remote_attr = match sftp.metadata(&remote_path).await {
            Ok(attr) => Some(attr),
            Err(e) if atomic_transfer::is_not_found(&e) => None,
            Err(e) => {
                // Permission denied, a timeout, ...: not proof that it is
                // missing, so nothing is uploaded over it.
                scan.problem(&rel, format!("could not check the server copy: {e}"));
                continue;
            }
        };
        let (action, known) = match remote_attr {
            // Missing on the other side is never a conflict — copy across.
            None => ("upload-new", Known::New(here)),
            Some(attr) => {
                let cmp = match compare_files(sftp, root, &path, &remote_path, &there, &attr).await {
                    Ok(cmp) => cmp,
                    Err(e) => {
                        scan.problem(&rel, format!("could not compare: {e}"));
                        continue;
                    }
                };
                match cmp {
                    CompareResult::Identical => {
                        scan.known.insert(rel, Known::Same(here));
                        continue;
                    }
                    // Same-content cases that *do* differ — pick a side per mode.
                    CompareResult::LocalNewer | CompareResult::RemoteNewer => {
                        let local_wins = match conflict_resolution.as_str() {
                            "remote" => false,
                            "newer"  => matches!(cmp, CompareResult::LocalNewer),
                            _        => true,  // "local" or unknown → safe default
                        };
                        let now = Exact::of(&there);
                        if local_wins {
                            ("upload-modified", Known::Ours(here))
                        } else if let Some(why) = not_as_previewed(previewed, &rel, now) {
                            scan.problem(&rel, why);
                            scan.known.insert(rel, Known::Conflict(attr.mtime));
                            continue;
                        } else {
                            ("download-modified", Known::Theirs(now))
                        }
                    }
                }
            }
        };
        scan.known.insert(rel.clone(), known);
        scan.add(rel, size, action);
    }
    Ok(folders)
}

/// Recursive walk over the remote tree via SFTP. walk_local already
/// covered every file that exists locally (and chose Identical / upload /
/// download for it via compare_files). All that's left for walk_remote is
/// the remote-only files: anything whose rel path isn't in `known` is a
/// file the local tree doesn't have, so it becomes a download-new entry.
///
/// A missing remote root is treated as "nothing to do" rather than an
/// error — the user may legitimately be mirroring into a fresh remote
/// path that the upload pass will create. Any other listing failure is a
/// problem (that folder's server-only files are not downloaded). The trash
/// is excluded (`is_excluded`), so the soft-delete archive never gets
/// dragged back into the local tree.
async fn walk_remote(
    sftp: &SftpSession,
    remote_root: &str,
    remote_dir: &str,
    excludes: &[String],
    scan: &mut Scan,
    depth: usize,
) -> Result<(), String> {
    use crate::sftp_list::{self, ListError};
    let trimmed_root = remote_root.trim_end_matches('/').to_string();
    let prefix = format!("{}/", trimmed_root);
    let rel_dir = remote_dir.strip_prefix(&prefix).unwrap_or("").to_string();
    // The whole walk shares one budget and a depth (A-002): past them it
    // stops with an error, and the mirror does not start.
    if depth > sftp_list::MAX_WALK_DEPTH {
        return Err(sftp_list::walk_too_large(remote_root));
    }
    let listing = match sftp_list::list_dir(sftp, remote_dir, Some(&mut scan.budget)).await {
        Ok(listing) => listing,
        Err(ListError::Sftp(e)) if remote_dir == remote_root && atomic_transfer::is_not_found(&e) => return Ok(()),
        Err(ListError::WalkTooLarge) => return Err(sftp_list::walk_too_large(remote_root)),
        Err(e) => {
            scan.problem(&rel_dir, format!("could not list the server folder: {}", e.describe(remote_dir)));
            scan.unlisted.insert(rel_dir);
            return Ok(());
        }
    };
    // Listed only in part: that folder is left alone, as any folder it could
    // not list.
    if let Some(cut) = listing.cut {
        scan.problem(&rel_dir, format!("the server folder was listed only in part: {}", cut.describe()));
        scan.unlisted.insert(rel_dir);
        return Ok(());
    }
    for entry in listing.entries {
        let name = entry.file_name();
        let remote_path = format!("{}/{}", remote_dir.trim_end_matches('/'), name);
        let rel = remote_path.strip_prefix(&prefix)
            .unwrap_or(remote_path.as_str())
            .to_string();
        // Skip any entry whose name isn't a single plain component. A hostile
        // SFTP server can return `../../x` or `..\x`; that rel path later feeds
        // local_root.join(...) in the transfer pool and would escape the mirror
        // root (zip-slip → arbitrary local write). See is_safe_dir_entry_name.
        // With a backslash it would lead to another server file (`names_itself`).
        if !crate::is_safe_dir_entry_name(&name) || name.contains('\\') {
            if name != "." && name != ".." {
                scan.problem(&rel, "the name cannot be used for a local file here");
                // Its folder stays, should it be deleted here.
                scan.known.insert(rel, Known::LeftAlone);
            }
            continue;
        }
        if is_excluded(&rel, excludes) { continue; }

        if entry.file_type().is_dir() {
            Box::pin(walk_remote(sftp, remote_root, &remote_path, excludes, scan, depth + 1)).await?;
            continue;
        }
        scan.scanned = scan.scanned.saturating_add(1);
        // walk_local already decided this file's fate — don't double-emit. Nor
        // one the server lists twice.
        if scan.known.contains_key(&rel) { continue; }
        scan.known.insert(rel.clone(), Known::LeftAlone);
        let size = entry.metadata().size.unwrap_or(0);
        scan.add(rel, size, "download-new");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Public entry — start_mirror
// ---------------------------------------------------------------------------

/// `seen`: what the preview this start confirms saw of the local folder: the
/// mirror works on that folder and no other, and replaces no other local file
/// than it listed. `None`, in tests: there was none, and the scan decides alone.
pub async fn start<H: russh::client::Handler + 'static>(
    events: MirrorEvents,
    session_id: String,
    handle: SshHandle<H>,
    map: MirrorMap,
    spec: MirrorSpec,
    seen: Option<Seen>,
) -> Result<String, String> {
    let id = next_id("mir");
    check_server_folder(&spec)?;
    let seen = match seen {
        Some(Seen { root, replaced }) => (root, Some(replaced)),
        None => (working_root(&spec.local).await?, None),
    };

    let status = MirrorStatus {
        id: id.clone(),
        session_id: session_id.clone(),
        local: spec.local.clone(),
        remote: spec.remote.clone(),
        state: "starting".into(),
        queue_depth: 0,
        uploaded: 0,
        downloaded: 0,
        deleted: 0,
        scanned: 0,
        transfer_total: 0,
        transfer_done: 0,
        last_event_ms: now_ms(),
        error: None,
        held_deletes: 0,
        pause_reason: None,
    };
    let status_arc = Arc::new(Mutex::new(status.clone()));
    let (stop_tx, stop_rx) = watch::channel(false);
    let (resume_tx, resume_rx) = tokio::sync::mpsc::unbounded_channel();

    emit_update(&events, &status).await;
    emit_log(&events, &session_id, &id, "info", "start",
             Some(spec.local.clone()),
             Some(format!("Mirror starting → {}", spec.remote)));

    let events_t = events.clone();
    let session_t = session_id.clone();
    let status_t = Arc::clone(&status_arc);
    let map_t = Arc::clone(&map);
    let id_t = id.clone();
    let spec_t = spec.clone();
    // Locked from spawn to insert: a worker that ends at once removes its own
    // entry, which must be there by then (N-019).
    let mut mirrors = map.lock().await;
    let join = tauri::async_runtime::spawn(async move {
        let res = run_mirror(events_t.clone(), session_t.clone(), id_t.clone(), handle,
                              spec_t, seen, Arc::clone(&status_t), Signals { stop: stop_rx, resume: resume_rx }).await;
        match res {
            Ok(()) => {
                set_state(&events_t, &status_t, "stopped", None).await;
                emit_log(&events_t, &session_t, &id_t, "info", "stopped", None, None);
            }
            Err(e) => {
                emit_log(&events_t, &session_t, &id_t, "error", "fatal", None, Some(e.clone()));
                set_state(&events_t, &status_t, "error", Some(e)).await;
            }
        }
        map_t.lock().await.remove(&id_t);
    });
    mirrors.insert(id.clone(), ActiveMirror {
        status: Arc::clone(&status_arc),
        stop: stop_tx,
        join: Mutex::new(Some(join)),
        events,
        resume: resume_tx,
    });
    Ok(id)
}

/// Resume a mirror paused by the mass-delete guard: its held deletions are
/// applied (each checked again).
pub async fn resume(map: &MirrorMap, id: &str) -> Result<(), String> {
    let map = map.lock().await;
    let m = map.get(id).ok_or_else(|| format!("no mirror {}", id))?;
    if m.status.lock().await.state != "paused" {
        return Err("This mirror is not paused.".into());
    }
    m.resume.send(()).map_err(|_| "The mirror has stopped.".to_string())
}

/// Stop one mirror; returns within `STOP_TIMEOUT` (plus the abort) whatever
/// the worker is waiting on.
pub async fn stop(map: &MirrorMap, id: &str) -> Result<(), String> {
    let entry = map.lock().await.remove(id).ok_or_else(|| format!("no mirror {}", id))?;
    stop_entries(vec![entry], STOP_TIMEOUT).await;
    Ok(())
}

/// Signal every entry, wait for all of them under one deadline (no map lock is
/// held: the entries were taken out of it), then abort the ones still running
/// and report them stopped, which they could not do themselves.
async fn stop_entries(entries: Vec<ActiveMirror>, wait: Duration) {
    let mut running = Vec::new();
    for m in entries {
        m.stop.send_replace(true);
        let join = m.join.lock().await.take();
        if let Some(join) = join {
            running.push((m, join));
        }
    }
    let deadline = tokio::time::Instant::now() + wait;
    for (m, mut join) in running {
        if tokio::time::timeout_at(deadline, &mut join).await.is_err() {
            join.abort();
            let snapshot = {
                let mut s = m.status.lock().await;
                s.state = "stopped".into();
                s.clone()
            };
            (m.events.update)(&snapshot);
        }
    }
}

pub async fn list(map: &MirrorMap, session_id: Option<&str>) -> Vec<MirrorStatus> {
    let map = map.lock().await;
    let mut out = Vec::new();
    for m in map.values() {
        let s = m.status.lock().await;
        if let Some(sid) = session_id { if s.session_id != sid { continue; } }
        out.push(s.clone());
    }
    out
}

/// Stop every mirror (the profile is being closed): signal them all, wait at
/// most `wait` for each worker, then abort the ones still running. The map
/// lock is not held while waiting.
pub async fn stop_all_within(map: &MirrorMap, wait: Duration) {
    let mirrors: Vec<ActiveMirror> = map.lock().await.drain().map(|(_, m)| m).collect();
    stop_entries(mirrors, wait).await;
}

/// Stop a session's mirrors (disconnect, reconnect, lost connection), all at
/// once and within `STOP_TIMEOUT`.
pub async fn stop_all_for_session(map: &MirrorMap, session_id: &str) {
    let entries = {
        let mut map = map.lock().await;
        let mut ids = Vec::new();
        for (id, m) in map.iter() {
            if m.status.lock().await.session_id == session_id {
                ids.push(id.clone());
            }
        }
        ids.iter().filter_map(|id| map.remove(id)).collect::<Vec<_>>()
    };
    stop_entries(entries, STOP_TIMEOUT).await;
}

// ---------------------------------------------------------------------------
// Worker: initial sync + watcher
// ---------------------------------------------------------------------------

/// What the worker is told while it runs.
struct Signals {
    /// `true`: stop.
    stop: watch::Receiver<bool>,
    /// Apply the deletions held by the mass-delete guard.
    resume: tokio::sync::mpsc::UnboundedReceiver<()>,
}

async fn run_mirror<H: russh::client::Handler>(
    app: MirrorEvents,
    session_id: String,
    mirror_id: String,
    handle: SshHandle<H>,
    spec: MirrorSpec,
    (local_root, previewed): (Root, Option<Listed>),
    status: Arc<Mutex<MirrorStatus>>,
    signals: Signals,
) -> Result<(), String> {
    let Signals { stop, resume: mut resume_rx } = signals;
    // Until the watcher has it; for longer, a stick could not be removed.
    let Some(held) = unless_stopped(hold(&local_root), &stop).await else { return Ok(()) };
    let held = held?;
    // Shared so the parallel transfer pool can hold references concurrently.
    // SftpSession is internally async-safe — concurrent ops multiplex over
    // request IDs on the same channel.
    let Some(sftp) = unless_stopped(open_sftp(&handle), &stop).await else { return Ok(()) };
    let sftp = Arc::new(sftp?);

    // --- Scan phase: walk both sides, decide what moves where -----------------
    // Separate from initial-sync state so a big tree doesn't look hung while
    // compare_files chews through SFTP metadata + hash compares.
    set_state(&app, &status, "scanning", None).await;
    emit_log(&app, &session_id, &mirror_id, "info", "scan-start",
             Some(spec.local.clone()), None);
    // The scan only reads, so dropping it at a stop leaves nothing behind.
    let Some(scan) = unless_stopped(scan_trees(&sftp, &local_root, &spec, previewed.as_ref()), &stop).await else { return Ok(()) };
    drop(previewed);
    let Scan { entries: work, total, scanned, problems, more_problems, mut known, folders, blind, unlisted, .. } = scan?;
    let (skipped, left_alone) = Scan::left_alone(&problems, more_problems);
    for (path, reason) in skipped {
        emit_log(&app, &session_id, &mirror_id, "warn", "scan-skip", path, Some(reason));
    }
    {
        let mut s = status.lock().await;
        s.scanned = scanned;
        s.transfer_total = work.len() as u32;
        s.transfer_done = 0;
    }
    emit_update(&app, &status.lock().await.clone()).await;
    emit_log(&app, &session_id, &mirror_id, "info", "scan-done", None,
             Some(format!("scanned {} files, {} to transfer ({} bytes), {} left alone",
                          scanned, work.len(), total, left_alone)));

    // --- Transfer phase: parallel pool of N workers sharing one SFTP channel.
    // Big speedup on high-latency links because while one transfer is waiting
    // on packet round-trips, the others can be writing/reading.
    if !work.is_empty() {
        set_state(&app, &status, "initial-sync", None).await;
        const PARALLEL: usize = 4;
        let mut set: JoinSet<(DryRunEntry, Result<(Stamp, Vec<String>), TransferError>, bool)> = JoinSet::new();
        let mut iter = work.into_iter();
        // One trash folder for everything this initial sync replaces.
        let stamp = now_ms();
        let rules = inside::aside(|| Ok(Arc::new(Rules::here()))).await.map_err(|e| e.to_string())?;

        let spawn_one = |js: &mut JoinSet<_>, entry: DryRunEntry, known: &HashMap<String, Known>| {
            let is_download = entry.action.starts_with("download-");
            // The local file a download was decided about: it replaces no other.
            let over = match known.get(&entry.path) {
                Some(Known::Theirs(here)) => Some(*here),
                _ => None,
            };
            let sftp = Arc::clone(&sftp);
            let stop = stop.clone();
            let (local_root, rules) = (local_root.clone(), Arc::clone(&rules));
            let remote_root = spec.remote.clone();
            // Owner decision (F-007): with soft delete on, a server file the
            // initial sync replaces goes to the trash instead of away. A file
            // the scan found missing is never replaced: one that appeared
            // meanwhile is left alone.
            let replace = entry.action == "upload-modified";
            let keep = spec.soft_delete && replace;
            js.spawn(async move {
                let local_path = local_path_of(&local_root, &entry.path);
                let remote_path = match local_to_remote(&local_path, &local_root, &remote_root) {
                    Some(r) => r,
                    None => return (entry, Err(TransferError::Failed("path mapping failed".into())), is_download),
                };
                let res = if is_download {
                    match local_target_for_write(&local_root, &entry.path, &rules).await {
                        Ok(target) => {
                            let landed = sftp_download_file(&sftp, &remote_path, target, over, &stop).await;
                            landed.map(|stamp| (stamp, Vec::new()))
                        }
                        Err(e) => Err(TransferError::Failed(e)),
                    }
                } else {
                    let keep_at = keep.then(|| trash_path(&remote_root, stamp, &entry.path));
                    upload_file(&sftp, &local_root, &local_path, &remote_path, replace, keep_at.as_deref(), &stop).await
                };
                (entry, res, is_download)
            });
        };

        // Prime the pool.
        for _ in 0..PARALLEL {
            if let Some(e) = iter.next() { spawn_one(&mut set, e, &known); } else { break; }
        }

        let mut stop_wait = stop.clone();
        while !set.is_empty() {
            // Race the stop signal against the next transfer finishing. On
            // stop the transfers see it at their next chunk and remove their
            // partial files; the pool gets CANCEL_GRACE for that. Whatever
            // is still running then is left to finish on its own, never
            // aborted: an abort could land between the renames of a replace
            // or in the middle of a file written in place.
            let joined = tokio::select! {
                _ = stopped(&mut stop_wait) => {
                    let _ = tokio::time::timeout(CANCEL_GRACE, async { while set.join_next().await.is_some() {} }).await;
                    set.detach_all();
                    return Ok(());
                }
                j = set.join_next() => j,
            };
            let Some(joined) = joined else { break };
            let (entry, res, is_download) = match joined {
                Ok(t) => t,
                Err(je) => {
                    // A panicked / cancelled worker — log it so the UI
                    // counters and the user can see that the slot was
                    // wasted, otherwise the pool would silently chew
                    // through the worklist with the success bar lying.
                    // `transfer_done` advances so the progress bar still
                    // hits 100% when the queue drains.
                    {
                        let mut s = status.lock().await;
                        s.transfer_done = s.transfer_done.saturating_add(1);
                    }
                    emit_update(&app, &status.lock().await.clone()).await;
                    emit_log(&app, &session_id, &mirror_id, "error",
                             "worker-crash", None,
                             Some(format!("Mirror worker panicked / was cancelled: {}", je)));
                    if let Some(e) = iter.next() { spawn_one(&mut set, e, &known); }
                    continue;
                }
            };
            match res {
                Ok((stamp, notes)) => {
                    if is_download {
                        known.insert(entry.path.clone(), Known::Downloaded(stamp));
                    } else if let Some(file) = known.get_mut(&entry.path) {
                        file.uploaded(stamp);
                    }
                    {
                        let mut s = status.lock().await;
                        if is_download {
                            s.downloaded = s.downloaded.saturating_add(1);
                        } else {
                            s.uploaded = s.uploaded.saturating_add(1);
                        }
                        s.transfer_done = s.transfer_done.saturating_add(1);
                        s.last_event_ms = now_ms();
                    }
                    emit_update(&app, &status.lock().await.clone()).await;
                    let message = with_notes(format!("{} ({} bytes)", entry.action, entry.size), notes);
                    emit_log(&app, &session_id, &mirror_id, "info",
                             if is_download { "download" } else { "upload" },
                             Some(entry.path.clone()),
                             Some(message));
                }
                Err(e) => {
                    {
                        let mut s = status.lock().await;
                        s.transfer_done = s.transfer_done.saturating_add(1);
                    }
                    emit_update(&app, &status.lock().await.clone()).await;
                    let (level, event, why) = match e {
                        TransferError::Conflict { why, server_time } => {
                            known.insert(entry.path.clone(), Known::Conflict(server_time));
                            ("warn", "conflict", why.to_string())
                        }
                        TransferError::Failed(why) => ("error", if is_download { "download-fail" } else { "upload-fail" }, why),
                    };
                    emit_log(&app, &session_id, &mirror_id, level, event, Some(entry.path.clone()), Some(why));
                }
            }
            // Refill the slot the finished task vacated.
            if let Some(e) = iter.next() { spawn_one(&mut set, e, &known); }
        }
    }

    // --- Watcher phase ---
    // notify-debouncer-mini uses std::sync::mpsc. Bridge into a tokio
    // channel so the async loop can `select!` cleanly with stop_rx.
    let (raw_tx, raw_rx) = std::sync::mpsc::channel();
    let (tok_tx, mut tok_rx) = tokio::sync::mpsc::channel::<Vec<PathBuf>>(256);
    // Arming walks the whole tree and returns once every folder is watched
    // (notify's inotify backend): on a blocking thread, not an async worker.
    let root = local_root.to_path_buf();
    let debouncer = tokio::task::spawn_blocking(move || {
        let mut debouncer = new_debouncer(Duration::from_millis(500), raw_tx).map_err(|e| format!("debouncer init: {}", e))?;
        debouncer.watcher().watch(&root, RecursiveMode::Recursive).map_err(|e| format!("watch {:?}: {}", root, e))?;
        Ok::<_, String>(debouncer)
    })
    .await
    .map_err(|e| format!("watch {:?}: {}", &*local_root, e))??;
    // A Stop or a lock came while it armed: end without saying watching (the
    // stop is reported once, by whoever ends the worker).
    if stopping(&stop) {
        return Ok(());
    }
    // Only now: a change made after the window says "watching" must be seen
    // (reported before the watch was armed, a deletion made at once was lost
    // on a loaded machine: A-010's mirror test).
    set_state(&app, &status, "watching", None).await;
    // Forward loop runs on the blocking pool; std::mpsc::recv blocks. Keep
    // the JoinHandle so we can await it on the way out — without this the
    // task was abandoned, racing with the next mirror's spawn_blocking and
    // (more importantly) keeping the watcher OS handle alive for the brief
    // window between debouncer-drop and OS-cleanup.
    let session_for_forward = session_id.clone();
    let mirror_for_forward = mirror_id.clone();
    let app_for_forward = app.clone();
    let forward_join = tokio::task::spawn_blocking(move || {
        while let Ok(res) = raw_rx.recv() {
            match res {
                Ok(events) => {
                    let mut paths = Vec::with_capacity(events.len());
                    for ev in events {
                        if matches!(ev.kind, DebouncedEventKind::Any | DebouncedEventKind::AnyContinuous) {
                            paths.push(ev.path);
                        }
                    }
                    if !paths.is_empty() {
                        if tok_tx.blocking_send(paths).is_err() { break; }
                    }
                }
                Err(e) => {
                    emit_log(&app_for_forward, &session_for_forward, &mirror_for_forward,
                             "warn", "watch-error", None, Some(format!("{}", e)));
                }
            }
        }
    });

    // Tear the watcher and its forwarder down deterministically: dropping
    // the receiver ends a `blocking_send` the forwarder may be stuck in (a
    // full queue), dropping the debouncer closes `raw_tx`, which ends its
    // `recv`; then the blocking task is awaited.
    async fn shutdown(
        tok_rx: tokio::sync::mpsc::Receiver<Vec<PathBuf>>,
        debouncer: notify_debouncer_mini::Debouncer<notify::RecommendedWatcher>,
        forward_join: tokio::task::JoinHandle<()>,
    ) {
        drop(tok_rx);
        drop(debouncer);
        let _ = forward_join.await;
    }

    let mut unsettled = Unsettled::default();
    unsettled.add(&known, &blind, unlisted, folders.keys());
    let mut was_here = WasHere::default();
    was_here.add_scan(&known, folders.keys());
    let ctx = Ctx {
        unsettled: std::sync::Mutex::new(unsettled),
        was_here: std::sync::Mutex::new(was_here),
        kept: Default::default(),
        fresh: Default::default(),
        events: &app,
        session_id: &session_id,
        mirror_id: &mirror_id,
        local_root: &local_root,
        spec: &spec,
        sftp: &sftp,
        status: &status,
        stop: &stop,
    };
    let mut guard = DeleteGuard::default();
    let mut deletions = PendingDeletions::default();
    let mut stop_wait = stop.clone();
    // Before anything the watcher reports, which waits in its queue meanwhile.
    let caught_up = catch_up(&ctx, known, folders, blind, &mut deletions).await;
    drop(held);
    let mut go_on = matches!(caught_up, Ok(true));
    while go_on {
        enum Next {
            Paths(Vec<PathBuf>),
            Decide,
            Resume,
            Stop,
        }
        // Far away when nothing waits: the branch is then disabled anyway.
        let decide_at = deletions.decide_at().unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600));
        let next = tokio::select! {
            _ = stopped(&mut stop_wait) => Next::Stop,
            maybe = tok_rx.recv() => match maybe {
                Some(p) => Next::Paths(p),
                // Forwarder side hung up (debouncer dropped on its own?).
                // Treat the same as stop and tear down.
                None => Next::Stop,
            },
            _ = tokio::time::sleep_until(decide_at), if deletions.waiting() => Next::Decide,
            Some(()) = resume_rx.recv() => Next::Resume,
        };
        go_on = match next {
            Next::Stop => false,
            Next::Paths(paths) => apply_batch(&ctx, &mut deletions, paths).await,
            Next::Decide => decide_deletions(&ctx, &mut guard, deletions.take()).await,
            Next::Resume => apply_held(&ctx, &mut guard).await,
        };
    }
    let not_applied = guard.held.len() + deletions.changes.len();
    if not_applied > 0 {
        ctx.log("info", "held-discarded", None,
                Some(format!("{} local deletion(s) were not applied on the server", not_applied)));
    }
    shutdown(tok_rx, debouncer, forward_join).await;
    caught_up.map(|_| ())
}

/// What the watcher's steps share.
struct Ctx<'a> {
    events: &'a MirrorEvents,
    session_id: &'a str,
    mirror_id: &'a str,
    local_root: &'a Root,
    spec: &'a MirrorSpec,
    sftp: &'a Arc<SftpSession>,
    status: &'a Arc<Mutex<MirrorStatus>>,
    stop: &'a watch::Receiver<bool>,
    /// What was left alone. Never locked across an await, as the next three.
    unsettled: std::sync::Mutex<Unsettled>,
    /// What a deletion may be passed on for.
    was_here: std::sync::Mutex<WasHere>,
    /// Files gone here that the server keeps, since the first sync's end said
    /// so: the watcher may report the same deletion later.
    kept: std::sync::Mutex<BTreeSet<String>>,
    /// Folders first seen at the end of the first sync. Their watcher event
    /// may come after files of theirs went up, when the server has the folder
    /// already; the folder is walked all the same, once.
    fresh: std::sync::Mutex<HashSet<String>>,
}

/// Why a file is not sent, wherever that turns out.
const NOT_ON_THE_SERVER: &str = "the name cannot be used on the server";

fn locked<T>(shared: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

impl Ctx<'_> {
    fn unsettled(&self) -> std::sync::MutexGuard<'_, Unsettled> {
        locked(&self.unsettled)
    }

    /// `rel` went up: what the server has there now is the user's. Not so what else
    /// it has in the folders `rel` is in, if one above was not compared and nothing
    /// was known of them.
    fn settle(&self, rel: &str) {
        let new = |dir: &&str| !locked(&self.was_here).holds(dir) && self.unsettled().folder_of(dir).is_some();
        let new: Vec<_> = rel.match_indices('/').map(|(at, _)| &rel[..at]).filter(new).map(String::from).collect();
        self.unsettled().folders.extend(new);
        self.unsettled().settle(rel);
        locked(&self.kept).remove(rel);
        locked(&self.was_here).add(rel);
    }

    /// `rel` did not go up. If it never was in sync, what the server has there now
    /// may be nothing, or something of its own.
    fn not_sent(&self, rel: &str) {
        if !locked(&self.was_here).holds(rel) {
            self.unsettled().paths.entry(rel.to_string()).or_insert(false);
        }
    }

    /// Whether `gone` was here as far as the mirror knows (`WasHere`). If not, said
    /// of a file the mirror left alone, and once of a folder it did not compare:
    /// programs make and delete files all the time.
    fn had(&self, gone: &LocalChange) -> bool {
        if locked(&self.was_here).holds(&gone.rel) {
            return true;
        }
        let mut unsettled = self.unsettled();
        if unsettled.paths.contains_key(&gone.rel) {
            self.log("warn", "kept", Some(gone.rel.clone()), Some("gone here, but it was never in sync: if the server has a version, it stays".into()));
        } else if let Some(dir) = unsettled.folder_of(&gone.rel) {
            if unsettled.named.insert(dir.to_string()) {
                self.log("warn", "kept", Some(dir.to_string()), Some("not all of this folder was compared: what is deleted in it here and was never in sync stays on the server".into()));
            }
        }
        false
    }

    /// Whether `gone` stays on the server: a file it was said to keep, or a
    /// folder with something in it that is to stay (said now). The folder's other
    /// files still go where the system reports each; moved out in one go, it
    /// reports the folder alone.
    fn keeps(&self, gone: &LocalChange) -> bool {
        let kept = locked(&self.kept);
        if kept.contains(&gone.rel) {
            return true;
        }
        let below = format!("{}/", gone.rel);
        let holds = kept.range(below.clone()..).next().filter(|rel| rel.starts_with(&below)).cloned();
        drop(kept);
        let Some(rel) = holds.or_else(|| self.unsettled().own_in(&gone.rel)) else { return false };
        let why = if rel == gone.rel { "not all of it was compared".to_string() } else { format!("the server keeps {rel}") };
        self.log("warn", "kept", Some(gone.rel.clone()), Some(format!("gone here, but {why}: the folder stays there, with what else it holds")));
        true
    }

    /// Where the trash gets the server's version of `rel` when an upload
    /// replaces it: only with soft delete on, and only one that may never have
    /// been here.
    fn keep_at(&self, rel: &str, stamp: u128) -> Option<String> {
        (self.spec.soft_delete && self.unsettled().holds(rel)).then(|| trash_path(&self.spec.remote, stamp, rel))
    }

    /// Some of `paths` by name, and how many more: the window keeps 200 lines.
    fn log_paths(&self, level: &str, event: &str, paths: &[String], why: &str) {
        for path in paths.iter().take(NAMED) {
            self.log(level, event, Some(path.clone()), Some(why.to_string()));
        }
        if paths.len() > NAMED {
            self.log(level, event, None, Some(format!("and {} more: {why}", paths.len() - NAMED)));
        }
    }

    fn log(&self, level: &str, event: &str, path: Option<String>, message: Option<String>) {
        emit_log(self.events, self.session_id, self.mirror_id, level, event, path, message);
    }

    async fn update(&self, change: impl FnOnce(&mut MirrorStatus)) {
        let snapshot = {
            let mut s = self.status.lock().await;
            change(&mut s);
            s.clone()
        };
        emit_update(self.events, &snapshot).await;
    }
}

/// More local deletions than this within `MASS_DELETE_WINDOW` pause the
/// propagation of deletions (owner decision, F-008).
const MASS_DELETE_LIMIT: usize = 50;
const MASS_DELETE_WINDOW: Duration = Duration::from_secs(60);
/// Deletions are judged as a burst: they wait until none has arrived for
/// `DELETE_SETTLE` (at most `DELETE_SETTLE_MAX` after the first), so a large
/// `rm` that the watcher reports in several batches is held as a whole
/// instead of having its first 50 applied.
const DELETE_SETTLE: Duration = Duration::from_secs(2);
const DELETE_SETTLE_MAX: Duration = Duration::from_secs(10);

/// Local deletions seen by the watcher, waiting to be judged, by relative
/// path (a `cargo clean` can report tens of thousands).
#[derive(Default)]
struct PendingDeletions {
    changes: HashMap<String, LocalChange>,
    first: Option<tokio::time::Instant>,
    last: Option<tokio::time::Instant>,
}

impl PendingDeletions {
    fn add(&mut self, gone: Vec<LocalChange>, now: tokio::time::Instant) {
        if gone.is_empty() {
            return;
        }
        self.first.get_or_insert(now);
        self.last = Some(now);
        for change in gone {
            self.changes.insert(change.rel.clone(), change);
        }
    }

    fn waiting(&self) -> bool {
        !self.changes.is_empty()
    }

    fn decide_at(&self) -> Option<tokio::time::Instant> {
        Some((self.last? + DELETE_SETTLE).min(self.first? + DELETE_SETTLE_MAX))
    }

    fn take(&mut self) -> Vec<LocalChange> {
        self.first = None;
        self.last = None;
        self.changes.drain().map(|(_, c)| c).collect()
    }
}

/// The mass-delete circuit breaker (F-008). Deletions are let through while
/// they stay under the limit and the local folder looks like itself; past
/// that, they are held (uploads go on) until Resume applies them or Stop
/// drops them.
#[derive(Default)]
struct DeleteGuard {
    /// When the deletions let through recently happened.
    recent: std::collections::VecDeque<std::time::Instant>,
    /// Held deletions, as mirror-relative paths.
    held: std::collections::BTreeSet<String>,
    /// Why deletions are held; `None` while they are let through.
    reason: Option<String>,
}

/// What the local folder looks like when deletions arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootState {
    Present,
    /// Nothing in it but excluded names.
    Empty,
    /// Gone, another one, or not readable (an unmounted drive, a renamed folder).
    Missing,
}

impl DeleteGuard {
    /// Whether `count` deletions arriving `now` may be applied. If not, the
    /// guard is paused (with the reason) and they must be held.
    fn admit(&mut self, now: std::time::Instant, count: usize, root: RootState) -> bool {
        if self.reason.is_some() {
            return false;
        }
        while self.recent.front().is_some_and(|t| now.duration_since(*t) > MASS_DELETE_WINDOW) {
            self.recent.pop_front();
        }
        let why = match root {
            RootState::Missing => Some("the local folder is gone, is another one now or cannot be read (unmounted, renamed or deleted?)".to_string()),
            RootState::Empty => Some("the local folder is now empty".to_string()),
            RootState::Present if self.recent.len() + count > MASS_DELETE_LIMIT => {
                Some(format!("more than {} files were deleted locally within a minute", MASS_DELETE_LIMIT))
            }
            RootState::Present => None,
        };
        if let Some(why) = why {
            self.reason = Some(why);
            return false;
        }
        self.recent.extend(std::iter::repeat_n(now, count));
        true
    }

    /// Let deletions through again: the held ones, to apply now.
    fn resume(&mut self) -> Vec<String> {
        self.reason = None;
        self.recent.clear();
        std::mem::take(&mut self.held).into_iter().collect()
    }
}

async fn root_state(root: &Root, excludes: &[String]) -> RootState {
    let (root, excludes) = (root.clone(), excludes.to_vec());
    let looked = inside::aside(move || {
        let mine = |name: &OsString| !is_excluded(&name.to_string_lossy(), &excludes);
        Ok(if root.hold()?.names()?.map_while(Result::ok).any(|name| mine(&name)) { RootState::Present } else { RootState::Empty })
    });
    looked.await.unwrap_or(RootState::Missing)
}

/// What a watcher event found at its path.
enum LocalState {
    Folder,
    File(u64),
    Gone,
    /// A link or a special file: skipped, as by the scan.
    Other,
    /// Its name would be another file's on the server (`names_itself`).
    Unusable,
    Unreadable(String),
}

/// One watcher event, looked at.
struct LocalChange {
    path: PathBuf,
    rel: String,
    remote: String,
    state: LocalState,
}

/// Look at a debounced event's path. `None`: it is not mirrored (excluded,
/// outside the root, or reached through a link: N-018).
async fn look_at(local_root: &Root, spec: &MirrorSpec, path: &Path) -> Option<LocalChange> {
    // Excludes — apply BEFORE we look at metadata so we don't even stat
    // huge dirs like node_modules.
    path.strip_prefix(&**local_root).ok()?;
    let rel = rel_of(local_root, path);
    if rel.is_empty() || is_excluded(&rel, &spec.excludes) { return None; }
    let remote = local_to_remote(path, local_root, &spec.remote)?;
    // Not following a link at the path itself either: the scan skips links,
    // and a link's target may be anywhere (N-018).
    let looked = match inside::look_async(local_root, path).await {
        // The mirrored folder is gone, or another one is in its place. What is
        // there only says which of the two refusals follows (`apply_batch`,
        // `DeleteGuard`); nothing is sent or deleted.
        Err(_) if hold(local_root).await.is_err() => {
            let state = match tokio::fs::symlink_metadata(path).await {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => LocalState::Gone,
                _ => LocalState::Other,
            };
            return Some(LocalChange { path: path.to_path_buf(), rel, remote, state });
        }
        // Reached through a link, which the watcher follows (notify adds its
        // watches through them) and the scan does not.
        Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => return None,
        looked => looked,
    };
    if !names_itself(local_root, path, &rel) {
        // One that is gone never was on the server.
        let there = !matches!(looked, Ok(None));
        return there.then(|| LocalChange { path: path.to_path_buf(), rel, remote, state: LocalState::Unusable });
    }
    let state = match looked {
        Ok(Some(there)) => match there.kind {
            Kind::Folder => LocalState::Folder,
            Kind::File => LocalState::File(there.len),
            Kind::Link | Kind::Other => LocalState::Other,
        },
        // ONLY "nothing there" counts as "deleted"; every other error is a
        // transient / environmental failure (Windows Defender share-lock
        // during atomic-save, OneDrive/Dropbox placeholder briefly
        // unhydrated, network-drive blip, EACCES from a rootful docker
        // remapping ownership) and would trigger a real remote delete
        // if we lumped them together — an unrecoverable hard-rm when
        // spec.soft_delete=false.
        Ok(None) => LocalState::Gone,
        Err(e) => LocalState::Unreadable(e.to_string()),
    };
    Some(LocalChange { path: path.to_path_buf(), rel, remote, state })
}

/// Apply one debounced batch. Because the debouncer collapses bursts, only
/// the *current* state of each path matters: still present → upload
/// (overwrites) at once; gone → wait with the other deletions to be judged
/// by the mass-delete guard (`decide_deletions`). `false`: stopped.
async fn apply_batch(ctx: &Ctx<'_>, deletions: &mut PendingDeletions, mut paths: Vec<PathBuf>) -> bool {
    // Folders before what is in them: a new one is walked only while the
    // server does not have it, and the first of its files would make it there.
    order_batch(&mut paths, true);
    let mut changes = Vec::with_capacity(paths.len());
    for path in &paths {
        if let Some(change) = look_at(ctx.local_root, ctx.spec, path).await {
            changes.push(change);
        }
    }
    let (mut gone, rest): (Vec<_>, Vec<_>) = changes.into_iter().partition(|c| matches!(c.state, LocalState::Gone));
    gone.retain(|c| ctx.had(c) && !ctx.keeps(c));
    deletions.add(gone, tokio::time::Instant::now());
    if rest.is_empty() {
        return true;
    }
    // Another folder there now (a link, another drive): the changes are that
    // one's, and not even their names are for the server.
    match unless_stopped(hold(ctx.local_root), ctx.stop).await {
        None => return false,
        Some(Err(e)) => {
            ctx.log("warn", "skipped", None, Some(format!("{} change(s) not sent: {e}", rest.len())));
            return true;
        }
        Some(Ok(_)) => {}
    }
    apply_all(ctx, &rest, now_ms()).await
}

/// Whether a local path is still gone, looked at again before its deletion
/// goes to the server; `Err` when the answer is not known. Only "nothing there"
/// says gone, as in `look_at`: a permission, a busy mount, a link on the way or
/// another folder in the place of the mirrored one is not a deletion (R-006).
async fn still_missing(root: &Root, path: &Path) -> Result<bool, String> {
    inside::look_async(root, path).await.map(|there| there.is_none()).map_err(|e| e.to_string())
}

/// Judge a burst of deletions: apply them, or hold them all and pause.
/// `false`: stopped.
async fn decide_deletions(ctx: &Ctx<'_>, guard: &mut DeleteGuard, gone: Vec<LocalChange>) -> bool {
    // Only what is still gone counts: a build that deletes and recreates its
    // files within the settle time deleted nothing. With the folder itself gone
    // nobody can say, and the guard holds them all.
    let folder_gone = hold(ctx.local_root).await.is_err();
    let mut still_gone = Vec::with_capacity(gone.len());
    for change in gone {
        match if folder_gone { Ok(true) } else { still_missing(ctx.local_root, &change.path).await } {
            Ok(true) => still_gone.push(change),
            Ok(false) => {}
            Err(e) => ctx.log("warn", "stat-fail", Some(change.rel.clone()), Some(e)),
        }
    }
    let mut gone = still_gone;
    if gone.is_empty() {
        return true;
    }
    let root = root_state(ctx.local_root, &ctx.spec.excludes).await;
    if !guard.admit(std::time::Instant::now(), gone.len(), root) {
        guard.held.extend(gone.drain(..).map(|c| c.rel));
        let (held, reason) = (guard.held.len(), guard.reason.clone().unwrap_or_default());
        ctx.update(|s| {
            s.state = "paused".into();
            s.held_deletes = held as u32;
            s.pause_reason = Some(reason.clone());
        })
        .await;
        ctx.log("warn", "delete-paused", None, Some(format!(
            "{held} local deletion(s) held because {reason}. Resume applies them on the server; Stop leaves the server as it is.")));
        return true;
    }
    gone.sort_by(|a, b| depth_order(&a.path, &b.path, ctx.spec.soft_delete));
    // One trash folder per burst: a folder removed in one go lands in one
    // place (F-047).
    apply_all(ctx, &gone, now_ms()).await
}

/// Apply changes in order, each racing the stop: an upload on a dead link
/// must not hold a Stop, a disconnect or the health watcher (F-009).
/// `false`: stopped.
async fn apply_all(ctx: &Ctx<'_>, changes: &[LocalChange], stamp: u128) -> bool {
    if changes.is_empty() {
        return true;
    }
    ctx.update(|s| s.queue_depth = s.queue_depth.saturating_add(changes.len() as u32)).await;
    // Files with an event of their own here are uploaded by it, not again by
    // the walk of a folder event in the same batch (N-023).
    let own_events: HashSet<&Path> = changes.iter().map(|c| c.path.as_path()).collect();
    for change in changes {
        if unless_stopped(apply_change(ctx, change, stamp, &own_events), ctx.stop).await.is_none() {
            return false;
        }
        ctx.update(|s| s.queue_depth = s.queue_depth.saturating_sub(1)).await;
    }
    true
}

/// Resume after a mass-delete pause: apply the held deletions of paths
/// that are still gone. Refused while the local folder itself is missing.
/// `false`: stopped.
async fn apply_held(ctx: &Ctx<'_>, guard: &mut DeleteGuard) -> bool {
    if guard.reason.is_none() {
        return true;
    }
    if root_state(ctx.local_root, &ctx.spec.excludes).await == RootState::Missing {
        ctx.log("warn", "resume-refused", None,
                Some("the local folder is still gone, another one or unreadable; nothing was deleted on the server".into()));
        return true;
    }
    let held = guard.resume();
    ctx.update(|s| {
        s.state = "watching".into();
        s.held_deletes = 0;
        s.pause_reason = None;
    })
    .await;
    ctx.log("info", "resume", None, Some(format!("applying {} held deletion(s)", held.len())));
    let mut paths: Vec<PathBuf> =
        held.iter().map(|rel| local_path_of(ctx.local_root, rel)).collect();
    order_batch(&mut paths, ctx.spec.soft_delete);
    let mut gone = Vec::with_capacity(paths.len());
    for path in &paths {
        // A path that exists again is uploaded by its own event. One that came and
        // went meanwhile may hold something of the server's by now.
        if let Some(change) = look_at(ctx.local_root, ctx.spec, path).await.filter(|c| matches!(c.state, LocalState::Gone)) {
            if ctx.had(&change) && !ctx.keeps(&change) {
                gone.push(change);
            }
        }
    }
    apply_all(ctx, &gone, now_ms()).await
}

/// What a folder new on the server holds goes up too (N-023): a folder
/// renamed or moved into the mirrored one arrives as one watcher event, none
/// for its files. Walked with the initial sync's rules (`walk_local`:
/// excludes, no links, the conflict setting, a server copy that cannot be
/// checked left alone; a server file that appeared meanwhile is never
/// replaced, one replaced goes to the trash with soft delete on); upload only,
/// nothing is downloaded or deleted, and as in the initial sync an empty
/// folder inside is not created. Each upload is a task of its own (never
/// dropped mid-replace), and a stop is checked between them.
async fn upload_folder_contents(ctx: &Ctx<'_>, change: &LocalChange, own_events: &HashSet<&Path>, stamp: u128) {
    let mut scan = Scan::default();
    // Only what it uploads is taken: no preview.
    let walked = walk_local(ctx.local_root, &change.path, ctx.spec, ctx.sftp, None, &mut scan).await;
    if let Err(e) = walked {
        ctx.log("warn", "scan-fail", Some(change.rel.clone()), Some(e));
        return;
    }
    for (path, reason) in Scan::left_alone(&scan.problems, scan.more_problems).0 {
        ctx.log("warn", "skipped", path, Some(reason));
    }
    ctx.unsettled().add(&scan.known, &scan.blind, scan.unlisted, scan.folders.keys());
    locked(&ctx.was_here).add_scan(&scan.known, scan.folders.keys());
    let uploads = scan
        .entries
        .into_iter()
        .filter(|e| e.action.starts_with("upload") && !own_events.contains(local_path_of(ctx.local_root, &e.path).as_path()))
        .collect();
    upload_entries(ctx, uploads, stamp).await;
}

/// Upload `entries` by the first sync's rules: a new file never replaces one
/// the server has, and a version replaced that may never have been here goes
/// to the trash (`Ctx::keep_at`). Each is a task of its own (never dropped
/// mid-replace), and a stop is checked between them. Answers with the paths
/// that did not go up.
async fn upload_entries(ctx: &Ctx<'_>, entries: Vec<DryRunEntry>, stamp: u128) -> Vec<String> {
    let mut failed = Vec::new();
    ctx.update(|s| s.queue_depth = s.queue_depth.saturating_add(entries.len() as u32)).await;
    for entry in entries {
        if stopping(ctx.stop) {
            break;
        }
        let local = local_path_of(ctx.local_root, &entry.path);
        let Some(remote) = local_to_remote(&local, ctx.local_root, &ctx.spec.remote) else { continue };
        let replace = entry.action == "upload-modified";
        let keep_at = if replace { ctx.keep_at(&entry.path, stamp) } else { None };
        let upload = tokio::spawn({
            let (sftp, stop) = (Arc::clone(ctx.sftp), ctx.stop.clone());
            let root = ctx.local_root.clone();
            async move { upload_file(&sftp, &root, &local, &remote, replace, keep_at.as_deref(), &stop).await }
        });
        let landed = upload.await.unwrap_or_else(|e| Err(TransferError::Failed(format!("upload task: {e}"))));
        ctx.update(|s| {
            s.queue_depth = s.queue_depth.saturating_sub(1);
            if landed.is_ok() {
                s.uploaded = s.uploaded.saturating_add(1);
                s.last_event_ms = now_ms();
            }
        })
        .await;
        match landed {
            Ok((_, notes)) => {
                ctx.settle(&entry.path);
                ctx.log("info", "upload", Some(entry.path), Some(with_notes(format!("{} bytes", entry.size), notes)));
            }
            Err(e) => {
                *ctx.unsettled().paths.entry(entry.path.clone()).or_insert(false) |= matches!(e, TransferError::Conflict { .. });
                ctx.log("error", "upload-fail", Some(entry.path.clone()), Some(e.to_string()));
                failed.push(entry.path);
            }
        }
    }
    failed
}

/// What changed in the local folder while the first sync ran.
#[derive(Debug, Default, PartialEq)]
struct Changed {
    /// Files that go up: changed ones, and new ones.
    uploads: Vec<DryRunEntry>,
    /// Files that were in sync, or going up, and were not met again.
    gone: Vec<String>,
    /// Files the first sync downloaded that are gone: the server keeps its own.
    /// Something else than the user may have removed one seconds after it came
    /// (a virus scanner), and it may be the only copy.
    kept: Vec<String>,
    /// Files not met again because of the folder they were in: there is another
    /// one now or a link (replaced, or a file system that went away), or it cannot
    /// be listed any more. The server keeps them too.
    apart: Vec<String>,
    /// Files changed on both sides, where the server's version wins.
    conflicts: Vec<String>,
    /// Folders neither walked by the scan nor made by a download.
    fresh: HashSet<String>,
}

/// Compare the local folder with what the first sync saw of it. Local reads
/// only, no server request, on a thread that may block; ends early, with
/// nothing, at a stop. An error: the mirrored folder itself is another one now,
/// or cannot be listed.
fn changed_since(
    root: &Root,
    excludes: &[String],
    mut known: HashMap<String, Known>,
    walked: &HashMap<String, FileId>,
    blind: &HashSet<String>,
    newer_wins: bool,
    stop: &watch::Receiver<bool>,
) -> std::io::Result<Changed> {
    let mut changed = Changed::default();
    // The folders its downloads are in, some of which it made.
    let mut downloaded_to = HashSet::new();
    for (rel, _) in known.iter().filter(|(_, file)| matches!(file, Known::Downloaded(_))) {
        let mut inside = rel.as_str();
        while let Some((folder, _)) = inside.rsplit_once('/') {
            if !downloaded_to.insert(folder.to_string()) {
                break;
            }
            inside = folder;
        }
    }
    let mut folders = vec![root.to_path_buf()];
    // Those with files that nobody could be shown.
    let mut unlisted = Vec::new();
    while let Some(dir) = folders.pop() {
        // Its turn may come long after it was seen: a link by now, on the way
        // to it too, leads somewhere else.
        let dir_rel = rel_of(root, &dir);
        let is_root = dir_rel.is_empty();
        let folder = match inside::folder(root, &dir) {
            Ok(folder) => folder,
            Err(e) if is_root => return Err(e),
            // Gone, or not to be read: what is known in it is looked at below.
            Err(_) => continue,
        };
        let known_folder = match walked.get(&dir_rel) {
            Some(was) => folder.id() == Some(*was),
            None => downloaded_to.contains(&dir_rel),
        };
        if !known_folder {
            changed.fresh.insert(dir_rel);
        }
        let names = match folder.names() {
            Ok(names) => names,
            Err(e) if is_root => return Err(e),
            Err(_) => {
                unlisted.push(dir);
                continue;
            }
        };
        for name in names {
            if stopping(stop) {
                return Ok(Changed::default());
            }
            let Ok(name) = name else {
                unlisted.push(dir);
                break;
            };
            let path = dir.join(&name);
            let rel = rel_of(root, &path);
            if is_excluded(&rel, excludes) || !names_itself(root, &path, &rel) {
                continue;
            }
            let Ok(there) = folder.look(&name) else { continue };
            match there.kind {
                Kind::File => {}
                Kind::Folder if !blind.contains(&rel) && !too_deep(&rel) => {
                    folders.push(path);
                    continue;
                }
                Kind::Folder | Kind::Link | Kind::Other => continue,
            }
            let now = Stamp::of(&there);
            let action = match known.remove(&rel) {
                None => "upload-new",
                Some(Known::New(here)) if here != now => "upload-new",
                Some(Known::Same(here) | Known::Ours(here) | Known::Downloaded(here)) if here != now => "upload-modified",
                Some(Known::Conflict(server)) if newer_wins && unix_secs(there.modified).zip(server).is_some_and(|(here, there)| here >= there) => {
                    "upload-modified"
                }
                Some(Known::Conflict(_)) => {
                    changed.conflicts.push(rel);
                    continue;
                }
                // Its download failed, and it was saved here meanwhile.
                Some(Known::Theirs(here)) if here.stamp() != now => {
                    changed.conflicts.push(rel);
                    continue;
                }
                Some(_) => continue,
            };
            changed.uploads.push(DryRunEntry { path: rel, size: there.len, action: action.into() });
        }
    }
    for (rel, file) in known {
        if stopping(stop) {
            return Ok(Changed::default());
        }
        let path = local_path_of(root, &rel);
        match file {
            Known::Same(_) | Known::Ours(_) if unlisted.iter().any(|dir| path.starts_with(dir)) => changed.apart.push(rel),
            Known::Same(_) | Known::Ours(_) if in_its_folder(root, &path, walked) => changed.gone.push(rel),
            Known::Same(_) | Known::Ours(_) if is_gone(root, &path) || !path.parent().is_some_and(|dir| inside::folder(root, dir).is_ok()) => {
                changed.apart.push(rel);
            }
            Known::Downloaded(_) if is_gone(root, &path) => changed.kept.push(rel),
            _ => {}
        }
    }
    changed.kept.sort();
    changed.apart.sort();
    changed.conflicts.sort();
    Ok(changed)
}

fn is_gone(root: &Root, path: &Path) -> bool {
    matches!(inside::look(root, path), Ok(None))
}

/// Whether the folder `file` was in, or the nearest one above it that is still
/// there, is the one the scan walked. If not, or if that cannot be told, the
/// file is not said to be deleted from it: see `Scan::folders`.
fn in_its_folder(root: &Root, file: &Path, walked: &HashMap<String, FileId>) -> bool {
    let nearest = file.parent().and_then(|dir| inside::nearest(root, dir).ok());
    nearest.is_some_and(|dir| dir.id().is_some() && walked.get(&rel_of(root, dir.path())).copied() == dir.id())
}

/// `a.txt` renamed to `A.txt`, on a server that ignores case: the new name was
/// refused because the old file has it, and that file is all there is. So the
/// old name is not deleted there when the new one did not go up.
fn drop_respelled(gone: &mut Vec<LocalChange>, failed: &[String]) {
    let failed: HashSet<String> = failed.iter().map(|rel| rel.to_lowercase()).collect();
    gone.retain(|c| !failed.contains(&c.rel.to_lowercase()));
}

/// Paths of one kind the log names at the end of the first sync.
const NAMED: usize = 20;

/// The end of the first sync (BACKLOG 31): changes made here since it looked
/// at each file, and before the watcher was armed, were seen by nobody. What
/// changed goes up, and what is gone joins the deletions the watcher reports,
/// judged with them. `false`: stopped. An error ends the mirror: the folder is
/// not the one it works on any more, or cannot be read.
async fn catch_up(
    ctx: &Ctx<'_>,
    known: HashMap<String, Known>,
    walked: HashMap<String, FileId>,
    blind: HashSet<String>,
    deletions: &mut PendingDeletions,
) -> Result<bool, String> {
    let walk = tokio::task::spawn_blocking({
        let (root, excludes, stop) = (ctx.local_root.clone(), ctx.spec.excludes.clone(), ctx.stop.clone());
        let newer_wins = ctx.spec.conflict_resolution == "newer";
        move || changed_since(&root, &excludes, known, &walked, &blind, newer_wins, &stop).map_err(|e| e.to_string())
    });
    let Some(looked) = unless_stopped(walk, ctx.stop).await else { return Ok(false) };
    let changed = looked
        .unwrap_or_else(|e| Err(e.to_string()))
        .map_err(|e| format!("could not look for changes made here during the first sync: {e}"))?;
    // Looked at as the watcher's own deletions are: not one reached through a
    // link, and only what is not found.
    let look = async {
        let mut gone = Vec::new();
        for rel in &changed.gone {
            if stopping(ctx.stop) {
                break;
            }
            let path = local_path_of(ctx.local_root, rel);
            gone.extend(look_at(ctx.local_root, ctx.spec, &path).await.filter(|c| matches!(c.state, LocalState::Gone)));
        }
        gone
    };
    let Some(mut gone) = unless_stopped(look, ctx.stop).await else { return Ok(false) };
    let Changed { uploads, kept, apart, conflicts, fresh, .. } = changed;
    let new = uploads.iter().filter(|e| e.action == "upload-new").count();
    ctx.log("info", "compared", None, Some(format!(
        "changed here during the first sync: {} files changed, {} new, {} deleted, {} left alone",
        uploads.len() - new, new, gone.len(), kept.len() + apart.len() + conflicts.len())));
    ctx.log_paths("warn", "conflict", &conflicts, "changed meanwhile: both versions are kept");
    ctx.log_paths("warn", "kept", &kept, "gone here after the first sync downloaded it: the server keeps its file");
    ctx.log_paths("warn", "kept", &apart, "not found here any more: its folder is another one now, or cannot be read (unmounted? replaced?); the server keeps its file");
    // Before the watcher's events, which may hold the same deletions.
    locked(&ctx.kept).extend(kept.into_iter().chain(apart));
    locked(&ctx.fresh).extend(fresh);
    let sent = unless_stopped(upload_entries(ctx, uploads, now_ms()), ctx.stop).await;
    drop_respelled(&mut gone, sent.as_deref().unwrap_or_default());
    // At a stop too: the end then says they were not applied.
    deletions.add(gone, tokio::time::Instant::now());
    Ok(sent.is_some() && !stopping(ctx.stop))
}

/// Apply one change to the server.
async fn apply_change(ctx: &Ctx<'_>, change: &LocalChange, stamp: u128, own_events: &HashSet<&Path>) {
    let rel = change.rel.clone();
    match &change.state {
        LocalState::Folder => {
            // Walked only when the server does not have the folder yet (one
            // renamed or moved in). Any other folder event (a chmod; on
            // Windows, an entry inside it changing) leaves its files to their
            // own events (review of batch 11). A server answer that is not
            // "missing" counts as "there". Or one the end of the first sync
            // met first (`Ctx::fresh`).
            let fresh = locked(&ctx.fresh).remove(&rel);
            let new_on_server = matches!(
                ctx.sftp.symlink_metadata(&change.remote).await,
                Err(ref e) if atomic_transfer::is_not_found(e)
            );
            if let Err(e) = sftp_mkdir_p(ctx.sftp, &change.remote).await {
                ctx.log("warn", "mkdir-fail", Some(rel), Some(e));
                return;
            }
            if new_on_server || fresh {
                locked(&ctx.was_here).add(&rel);
                upload_folder_contents(ctx, change, own_events, stamp).await;
            } else if !locked(&ctx.was_here).holds(&rel) {
                // New here, and the server had one: it may hold files that never
                // were here.
                ctx.unsettled().folders.insert(rel);
            }
        }
        LocalState::File(len) => {
            // The debounced FS event tells us the user JUST touched this file.
            // Any prior mtime guard here silently dropped edits under two very
            // common conditions:
            //   1. Client clock behind the server: local mtime <= remote mtime
            //      for content the user actually just changed, so the upload
            //      was skipped with no log entry and no counter bump — the
            //      user sees state=watching and thinks it's synced.
            //   2. Editors that preserve mtime (cp -p, IDE refactor tools):
            //      body changes but mtime stays equal, tripping the `<=`
            //      branch again.
            // Trust the watcher's event and just upload. It replaces the
            // server copy of the user's own previous version, so no copy of
            // it is kept (owner decision), except where the first sync left
            // the path alone: what the server has there may never have been
            // here. A task of its own: on a stop the worker stops waiting for
            // it instead of dropping it halfway.
            let mut keep_at = ctx.keep_at(&rel, stamp);
            if keep_at.is_some() {
                let there = ctx.sftp.symlink_metadata(&change.remote).await;
                if matches!(there, Err(ref e) if atomic_transfer::is_not_found(e)) {
                    keep_at = None;
                }
            }
            let upload = tokio::spawn({
                let (sftp, stop) = (Arc::clone(ctx.sftp), ctx.stop.clone());
                let (root, local, remote) = (ctx.local_root.clone(), change.path.clone(), change.remote.clone());
                async move { upload_file(&sftp, &root, &local, &remote, true, keep_at.as_deref(), &stop).await }
            });
            match upload.await.unwrap_or_else(|e| Err(TransferError::Failed(format!("upload task: {e}")))) {
                Ok((_, notes)) => {
                    ctx.settle(&rel);
                    ctx.update(|s| {
                        s.uploaded = s.uploaded.saturating_add(1);
                        s.last_event_ms = now_ms();
                    })
                    .await;
                    ctx.log("info", "upload", Some(rel), Some(with_notes(format!("{} bytes", len), notes)));
                }
                Err(e) => {
                    ctx.not_sent(&rel);
                    ctx.log("error", "upload-fail", Some(rel), Some(e.to_string()));
                }
            }
        }
        LocalState::Other => {}
        LocalState::Unusable => {
            ctx.log("warn", "skipped", Some(as_named(ctx.local_root, &change.path)), Some(NOT_ON_THE_SERVER.into()));
        }
        LocalState::Gone => {
            // Looked at again: a file recreated since the batch was read is
            // uploaded by its own event, never deleted on the server, and a
            // path that cannot be looked at is left alone (R-006).
            match still_missing(ctx.local_root, &change.path).await {
                Ok(true) => {}
                Ok(false) => return,
                Err(e) => {
                    ctx.log("warn", "stat-fail", Some(rel), Some(e));
                    return;
                }
            }
            let res = if ctx.spec.soft_delete {
                sftp_soft_delete(ctx.sftp, &ctx.spec.remote, &rel, stamp).await
            } else {
                sftp_hard_delete(ctx.sftp, &change.remote).await
            };
            if res.is_ok() {
                locked(&ctx.was_here).remove(&rel);
            }
            match res {
                // Already gone on the server (a folder moved or removed
                // earlier in this batch): nothing to do or report.
                Ok(false) => {}
                Ok(true) => {
                    ctx.update(|s| {
                        s.deleted = s.deleted.saturating_add(1);
                        s.last_event_ms = now_ms();
                    })
                    .await;
                    ctx.log("info", if ctx.spec.soft_delete { "soft-delete" } else { "delete" }, Some(rel), None);
                }
                Err(e) => ctx.log("warn", "delete-fail", Some(rel), Some(e)),
            }
        }
        LocalState::Unreadable(e) => {
            // Non-NotFound metadata error — log and skip. The next watcher
            // event (retry after the AV lock releases, placeholder hydrates,
            // network mount recovers) will re-attempt without turning a
            // transient failure into a destructive remote delete.
            ctx.log("warn", "stat-fail", Some(rel), Some(e.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// A-002: a server folder listed only in part is a problem of the scan
    /// and left alone (no download planned from it); a tree without end
    /// stops the scan at its depth; past MAX_PROBLEMS problems are counted.
    #[tokio::test]
    async fn the_server_walk_leaves_a_cut_folder_alone_and_stops_at_its_depth() {
        use crate::sftp_list::test_sftp::*;
        // One name at a time, without end: cut at the round limit.
        let (stream, _) = serve(&[], |r| match r.kind {
            OPENDIR => Some(handle(r.id, "d")),
            READDIR => Some(names(r.id, &[("f", false)])),
            _ => Some(status(r.id, 0)),
        });
        let sftp = crate::new_sftp_session(stream).await.expect("init");
        let mut scan = Scan::default();
        walk_remote(&sftp, "/srv/m", "/srv/m", &[], &mut scan, 0).await.expect("a problem, not an error");
        assert!(scan.entries.is_empty(), "nothing planned from a cut folder");
        assert_eq!(scan.problems.len(), 1);
        assert!(scan.problems[0].reason.contains("listed only in part"), "{:?}", scan.problems[0]);

        // A name listed twice is one file: its second download would find the
        // first one's and call it a conflict.
        let mut listed = false;
        let (stream, _) = serve(&[], move |r| match r.kind {
            OPENDIR => Some(handle(r.id, "d")),
            READDIR if !std::mem::replace(&mut listed, true) => Some(names(r.id, &[("twice", false), ("once", false), ("twice", false), ("..", true), ("a\\b", false)])),
            READDIR => Some(status(r.id, 1)),
            _ => Some(status(r.id, 0)),
        });
        let sftp = crate::new_sftp_session(stream).await.expect("init");
        let mut scan = Scan::default();
        walk_remote(&sftp, "/srv/m", "/srv/m", &[], &mut scan, 0).await.unwrap();
        assert_eq!(scan.entries.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["twice", "once"]);
        // One that cannot be here is remembered all the same.
        assert_eq!((scan.known.get("a\\b"), scan.known.len()), (Some(&Known::LeftAlone), 3));

        // Folders inside folders without end: the scan stops with an error.
        let mut listed = std::collections::HashSet::new();
        let mut opened = 0u32;
        let (stream, _) = serve(&[], move |r| match r.kind {
            OPENDIR => {
                opened += 1;
                Some(handle(r.id, &format!("h{opened}")))
            }
            READDIR if listed.insert(r.first_string()) => Some(names(r.id, &[("sub", true)])),
            READDIR => Some(status(r.id, 1)),
            _ => Some(status(r.id, 0)),
        });
        let sftp = crate::new_sftp_session(stream).await.expect("init");
        let mut scan = Scan::default();
        let err = walk_remote(&sftp, "/srv/m", "/srv/m", &[], &mut scan, 0).await.unwrap_err();
        assert!(err.contains("levels deep"), "{err}");

        // Problems past the cap are counted, and the report says how many.
        let mut scan = Scan::default();
        for i in 0..MAX_PROBLEMS + 7 {
            scan.problem(&format!("p{i}"), "bad name");
        }
        let (lines, all) = Scan::left_alone(&scan.problems, scan.more_problems);
        assert_eq!(all, (MAX_PROBLEMS + 7) as u64, "the first sync's count");
        assert_eq!(lines.len(), MAX_PROBLEMS + 1);
        assert_eq!(lines.last().unwrap(), &(None, "and 7 more paths that could not be checked".to_string()));
        let report = DryRunReport::of(scan, "pre-7".into(), None);
        assert_eq!(report.problems.len(), MAX_PROBLEMS.min(REPORT_ENTRIES));
        assert_eq!(report.problem_count, (MAX_PROBLEMS + 7) as u64);

        // A server's long name and error text are kept short.
        let mut scan = Scan::default();
        scan.problem(&"n".repeat(300_000), "\u{1}".repeat(300_000));
        assert!(scan.problems[0].path.chars().count() <= crate::sftp_list::MAX_PROBLEM_CHARS + 1);
        assert!(scan.problems[0].reason.chars().count() <= crate::sftp_list::MAX_PROBLEM_CHARS + 1);
    }

    /// A-002: the hash compare reads a server file no further than its
    /// listed size: a server that keeps sending is an error (the path is then
    /// left alone), not a scan hashing without end.
    #[tokio::test]
    async fn the_hash_compare_stops_at_the_listed_size() {
        use crate::sftp_list::test_sftp::*;
        let chunk = vec![b'x'; 32 * 1024];
        let (stream, _) = serve(&[], move |r| match r.kind {
            OPEN => Some(handle(r.id, "f")),
            5 => Some(packet(103, r.id, &string(&chunk))), // READ: DATA without end
            _ => Some(status(r.id, 0)),
        });
        let sftp = crate::new_sftp_session(stream).await.expect("init");
        let started = std::time::Instant::now();
        let hashed = tokio::time::timeout(Duration::from_secs(20), sftp_sha256(&sftp, "/f", 10)).await.expect("it stops");
        assert!(hashed.unwrap_err().contains("longer than the 10 bytes"));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// The dry-run report carries the counts and only the start of the list.
    #[test]
    fn a_dry_run_report_carries_counts_and_the_first_entries() {
        let mut scan = Scan::default();
        for i in 0..REPORT_ENTRIES + 10 {
            scan.add(format!("f{i}"), 1, if i % 2 == 0 { "download-modified" } else { "upload-new" });
        }
        let report = DryRunReport::of(scan, "pre-7".into(), None);
        assert_eq!(report.entries.len(), REPORT_ENTRIES);
        assert_eq!(report.entry_count, (REPORT_ENTRIES + 10) as u64);
        assert_eq!(report.download_modified, ((REPORT_ENTRIES + 10) / 2) as u64);
        assert_eq!((report.total_bytes, report.preview_id.as_str()), ((REPORT_ENTRIES + 10) as u64, "pre-7"));
    }

    fn quiet() -> MirrorEvents {
        MirrorEvents::quiet()
    }

    fn status(id: &str, session: &str) -> MirrorStatus {
        MirrorStatus {
            id: id.into(),
            session_id: session.into(),
            local: "/l".into(),
            remote: "/r".into(),
            state: "watching".into(),
            queue_depth: 0,
            uploaded: 0,
            downloaded: 0,
            deleted: 0,
            scanned: 0,
            transfer_total: 0,
            transfer_done: 0,
            last_event_ms: 0,
            error: None,
            held_deletes: 0,
            pause_reason: None,
        }
    }

    /// F-047: editor and system temporaries, and Solanum's own part, aside and
    /// temp files, are never mirrored; ordinary names still are.
    #[test]
    fn default_excludes_cover_editor_and_solanum_temporaries() {
        for name in [
            "notes.md~", "sub/notes.md~", "~$report.docx", "sub/~$book.xlsx", ".#notes.md", "4913", "sub/4913",
            ".goutputstream-ABC123", "sub/.goutputstream-X", "data.bin.solanum-tmp", ".a.txt.1a2b3c4d.solanum-part",
            "sub/.a.txt.1a2b3c4d.solanum-old", ".solanum-trash", ".solanum-trash/1700000000000/a.txt", ".git",
            "sub/.git", "node_modules", "web/node_modules", ".DS_Store", "x.swp",
            // An excluded folder takes what it holds along.
            ".git/HEAD", "web/node_modules/x/index.js", "backup~/in-folder.txt", "sub\\.git\\config",
            // Whatever the case: a disk that ignores case makes `.GIT` `.git`.
            ".GIT/hooks/post-checkout", "Node_Modules/x.js", "X.SWP", "THUMBS.DB", ".ds_store", "A.SOLANUM-PART",
        ] {
            assert!(is_excluded(name, &[]), "{name} should be excluded");
        }
        for name in [
            "notes.md", "my~notes.txt", "x.gitignore", "sub/.gitkeep", "49130", ".solanum-trash-not",
            "sub/.solanum-trash/x", "proj.git/readme", "a.partial",
        ] {
            assert!(!is_excluded(name, &[]), "{name} should be mirrored");
        }
        let user = vec!["*.log".to_string(), "build/".to_string()];
        assert!(is_excluded("logs/app.log", &user) && is_excluded("build/out.bin", &user));
        assert!(!is_excluded("app.logs", &user) && !is_excluded("rebuild.sh", &user));
    }

    /// F-047: soft delete applies a batch parents first (one rename moves a
    /// folder with its children), hard delete children first (a folder is
    /// empty when it is removed).
    #[test]
    fn a_batch_is_applied_in_folder_order() {
        let batch = ["/m/gone/inner/c.txt", "/m/gone", "/m/a.txt", "/m/gone/inner", "/m/gone/b.txt"];
        let mut paths: Vec<PathBuf> = batch.iter().map(PathBuf::from).collect();
        order_batch(&mut paths, true);
        let soft: Vec<&str> = paths.iter().map(|p| p.to_str().unwrap()).collect();
        assert_eq!(soft, ["/m/a.txt", "/m/gone", "/m/gone/b.txt", "/m/gone/inner", "/m/gone/inner/c.txt"]);
        order_batch(&mut paths, false);
        let hard: Vec<&str> = paths.iter().map(|p| p.to_str().unwrap()).collect();
        assert_eq!(hard, ["/m/gone/inner/c.txt", "/m/gone/b.txt", "/m/gone/inner", "/m/a.txt", "/m/gone"]);
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("solanum-mirror-{tag}-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// R-006: before a held or batched deletion goes to the server the local
    /// path is looked at again, and only "not found" lets it go ahead. A path
    /// that cannot be looked at (here: a folder without permissions) says
    /// nothing about whether the file is still there.
    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_path_that_is_not_found_counts_as_deleted() {
        use std::os::unix::fs::PermissionsExt;
        let root = Root::at(scratch("recheck")).unwrap();
        let shut = root.join("shut");
        std::fs::create_dir(&shut).unwrap();
        std::fs::write(shut.join("kept.txt"), b"x").unwrap();
        assert_eq!(still_missing(&root, &root.join("gone.txt")).await, Ok(true));
        assert_eq!(still_missing(&root, &root.join("gone").join("too.txt")).await, Ok(true), "gone with its folder");
        assert_eq!(still_missing(&root, &shut.join("kept.txt")).await, Ok(false));
        // Not "not found" for root either: a path below a file.
        assert!(still_missing(&root, &shut.join("kept.txt").join("below")).await.is_err(), "ENOTDIR counted as deleted");
        // A link in the place of a folder leads to another one, which never had it.
        std::fs::create_dir(root.join("other")).unwrap();
        std::os::unix::fs::symlink(root.join("other"), root.join("link")).unwrap();
        assert!(still_missing(&root, &root.join("link").join("kept.txt")).await.is_err(), "missing in another folder");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads through any mode: nothing to test then.
        if std::fs::read_dir(&shut).is_err() {
            assert!(still_missing(&root, &shut.join("kept.txt")).await.is_err(), "a file that cannot be looked at counted as deleted");
        }
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::rename(&*root, root.with_extension("aside")).unwrap();
        assert!(still_missing(&root, &root.join("gone.txt")).await.is_err(), "the mirrored folder itself is gone");
        std::fs::remove_dir_all(root.with_extension("aside")).unwrap();
    }

    fn rules() -> Arc<Rules> {
        Arc::new(Rules::here())
    }

    /// F-008: a download lands in the mirrored folder, creating the folders it
    /// needs, and never through a link inside it.
    #[tokio::test]
    async fn downloads_land_inside_the_mirrored_folder_only() {
        let root = Root::at(scratch("target")).unwrap();
        let (folder, name) = local_target_for_write(&root, "new/deeper/file.txt", &rules()).await.unwrap();
        assert_eq!((folder.path(), name.to_str()), (root.join("new").join("deeper").as_path(), Some("file.txt")));
        assert!(root.join("new/deeper").is_dir(), "the folders on the way are created");
        assert!(folder.look(&name).is_err(), "the file itself is left to the download");
        // Another spelling of a folder that is there, where the system finds it.
        if root.join("NEW").exists() {
            for other in ["NEW/file.txt", "new/DEEPER/file.txt", "NEW/made/file.txt"] {
                let refused = local_target_for_write(&root, other, &rules()).await.unwrap_err();
                assert!(refused.contains("another spelling"), "{refused}");
            }
            assert!(!root.join("new/made").exists(), "nothing is made in it either");
        }
        for bad in ["../escape.txt", "a/../../escape.txt", "./x", "a//b", ""] {
            assert!(local_target_for_write(&root, bad, &rules()).await.is_err(), "{bad:?}");
        }
        std::fs::write(root.join("plain"), b"x").unwrap();
        assert!(local_target_for_write(&root, "plain/inside.txt", &rules()).await.is_err(), "a file is not a folder");
        // The write policy is checked before any folder is created (Windows
        // auto-run folders are refused on every OS).
        assert!(local_target_for_write(&root, "AppData/Roaming/Microsoft/Windows/run.lnk", &rules()).await.is_err());
        assert!(!root.join("AppData").exists(), "nothing was created for a refused file");
        #[cfg(unix)]
        {
            let outside = scratch("outside");
            std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
            assert!(local_target_for_write(&root, "link/planted.txt", &rules()).await.is_err());
            assert!(local_target_for_write(&root, "link/sub/planted.txt", &rules()).await.is_err());
            assert!(!outside.join("sub").exists(), "nothing is created through the link");
            let _ = std::fs::remove_dir_all(outside);
        }
        let _ = std::fs::remove_dir_all(&*root);
    }

    /// N-018: the watcher acts only on paths reached without a link.
    #[cfg(unix)]
    #[tokio::test]
    async fn watcher_events_through_a_link_are_ignored() {
        let root = Root::at(scratch("reach")).unwrap();
        let outside = scratch("reach-outside");
        std::fs::create_dir_all(root.join("real/sub")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        std::fs::write(root.join("real/sub/file.txt"), b"mine").unwrap();
        std::fs::write(outside.join("secret.txt"), b"a secret").unwrap();
        let spec = MirrorSpec { remote: "/r".into(), ..Default::default() };
        let look = |path: PathBuf| {
            let (root, spec) = (&root, &spec);
            async move { look_at(root, spec, &path).await.map(|change| change.state) }
        };
        assert!(matches!(look(root.join("real/sub/file.txt")).await, Some(LocalState::File(4))));
        assert!(matches!(look(root.join("real/sub")).await, Some(LocalState::Folder)));
        assert!(matches!(look(root.join("top.txt")).await, Some(LocalState::Gone)));
        assert!(matches!(look(root.join("gone/deleted.txt")).await, Some(LocalState::Gone)), "a deletion under a vanished folder");
        assert!(matches!(look(root.join("link")).await, Some(LocalState::Other)), "the link itself is skipped");
        for behind in ["link/secret.txt", "link/none.txt", "link/none/deeper.txt"] {
            assert!(look(root.join(behind)).await.is_none(), "{behind}");
        }
        assert!(look(outside.join("secret.txt")).await.is_none(), "not under the root at all");
        let _ = std::fs::remove_dir_all(&*root);
        let _ = std::fs::remove_dir_all(outside);
    }

    /// F-008: the mass-delete guard lets ordinary deletions through, holds
    /// more than 50 within a minute, and always holds when the folder is gone
    /// or empty; Resume starts the count again.
    #[test]
    fn the_delete_guard_holds_mass_deletions() {
        let t0 = std::time::Instant::now();
        let mut guard = DeleteGuard::default();
        assert!(guard.admit(t0, 30, RootState::Present));
        assert!(guard.admit(t0 + Duration::from_secs(10), 20, RootState::Present), "50 within a minute pass");
        assert!(!guard.admit(t0 + Duration::from_secs(20), 1, RootState::Present), "the 51st is held");
        assert!(guard.reason.as_deref().unwrap().contains("more than 50"));
        assert!(!guard.admit(t0 + Duration::from_secs(300), 1, RootState::Present), "held until Resume");
        guard.held.extend(["b".to_string(), "a".to_string()]);
        assert_eq!(guard.resume(), ["a", "b"]);
        assert!(guard.admit(t0 + Duration::from_secs(301), 50, RootState::Present), "a fresh window after Resume");

        let mut slow = DeleteGuard::default();
        for minute in 0..5u64 {
            assert!(slow.admit(t0 + Duration::from_secs(61 * minute), 40, RootState::Present), "40 a minute pass");
        }
        assert!(!DeleteGuard::default().admit(t0, 51, RootState::Present), "one batch over the limit");
        let mut gone = DeleteGuard::default();
        assert!(!gone.admit(t0, 1, RootState::Missing));
        assert!(gone.reason.as_deref().unwrap().contains("gone"));
        assert!(!DeleteGuard::default().admit(t0, 1, RootState::Empty));
    }

    fn gone(rel: &str) -> LocalChange {
        LocalChange { path: PathBuf::from("/m").join(rel), rel: rel.into(), remote: format!("/r/{rel}"), state: LocalState::Gone }
    }

    /// F-008: deletions are judged as one burst: 2 s after the last one, but
    /// never more than 10 s after the first; a path reported twice counts once.
    #[test]
    fn deletions_wait_for_the_burst_to_end() {
        let t0 = tokio::time::Instant::now();
        let mut pending = PendingDeletions::default();
        assert!(!pending.waiting() && pending.decide_at().is_none());
        pending.add(vec![gone("a"), gone("b")], t0);
        assert_eq!(pending.decide_at(), Some(t0 + DELETE_SETTLE));
        pending.add(vec![gone("b"), gone("c")], t0 + Duration::from_secs(1));
        assert_eq!(pending.decide_at(), Some(t0 + Duration::from_secs(1) + DELETE_SETTLE), "a new deletion moves the decision");
        for i in 2..12 {
            pending.add(vec![gone(&format!("n{i}"))], t0 + Duration::from_secs(i));
        }
        assert_eq!(pending.decide_at(), Some(t0 + DELETE_SETTLE_MAX), "a steady stream is judged after 10 s");
        let mut taken: Vec<String> = pending.take().into_iter().map(|c| c.rel).collect();
        taken.sort();
        assert_eq!(taken.len(), 13, "{taken:?}");
        assert!(!pending.waiting() && pending.decide_at().is_none());
    }

    /// F-008: what the local folder looks like when deletions arrive.
    #[tokio::test]
    async fn the_root_state_tells_gone_empty_and_present_apart() {
        let root = Root::at(scratch("rootstate")).unwrap();
        std::fs::create_dir_all(root.join(".git/objects")).unwrap();
        std::fs::write(root.join("notes.md~"), b"x").unwrap();
        assert_eq!(root_state(&root, &[]).await, RootState::Empty, "only excluded names left (rm * in a git checkout)");
        std::fs::write(root.join("kept.txt"), b"x").unwrap();
        assert_eq!(root_state(&root, &[]).await, RootState::Present);
        assert_eq!(root_state(&root, &["kept".to_string()]).await, RootState::Empty, "user excludes count too");
        let aside = root.with_extension("aside");
        std::fs::rename(&*root, &aside).unwrap();
        assert_eq!(root_state(&root, &[]).await, RootState::Missing);
        std::fs::create_dir(&*root).unwrap();
        std::fs::write(root.join("kept.txt"), b"x").unwrap();
        assert_eq!(root_state(&root, &[]).await, RootState::Missing, "another folder in its place");
        for dir in [&*root, &aside] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// F-009: Stop returns even when the worker does not end: it is aborted
    /// after the bound and its entry goes.
    #[tokio::test(flavor = "multi_thread")]
    async fn stop_returns_for_a_worker_that_ignores_it() {
        let map: MirrorMap = Arc::default();
        let aborted = Arc::new(AtomicBool::new(false));
        struct SetOnDrop(Arc<AtomicBool>);
        impl Drop for SetOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let guard = SetOnDrop(Arc::clone(&aborted));
        let (stop_tx, _ignored) = watch::channel(false);
        let join = tauri::async_runtime::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        let reported: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&reported);
        let events = MirrorEvents {
            update: Arc::new(move |s: &MirrorStatus| seen.lock().unwrap().push(s.state.clone())),
            log: Arc::new(|_: &str, _: &MirrorLogEntry<'_>| {}),
        };
        map.lock().await.insert(
            "stuck".into(),
            ActiveMirror {
                status: Arc::new(Mutex::new(status("stuck", "s1"))),
                stop: stop_tx,
                join: Mutex::new(Some(join)),
                events,
                resume: tokio::sync::mpsc::unbounded_channel().0,
            },
        );
        let started = std::time::Instant::now();
        let stopped = tokio::time::timeout(Duration::from_secs(20), stop(&map, "stuck")).await;
        assert!(stopped.is_ok(), "stop() returns although the worker never ends");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(map.lock().await.is_empty(), "the aborted mirror is no longer listed");
        assert!(crate::ssh_test_server::eventually(|| aborted.load(Ordering::SeqCst)).await, "the worker is aborted");
        assert_eq!(*reported.lock().unwrap(), ["stopped"], "the window is told it stopped");
    }

    /// F-009: a disconnect does not wait without end for its mirrors.
    #[tokio::test(flavor = "multi_thread")]
    async fn stopping_a_session_s_mirrors_is_bounded() {
        let map: MirrorMap = Arc::default();
        for id in ["a", "b"] {
            let (stop_tx, _ignored) = watch::channel(false);
            let join = tauri::async_runtime::spawn(std::future::pending::<()>());
            map.lock().await.insert(
                id.into(),
                ActiveMirror {
                    status: Arc::new(Mutex::new(status(id, "s1"))),
                    stop: stop_tx,
                    join: Mutex::new(Some(join)),
                    events: quiet(),
                    resume: tokio::sync::mpsc::unbounded_channel().0,
                },
            );
        }
        let started = std::time::Instant::now();
        let stopped = tokio::time::timeout(Duration::from_secs(30), stop_all_for_session(&map, "s1")).await;
        assert!(stopped.is_ok(), "the stop returns");
        assert!(started.elapsed() < Duration::from_secs(10), "both mirrors are stopped under one bound");
        assert!(map.lock().await.is_empty());
    }

    /// F-008: the remote root must be a plain absolute folder below `/`, and the
    /// local root a folder files may be written into.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_mirror_needs_sane_roots() {
        let (handle, _) = crate::ssh_test_server::logged_in(crate::ssh_test_server::Script::default()).await;
        let local = std::env::temp_dir().join(format!("solanum-mirror-roots-{}", std::process::id()));
        std::fs::create_dir_all(&local).unwrap();
        let spec = |local: &str, remote: &str| MirrorSpec {
            local: local.into(),
            remote: remote.into(),
            soft_delete: true,
            excludes: Vec::new(),
            conflict_resolution: "local".into(),
        };
        let ok_local = local.to_string_lossy().into_owned();
        let mut refused_locals: Vec<String> = Vec::new();
        #[cfg(unix)]
        refused_locals.extend(["/".to_string(), "/etc".to_string()]);
        #[cfg(windows)]
        refused_locals.extend(["C:\\".to_string(), "C:\\Windows".to_string()]);
        if let Some(home) = directories::UserDirs::new().map(|d| d.home_dir().to_string_lossy().into_owned()) {
            refused_locals.push(home);
        }
        let mut cases: Vec<(String, String)> =
            ["", "/", "//", "relative/dir", "/srv/../etc", "/srv/./x", "/srv//x"].iter().map(|r| (ok_local.clone(), r.to_string())).collect();
        cases.extend(refused_locals.into_iter().map(|l| (l, "/srv/mirror".to_string())));
        // A plain folder and a plain server path are accepted (the worker
        // then fails on this server, which has no SFTP).
        let map: MirrorMap = Arc::default();
        let id = start(quiet(), "s1".into(), Arc::clone(&handle), Arc::clone(&map), spec(&ok_local, "/srv/mirror/"), None)
            .await
            .expect("sane roots are accepted");
        let _ = stop(&map, &id).await;
        for (l, r) in cases {
            let map: MirrorMap = Arc::default();
            let started = start(quiet(), "s1".into(), Arc::clone(&handle), Arc::clone(&map), spec(&l, &r), None).await;
            if let Ok(id) = &started {
                let _ = stop(&map, id).await;
            }
            assert!(started.is_err(), "local {l:?} -> remote {r:?} must be refused");
            assert!(map.lock().await.is_empty());
        }
        let _ = std::fs::remove_dir_all(&local);
    }

    /// The file at `rel` as the scan would see it now.
    fn meta(root: &Path, rel: &str) -> Entry {
        inside::look(&Root::at(root.to_path_buf()).unwrap(), &local_path_of(root, rel)).unwrap().unwrap()
    }

    /// Every folder as the scan would remember it now.
    fn folders(root: &Path) -> HashMap<String, FileId> {
        let mut found = HashMap::new();
        let mut next = vec![root.to_path_buf()];
        let root = Root::at(root.to_path_buf()).unwrap();
        while let Some(dir) = next.pop() {
            found.insert(rel_of(&root, &dir), inside::folder(&root, &dir).unwrap().id().unwrap());
            next.extend(std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.is_dir()));
        }
        found
    }

    fn compare(root: &Path, known: &HashMap<String, Known>, walked: &HashMap<String, FileId>, newer_wins: bool) -> Changed {
        let (_go_on, stop) = watch::channel(false);
        let root = Root::at(root.to_path_buf()).unwrap();
        let mut changed = changed_since(&root, &["*.log".to_string()], known.clone(), walked, &HashSet::new(), newer_wins, &stop).unwrap();
        changed.uploads.sort_by(|a, b| a.path.cmp(&b.path));
        changed.gone.sort();
        changed
    }

    fn up(path: &str, size: u64, action: &str) -> DryRunEntry {
        DryRunEntry { path: path.into(), size, action: action.into() }
    }

    /// BACKLOG 31: what the first sync knew of a file decides what a change
    /// made meanwhile does, row by row: changed, gone, and untouched.
    #[test]
    fn a_change_made_during_the_first_sync_is_judged_by_what_was_known() {
        let root = scratch("since");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        type Row<'a> = (&'a str, fn(&Entry) -> Known, Option<&'a str>, bool, bool);
        let rows: [Row; 8] = [
            // name, what was known, what a change does, gone: deleted there, gone: kept there
            ("same", |m| Known::Same(Stamp::of(m)), Some("upload-modified"), true, false),
            ("ours", |m| Known::Ours(Stamp::of(m)), Some("upload-modified"), true, false),
            ("new", |m| Known::New(Stamp::of(m)), Some("upload-new"), false, false),
            ("downloaded", |m| Known::Downloaded(Stamp::of(m)), Some("upload-modified"), false, true),
            ("theirs", |m| Known::Theirs(Exact::of(m)), None, false, false),
            ("refused", |_| Known::Conflict(Some(1_700_000_000)), None, false, false),
            ("undated", |_| Known::Conflict(None), None, false, false),
            ("alone", |_| Known::LeftAlone, None, false, false),
        ];
        let name = |row: &str| format!("sub/{row}.txt");
        let write = |row: &str, text: &str| std::fs::write(local_path_of(&root, &name(row)), text).unwrap();
        let mut known = HashMap::new();
        for (row, what, ..) in &rows {
            write(row, "compared");
            known.insert(name(row), what(&meta(&root, &name(row))));
        }
        let walked = folders(&root);

        // Nothing changed: nothing goes up and nothing is deleted. A refused
        // download is a change that was seen already.
        let quiet = compare(&root, &known, &walked, false);
        assert_eq!((quiet.uploads, quiet.gone, quiet.kept), (vec![], vec![], vec![]));
        assert_eq!(quiet.conflicts, vec!["sub/refused.txt", "sub/undated.txt"]);

        for (row, ..) in &rows {
            write(row, "saved meanwhile");
        }
        std::fs::write(root.join("sub/brand-new.txt"), b"n").unwrap();
        std::fs::write(root.join("sub/excluded.log"), b"n").unwrap();
        let mut expected: Vec<_> = rows.iter().filter_map(|(row, _, action, ..)| action.map(|a| up(&name(row), 15, a))).collect();
        expected.push(up("sub/brand-new.txt", 1, "upload-new"));
        expected.sort_by(|a, b| a.path.cmp(&b.path));
        let changed = compare(&root, &known, &walked, false);
        assert_eq!(changed.uploads, expected);
        // One that was not replaced, for whatever reason, and was saved here:
        // named, not sent.
        assert_eq!(changed.conflicts, vec!["sub/refused.txt", "sub/theirs.txt", "sub/undated.txt"]);

        // "Newer wins": the refused one is compared again, by time.
        let newer = compare(&root, &known, &walked, true);
        assert!(newer.uploads.contains(&up("sub/refused.txt", 15, "upload-modified")), "{newer:?}");
        assert_eq!(newer.conflicts, vec!["sub/theirs.txt", "sub/undated.txt"]);
        filetime::set_file_mtime(root.join("sub/refused.txt"), filetime::FileTime::from_unix_time(1_600_000_000, 0)).unwrap();
        assert_eq!(compare(&root, &known, &walked, true).conflicts, vec!["sub/refused.txt", "sub/theirs.txt", "sub/undated.txt"]);

        for (row, ..) in &rows {
            std::fs::remove_file(local_path_of(&root, &name(row))).unwrap();
        }
        let names = |pick: fn(&Row) -> bool| {
            let mut out: Vec<_> = rows.iter().filter(|r| pick(r)).map(|(row, ..)| name(row)).collect();
            out.sort();
            out
        };
        let left = compare(&root, &known, &walked, true);
        assert_eq!(left.gone, names(|r| r.3));
        assert_eq!(left.kept, names(|r| r.4));
        assert_eq!(left.conflicts, Vec::<String>::new());

        // The folder they were in went too: the same.
        std::fs::remove_dir_all(root.join("sub")).unwrap();
        let gone = compare(&root, &known, &walked, true);
        assert_eq!((gone.gone, gone.kept, gone.apart), (names(|r| r.3), names(|r| r.4), vec![]));
        let was = Root::at(root.clone()).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        let (_go_on, stop) = watch::channel(false);
        assert!(changed_since(&was, &[], known, &walked, &HashSet::new(), false, &stop).is_err(), "no folder to compare");
    }

    fn ctx<'a>(events: &'a MirrorEvents, local_root: &'a Root, spec: &'a MirrorSpec, sftp: &'a Arc<SftpSession>, status: &'a Arc<Mutex<MirrorStatus>>, stop: &'a watch::Receiver<bool>) -> Ctx<'a> {
        Ctx {
            unsettled: Default::default(),
            was_here: Default::default(),
            kept: Default::default(),
            fresh: Default::default(),
            events,
            session_id: "s",
            mirror_id: "m",
            local_root,
            spec,
            sftp,
            status,
            stop,
        }
    }

    /// The server may have something of its own where a folder was made here that it
    /// had already, and where an upload failed: deleted here, both stay there.
    #[tokio::test]
    async fn what_the_watcher_did_not_send_is_not_deleted_on_the_server() {
        use crate::sftp_list::test_sftp::*;
        let dir = scratch("not-sent");
        std::fs::create_dir(dir.join("theirs")).unwrap();
        std::fs::write(dir.join("refused.txt"), b"mine").unwrap();
        // It has the folder and lets nobody write.
        let (stream, asked) = serve(&[], |r| {
            Some(match r.kind {
                LSTAT | 17 if r.first_string() == "/r/theirs" => attrs_reply(r.id, true), // STAT
                LSTAT | 17 if r.first_string() == "/r/there/f" => attrs_reply(r.id, false),
                LSTAT | 17 => status(r.id, 2),
                OPEN => status(r.id, 3),
                _ => status(r.id, 0),
            })
        });
        let sftp = Arc::new(crate::new_sftp_session(stream).await.expect("init"));
        let (root, spec) = (Root::at(dir.clone()).unwrap(), MirrorSpec { remote: "/r".into(), ..Default::default() });
        let (_go_on, stop) = watch::channel(false);
        let (events, status) = (quiet(), Arc::new(Mutex::new(super::tests::status("m", "s"))));
        let ctx = ctx(&events, &root, &spec, &sftp, &status, &stop);
        let mut deletions = PendingDeletions::default();
        let both = || vec![dir.join("theirs"), dir.join("refused.txt")];
        assert!(apply_batch(&ctx, &mut deletions, both()).await);
        assert_eq!(ctx.unsettled().folders, BTreeSet::from(["theirs".to_string()]));
        assert_eq!(ctx.unsettled().paths, BTreeMap::from([("refused.txt".to_string(), false)]));
        // One that was new, and is there by now: the server's own.
        std::fs::create_dir(dir.join("there")).unwrap();
        std::fs::write(dir.join("there").join("f"), b"mine").unwrap();
        upload_entries(&ctx, vec![up("there/f", 4, "upload-new")], 0).await;
        locked(&ctx.was_here).add("there");
        std::fs::remove_dir_all(dir.join("there")).unwrap();
        assert!(apply_batch(&ctx, &mut deletions, vec![dir.join("there")]).await);
        assert!(deletions.take().is_empty());

        std::fs::remove_dir(dir.join("theirs")).unwrap();
        std::fs::remove_file(dir.join("refused.txt")).unwrap();
        assert!(apply_batch(&ctx, &mut deletions, both()).await);
        assert!(deletions.take().is_empty());
        assert!(!asked.lock().unwrap().iter().any(|kind| [REMOVE, RMDIR].contains(kind)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The mirrored folder itself has been swapped since the scan, by whoever
    /// can write in the one above, or another drive is mounted there: nothing in
    /// what is there now is compared, sent or written to.
    #[tokio::test]
    async fn another_folder_in_the_place_of_the_mirrored_one_is_left_alone() {
        use crate::sftp_list::test_sftp::*;
        let place = scratch("swapped-root");
        for (file, text) in [("mirrored/f.txt", "mine"), ("private/f.txt", "a secret"), ("private/key", "another"), ("private/sub/x", "")] {
            std::fs::create_dir_all(place.join(file).parent().unwrap()).unwrap();
            std::fs::write(place.join(file), text).unwrap();
        }
        let path = place.join("mirrored");
        let root = Root::at(path.clone()).unwrap();
        let known = HashMap::from([("f.txt".to_string(), Known::Same(Stamp::of(&meta(&path, "f.txt"))))]);
        let walked = folders(&path);
        let (_go_on, stop) = watch::channel(false);
        let look = || changed_since(&root, &[], known.clone(), &walked, &HashSet::new(), false, &stop);
        assert_eq!(look().unwrap(), Changed::default());

        // It takes everything and has nothing.
        let (stream, asked) = serve(&[], |r| {
            Some(match r.kind {
                OPEN => handle(r.id, "h"),
                LSTAT | 17 => status(r.id, 2), // STAT
                _ => status(r.id, 0),
            })
        });
        let sftp = Arc::new(crate::new_sftp_session(stream).await.expect("init"));
        let spec = MirrorSpec { remote: "/r".into(), ..Default::default() };
        std::fs::rename(&path, place.join("aside")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(place.join("private"), &path).unwrap();
        #[cfg(not(unix))]
        std::fs::rename(place.join("private"), &path).unwrap();
        assert!(path.join("key").exists());
        assert!(look().is_err());
        assert!(walk_local(&root, &root, &spec, &sftp, None, &mut Scan::default()).await.is_err());
        assert!(local_sha256(&root, &path.join("key")).await.is_err());
        for new in ["new", "new/deeper/file.txt"] {
            assert!(local_target_for_write(&root, new, &rules()).await.is_err(), "{new}");
        }
        assert!(!path.join("new").exists());

        // What the watcher reports there is not even named to the server.
        let status = Arc::new(Mutex::new(super::tests::status("m", "s")));
        let events = quiet();
        let ctx = ctx(&events, &root, &spec, &sftp, &status, &stop);
        let before = asked.lock().unwrap().len();
        locked(&ctx.was_here).add("gone");
        let mut deletions = PendingDeletions::default();
        assert!(apply_batch(&ctx, &mut deletions, vec![path.join("key"), path.join("sub"), path.join("gone")]).await);
        assert_eq!((asked.lock().unwrap().len(), deletions.take().len()), (before, 1), "a deletion is held later (`root_state`)");

        // A folder does not go with a file in it that the server has a version of
        // its own of, nor one that was not compared.
        locked(&ctx.was_here).add_scan(&HashMap::new(), ["d", "d/in", "e", "new", "u"].map(String::from).iter());
        ctx.unsettled().paths.extend([("d/in/theirs", true), ("new/failed", false)].map(|(rel, own)| (rel.to_string(), own)));
        ctx.unsettled().folders.insert("u".into());
        assert!(apply_batch(&ctx, &mut deletions, ["d", "d/in", "d/in/theirs", "d-not-in-it", "e", "new", "u", "u/never"].map(|rel| path.join(rel)).into()).await);
        let mut gone: Vec<_> = deletions.take().into_iter().map(|c| c.rel).collect();
        gone.sort();
        assert_eq!(gone, ["e", "new"]);
        // One the server had before it was made here: said once, with what is in it.
        ctx.unsettled().folders.insert("theirs".into());
        assert!(!ctx.unsettled().named.contains("theirs"));
        assert!(apply_batch(&ctx, &mut deletions, vec![path.join("theirs")]).await);
        assert!(ctx.unsettled().named.contains("theirs") && deletions.take().is_empty());
        ctx.settle("d/in/theirs");
        assert!(apply_batch(&ctx, &mut deletions, vec![path.join("d")]).await);
        assert_eq!(deletions.take().len(), 1, "the user's own version is there now");
        // A folder first known by a file saved in it, in one that was not compared.
        ctx.settle("u/in/mine");
        locked(&ctx.was_here).add("u/known");
        ctx.settle("u/known/mine");
        assert!(apply_batch(&ctx, &mut deletions, ["u/in", "u/known"].map(|rel| path.join(rel)).into()).await);
        assert_eq!(deletions.take().into_iter().map(|c| c.rel).collect::<Vec<_>>(), ["u/known"]);
        // Nor is anything of a file read that was on its way.
        let refused = upload_file(&sftp, &root, &path.join("key"), "/r/key", false, None, &stop).await.unwrap_err().to_string();
        assert!(refused.contains("another one now"), "{refused}");
        assert!(!asked.lock().unwrap().contains(&6), "no WRITE");
        std::fs::remove_dir_all(&place).unwrap();
    }

    /// A start works on the folder its preview looked at, not on the one that
    /// has its path by then.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_takes_no_other_folder_than_its_previews() {
        let (handle, _) = crate::ssh_test_server::logged_in(crate::ssh_test_server::Script::default()).await;
        let place = scratch("start-root");
        let path = place.join("mirrored");
        std::fs::create_dir(&path).unwrap();
        let seen = Seen { root: Root::at(path.clone()).unwrap(), replaced: Default::default() };
        std::fs::rename(&path, place.join("aside")).unwrap();
        std::fs::create_dir(&path).unwrap();
        let spec = MirrorSpec { local: path.to_string_lossy().into(), remote: "/r".into(), ..Default::default() };
        let (ended, mut end) = watch::channel(None);
        let events = MirrorEvents {
            update: Arc::new(move |s: &MirrorStatus| {
                if s.state == "error" {
                    ended.send_replace(s.error.clone());
                }
            }),
            ..quiet()
        };
        start(events, "s1".into(), handle, Arc::default(), spec, Some(seen)).await.unwrap();
        let why = tokio::time::timeout(Duration::from_secs(10), end.wait_for(|e| e.is_some())).await.expect("it ends").unwrap().clone().unwrap();
        assert!(why.contains("another one now"), "{why}");
        std::fs::remove_dir_all(&place).unwrap();
    }

    /// Files gone with their folder, where there is another one now (a file
    /// system that went away leaves its mount point; so does a folder made
    /// again) or a link: named, and not deleted on the server.
    #[test]
    fn files_gone_with_a_folder_that_is_another_one_now_are_not_deleted() {
        let root = scratch("another");
        std::fs::create_dir_all(root.join("usb/deep")).unwrap();
        for file in ["usb/deep/a.txt", "usb/deep/came.txt"] {
            std::fs::write(root.join(file), b"a").unwrap();
        }
        let known = HashMap::from([
            ("usb/deep/a.txt".to_string(), Known::Same(Stamp::of(&meta(&root, "usb/deep/a.txt")))),
            ("usb/deep/came.txt".to_string(), Known::Downloaded(Stamp::of(&meta(&root, "usb/deep/came.txt")))),
        ]);
        let walked = folders(&root);
        std::fs::remove_dir_all(root.join("usb/deep")).unwrap();
        let deleted = compare(&root, &known, &walked, false);
        assert_eq!((deleted.gone, deleted.kept, deleted.apart), (vec!["usb/deep/a.txt".into()], vec!["usb/deep/came.txt".to_string()], vec![]));

        // What is left is not the folder that was walked: on another device, or
        // another folder of the same one.
        let mut other = walked.clone();
        let (was, another) = (walked["usb"], walked[""]);
        for id in [(was.0 ^ 1, was.1), (was.0, another.1)] {
            other.insert("usb".into(), id);
            let left = compare(&root, &known, &other, false);
            assert_eq!((left.gone, left.apart), (vec![], vec!["usb/deep/a.txt".to_string()]), "{id:?}");
            assert_eq!(left.fresh, HashSet::from(["usb".to_string()]), "its files are looked at as new ones");
        }
        std::fs::rename(root.join("usb"), root.join("away")).unwrap();
        std::fs::create_dir(root.join("usb")).unwrap();
        assert_eq!(compare(&root, &known, &walked, false).apart, vec!["usb/deep/a.txt"], "a folder made again");
        std::fs::remove_dir(root.join("usb")).unwrap();
        std::fs::rename(root.join("away"), root.join("usb")).unwrap();
        let mut never = walked;
        never.remove("usb");
        assert_eq!(compare(&root, &known, &never, false).apart, vec!["usb/deep/a.txt"], "one that could not be looked at");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A folder that is still there and cannot be listed any more says nothing
    /// about its files, nor about those further down.
    #[cfg(unix)]
    #[test]
    fn files_of_a_folder_that_cannot_be_listed_any_more_are_not_deleted() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("unlisted");
        std::fs::create_dir_all(root.join("shut/deep")).unwrap();
        let files = ["open.txt", "shut/a.txt", "shut/deep/b.txt"];
        for file in files {
            std::fs::write(root.join(file), b"a").unwrap();
        }
        let known: HashMap<_, _> = files.map(|file| (file.to_string(), Known::Same(Stamp::of(&meta(&root, file))))).into();
        let walked = folders(&root);
        for file in files {
            std::fs::remove_file(root.join(file)).unwrap();
        }
        // One may pass, or not even that.
        for mode in [0o300, 0o000] {
            std::fs::set_permissions(root.join("shut"), std::fs::Permissions::from_mode(mode)).unwrap();
            // Root lists it all the same: nothing to test then.
            if std::fs::read_dir(root.join("shut")).is_err() {
                let left = compare(&root, &known, &walked, false);
                assert_eq!((left.gone, left.apart), (vec!["open.txt".into()], vec!["shut/a.txt".to_string(), "shut/deep/b.txt".into()]), "{mode:o}");
            }
        }
        std::fs::set_permissions(root.join("shut"), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Folders nobody has seen: not one the scan walked, nor one a download
    /// of this sync made.
    #[test]
    fn a_folder_first_seen_at_the_end_is_told_apart() {
        let root = scratch("fresh");
        std::fs::create_dir_all(root.join("walked")).unwrap();
        let walked = folders(&root);
        std::fs::create_dir_all(root.join("made/deep")).unwrap();
        std::fs::write(root.join("made/deep/came.txt"), b"a").unwrap();
        std::fs::create_dir_all(root.join("walked/new/empty")).unwrap();
        let known = HashMap::from([("made/deep/came.txt".to_string(), Known::Downloaded(Stamp::of(&meta(&root, "made/deep/came.txt"))))]);
        let fresh = compare(&root, &known, &walked, false).fresh;
        assert_eq!(fresh, HashSet::from(["walked/new".to_string(), "walked/new/empty".to_string()]));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// "Remote wins" replaces the files the preview listed, as they were then:
    /// no other one, and none saved since, or put there with the length and the
    /// time of the one that was seen.
    #[test]
    fn the_server_wins_only_over_what_the_preview_saw() {
        let root = scratch("as-previewed");
        std::fs::write(root.join("f"), b"one").unwrap();
        let seen = Exact::of(&meta(&root, "f"));
        let replaced = Listed::from([("f".to_string(), seen)]);
        assert_eq!(not_as_previewed(Some(&replaced), "f", Exact::of(&meta(&root, "f"))), None);
        assert_eq!(not_as_previewed(None, "f", seen), None, "without a preview the scan decides alone");
        assert!(not_as_previewed(Some(&replaced), "dir/f", seen).unwrap().contains("did not list it"));
        std::fs::write(root.join("new"), b"two").unwrap();
        filetime::set_file_mtime(root.join("new"), meta(&root, "f").modified.unwrap().into()).unwrap();
        std::fs::rename(root.join("new"), root.join("f")).unwrap();
        let now = Exact::of(&meta(&root, "f"));
        assert_eq!(now.stamp(), seen.stamp(), "the same length and time");
        // On Windows the new file may even get the old one's creation time.
        if cfg!(unix) {
            assert!(not_as_previewed(Some(&replaced), "f", now).unwrap().contains("since the preview"));
        }
        std::fs::write(root.join("f"), b"three").unwrap();
        assert!(not_as_previewed(Some(&replaced), "f", Exact::of(&meta(&root, "f"))).is_some());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A folder swapped for a link since it was seen: not one name in it is
    /// asked of the server, and no download is written into it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_swapped_for_a_link_is_neither_walked_nor_written_through() {
        use crate::sftp_list::test_sftp::*;
        let (root, outside) = (scratch("swapped"), scratch("swapped-outside"));
        std::fs::write(outside.join("private.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("dir")).unwrap();
        // Any file: regular, 3 bytes.
        let attributes = [5u32.to_be_bytes().to_vec(), 3u64.to_be_bytes().to_vec(), 0o100644u32.to_be_bytes().to_vec()].concat();
        let (stream, seen) = serve(&[], move |r| match r.kind {
            OPEN => Some(handle(r.id, "f")),
            17 | LSTAT => Some(packet(105, r.id, &attributes)), // STAT
            _ => Some(status(r.id, 1)),
        });
        let sftp = crate::new_sftp_session(stream).await.expect("init");
        let asked = seen.lock().unwrap().len();
        let spec = MirrorSpec { local: root.to_string_lossy().into(), remote: "/r".into(), ..Default::default() };
        let mut scan = Scan::default();
        let root = Root::at(root).unwrap();
        walk_local(&root, &root.join("dir"), &spec, &sftp, None, &mut scan).await.unwrap();
        assert!(scan.known.is_empty() && scan.folders.is_empty() && scan.blind.contains("dir"));
        assert_eq!((scan.problems.len(), seen.lock().unwrap().len()), (1, asked), "nothing asked of the server");

        let refused = local_target_for_write(&root, "dir/f", &rules()).await.unwrap_err();
        assert!(refused.contains("link"), "{refused}");
        // Swapped between that look and the download: the file goes to the folder
        // that was looked at, wherever it is by now.
        let target = local_target_for_write(&root, "real/f", &rules()).await.unwrap();
        std::fs::rename(root.join("real"), root.join("aside")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("real")).unwrap();
        let (_go_on, stop) = watch::channel(false);
        sftp_download_file(&sftp, "/r/real/f", target, None, &stop).await.unwrap();
        assert!(root.join("aside/f").exists());
        let there: Vec<_> = std::fs::read_dir(&outside).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(there, ["private.txt"]);
        for dir in [&*root, &outside] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// What the user gave leads through a link: the folder is judged, shown and
    /// written to by where it really is, as it was when the mirror first looked.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_mirrored_folder_is_judged_by_where_it_really_is() {
        let base = scratch("really").canonicalize().unwrap();
        std::fs::create_dir_all(base.join("private/proj")).unwrap();
        let (given, private) = (base.join("given"), base.join("private/proj"));
        std::os::unix::fs::symlink(&private, &given).unwrap();
        let text = given.to_string_lossy();
        let root = working_root(&text).await.unwrap();
        assert_eq!((root.real(), &*root), (private.as_path(), given.as_path()));
        // Whoever owns the link puts a folder there while the server answers.
        std::fs::remove_file(&given).unwrap();
        std::fs::create_dir(&given).unwrap();
        assert_eq!(really_at(&root, &text).as_deref(), private.to_str());
        assert_eq!(really_at(&root, private.to_str().unwrap()), None);
        std::fs::remove_dir(&given).unwrap();
        // A link to what no mirror may have, and what is no folder at all.
        std::os::unix::fs::symlink("/etc", &given).unwrap();
        assert!(working_root(&text).await.unwrap_err().contains("/etc"));
        std::fs::write(base.join("file"), b"x").unwrap();
        for bad in [base.join("file"), base.join("missing"), "relative/folder".into()] {
            assert!(working_root(&bad.to_string_lossy()).await.is_err(), "{bad:?}");
        }
        // Where a link of the system's leads is not said.
        #[cfg(target_os = "linux")]
        {
            let why = working_root("/proc/self/cwd").await.unwrap_err();
            assert!(why.contains("Refusing") && !why.contains(std::env::current_dir().unwrap().to_str().unwrap()), "{why}");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A tree another user of a shared folder made without end: walked as far as a
    /// server's is, and the rest left alone, by both walks.
    #[tokio::test]
    async fn a_local_tree_without_end_is_left_alone_at_a_depth() {
        use crate::sftp_list::{test_sftp::*, MAX_WALK_DEPTH};
        let base = scratch("endless");
        // Each made in the one above: its path is longer than a system takes.
        let name = std::ffi::OsStr::new("a-folder-whose-name-is-long-enough-for-that");
        let mut at = Folder::followed(&base).unwrap();
        for _ in 0..MAX_WALK_DEPTH + 2 {
            at = at.make_new(name, 0o700).unwrap();
        }
        drop(at);
        let (stream, _) = serve(&[], |r| Some(status(r.id, 2)));
        let sftp = crate::new_sftp_session(stream).await.expect("init");
        let root = Root::at(base.clone()).unwrap();
        let mut scan = Scan::default();
        let spec = MirrorSpec { remote: "/r".into(), ..Default::default() };
        walk_local(&root, &root, &spec, &sftp, None, &mut scan).await.unwrap();
        assert_eq!((scan.folders.len(), scan.blind.len(), scan.problems.len()), (MAX_WALK_DEPTH + 1, 1, 1));
        let (_go_on, stop) = watch::channel(false);
        let changed = changed_since(&root, &[], HashMap::new(), &scan.folders, &scan.blind, false, &stop).unwrap();
        assert_eq!(changed, Changed::default());
        let changed = changed_since(&root, &[], HashMap::new(), &HashMap::new(), &HashSet::new(), false, &stop).unwrap();
        assert_eq!(changed.fresh.len(), MAX_WALK_DEPTH + 1);
        // From the inside out, for the same reason.
        let mut folders = vec![Folder::followed(&base).unwrap()];
        while let Ok(next) = folders.last().unwrap().enter(name) {
            folders.push(next);
        }
        folders.pop();
        while let Some(above) = folders.pop() {
            above.remove(name).unwrap();
        }
        std::fs::remove_dir(&base).unwrap();
    }

    /// Only what was here is deleted on the server: not a file of its own whose name
    /// a program used here for a moment, nor one of two versions that were kept.
    #[test]
    fn only_what_was_here_is_deleted_on_the_server() {
        let root = scratch("was-here");
        std::fs::write(root.join("f"), b"x").unwrap();
        let stamp = Stamp::of(&meta(&root, "f"));
        std::fs::remove_dir_all(root).unwrap();
        let known = [("d/same", Known::Same(stamp)), ("d/alone", Known::LeftAlone), ("d/new", Known::New(stamp))];
        let known = known.map(|(rel, file)| (rel.to_string(), file)).into();
        let mut here = WasHere::default();
        here.add_scan(&known, [&"d".to_string(), &"empty".to_string(), &String::new()].into_iter());
        let holds = |here: &WasHere| ["d", "d/same", "d/alone", "d/new", "empty", "never", ""].map(|rel| here.holds(rel));
        assert_eq!(holds(&here), [true, true, false, false, true, false, false]);
        here.add("e/f/g");
        assert!(here.holds("e/f") && here.holds("e"), "the folders it is in");
        here.add("e/f-not-in-it");
        here.remove("e/f");
        assert_eq!(["e", "e/f", "e/f/g", "e/f-not-in-it"].map(|rel| here.holds(rel)), [true, false, false, true]);
        here.add("e/f/g");
        assert!(here.holds("e/f"), "made again");
    }

    /// `a.txt` renamed to `A.txt` where the server ignores case.
    #[test]
    fn a_new_spelling_that_was_refused_keeps_the_old_one() {
        let gone = |rel: &str| LocalChange { path: rel.into(), rel: rel.into(), remote: rel.into(), state: LocalState::Gone };
        let mut deletions = vec![gone("d/a.txt"), gone("b.txt")];
        drop_respelled(&mut deletions, &["other".into(), "d/A.txt".into()]);
        assert_eq!(deletions.iter().map(|c| c.rel.as_str()).collect::<Vec<_>>(), ["b.txt"]);
        drop_respelled(&mut deletions, &[]);
        assert_eq!(deletions.len(), 1);
    }

    /// A name that would be another file's on the server, reported by the
    /// watcher: never sent under it, and its deletion never deletes that one.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_watcher_leaves_a_name_with_a_backslash_alone() {
        use std::os::unix::ffi::OsStrExt;
        let root = scratch("backslash");
        std::fs::create_dir_all(root.join("notes")).unwrap();
        std::fs::write(root.join("notes/2024.txt"), b"the real one").unwrap();
        let root = Root::at(root).unwrap();
        let spec = MirrorSpec { local: root.to_string_lossy().into(), remote: "/r".into(), ..Default::default() };
        for odd in [root.join("notes\\2024.txt"), root.join(std::ffi::OsStr::from_bytes(b"caf\xe9.txt"))] {
            // Not every file system takes a name that is not UTF-8.
            if std::fs::write(&odd, b"junk").is_ok() {
                assert!(matches!(look_at(&root, &spec, &odd).await.unwrap().state, LocalState::Unusable), "{odd:?}");
                std::fs::remove_file(&odd).unwrap();
            }
            assert!(look_at(&root, &spec, &odd).await.is_none(), "gone: {odd:?}");
        }
        let real = look_at(&root, &spec, &root.join("notes/2024.txt")).await.unwrap();
        assert!(matches!(real.state, LocalState::File(12)) && real.remote == "/r/notes/2024.txt");
        std::fs::remove_dir_all(&*root).unwrap();
    }

    /// The second look keeps out of what the scan kept out of: folders it could
    /// not list, links, and names that would be another file's on the server.
    /// A stop ends it with nothing to do.
    #[test]
    fn the_second_look_leaves_alone_what_the_scan_did() {
        let root = scratch("alone");
        let outside = scratch("alone-outside");
        for dir in ["blind/below", "open", "was-a-folder"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for file in ["blind/a.txt", "blind/below/b.txt", "open/c.txt", "was-a-folder/d.txt"] {
            std::fs::write(root.join(file), b"x").unwrap();
        }
        let known = HashMap::from([("was-a-folder/d.txt".to_string(), Known::Same(Stamp::of(&meta(&root, "was-a-folder/d.txt"))))]);
        let walked = folders(&root);
        std::fs::write(outside.join("e.txt"), b"x").unwrap();
        std::fs::remove_dir_all(root.join("was-a-folder")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            std::os::unix::fs::symlink(&outside, root.join("was-a-folder")).unwrap();
            std::os::unix::fs::symlink(outside.join("e.txt"), root.join("link.txt")).unwrap();
            std::fs::write(root.join("open\\c.txt"), b"x").unwrap();
            // Not every file system takes a name that is not UTF-8.
            let _ = std::fs::write(root.join(std::ffi::OsStr::from_bytes(b"caf\xe9.txt")), b"x");
        }
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([root.join("was-a-folder"), outside.clone()])
            .status()
            .unwrap()
            .success());

        let blind = HashSet::from(["blind".to_string()]);
        let (go_on, stop) = watch::channel(false);
        let root = Root::at(root).unwrap();
        let changed = changed_since(&root, &[], known.clone(), &walked, &blind, false, &stop).unwrap();
        assert_eq!(changed.uploads, vec![up("open/c.txt", 1, "upload-new")]);
        assert_eq!((changed.gone, changed.apart), (vec![], vec!["was-a-folder/d.txt".to_string()]), "gone, but not deleted");

        go_on.send_replace(true);
        assert_eq!(changed_since(&root, &[], known, &walked, &blind, false, &stop).unwrap(), Changed::default());
        #[cfg(windows)]
        std::fs::remove_dir(root.join("was-a-folder")).unwrap();
        std::fs::remove_dir_all(&*root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    /// Where a watcher upload keeps the server's version: what the first sync
    /// left alone, until an upload of it landed.
    #[test]
    fn what_was_left_alone_stays_so_until_it_goes_up() {
        let root = scratch("unsettled");
        std::fs::write(root.join("f"), b"x").unwrap();
        let theirs = Exact::of(&meta(&root, "f"));
        let file = theirs.stamp();
        let mut landed = Known::New(file);
        landed.uploaded(file);
        assert_eq!(landed, Known::Same(file));
        let mut alone = Known::LeftAlone;
        alone.uploaded(file);
        assert_eq!(alone, Known::LeftAlone);

        let known = HashMap::from([
            ("same".to_string(), Known::Same(file)),
            ("came".to_string(), Known::Downloaded(file)),
            ("ours".to_string(), Known::Ours(file)),
            ("new".to_string(), Known::New(file)),
            ("theirs".to_string(), Known::Theirs(theirs)),
            ("refused".to_string(), Known::Conflict(None)),
            ("a/alone".to_string(), Known::LeftAlone),
        ]);
        let mut unsettled = Unsettled::default();
        unsettled.add(&known, &HashSet::from(["blind".to_string()]), HashSet::from(["there/unlisted".to_string()]), [].iter());
        for rel in ["ours", "new", "theirs", "refused", "a/alone", "blind/x", "blind/deep/y", "there/unlisted/z"] {
            assert!(unsettled.holds(rel), "{rel}");
            unsettled.settle(rel);
            assert!(!unsettled.holds(rel), "{rel} went up");
        }
        for rel in ["same", "came", "a", "blinder/x", "there/x", "never-seen"] {
            assert!(!unsettled.holds(rel), "{rel}");
        }
        assert!(unsettled.holds("blind/another"));
        // The server's folder itself could not be listed: nothing is known.
        assert_eq!(unsettled.own_in("deep"), None);
        unsettled.add(&HashMap::new(), &HashSet::new(), HashSet::from([String::new()]), [String::new(), "deep".into()].iter());
        assert!(unsettled.holds("never-seen") && unsettled.holds("deep/er"));
        assert_eq!(unsettled.own_in("deep"), Some("deep".into()));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
