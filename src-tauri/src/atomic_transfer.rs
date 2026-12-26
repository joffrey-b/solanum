//! Writing a file so that whoever reads it sees either its old content or the
//! complete new one, never a half-written file (F-025).
//!
//! Remote: [`replace_remote_file`] uploads into a hidden part file next to the
//! target and renames it into place. russh-sftp 3.0 does not expose
//! `posix-rename@openssh.com`, and a plain SFTP v3 rename refuses to replace an
//! existing file (OpenSSH implements it as link + unlink), so an existing
//! target is first moved aside, then the part is renamed in, then the old file
//! is removed; a failure in between puts the old file back. The name is missing
//! for those two round trips, but no content is ever lost. The file is written
//! in place as before (owner decision, like vim's `backupcopy=auto`) when the
//! new file could not carry the target's identity (its owner or group cannot
//! be set, the folder is not writable, the server does not report them), when
//! the target is read-only, is a link to something that is not a regular file,
//! or cannot be renamed (a mount point): a failure there can still leave it
//! partial.
//!
//! [`ReplaceOptions`] adds what the folder mirror needs: the mode of a file
//! that did not exist yet, and a place to move the replaced version to
//! instead of deleting it.
//!
//! Local: [`LocalPart`] writes a download into `<name>.<hex>.part` beside the
//! target and renames it over the target only once it is complete.

use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::inside::{self, Entry, Folder, Kind, Root};

/// Chunk size for streaming: large enough to keep the SSH window busy on
/// high-latency links, small enough for smooth progress and quick cancels.
pub(crate) const CHUNK: usize = 256 * 1024;

/// Name bytes kept from the target's name in a hidden part or aside name, so
/// that `.<name>.<hex>.solanum-part` stays under the usual 255-byte limit.
const MAX_NAME_IN_PART: usize = 200;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplaceError {
    /// The target exists (or appeared meanwhile) and replacing it was not allowed.
    Exists,
    /// The chunk callback asked to stop. The target is unchanged unless the
    /// file was being written in place.
    Cancelled,
    Failed(String),
}

/// How the remote file was written.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Replaced {
    /// There was no file: a part file was renamed to the name.
    New,
    /// The server replaced the target in one rename.
    Renamed,
    /// The target was moved aside, the part renamed into place and the old file
    /// removed. `leftover` names the old file if removing it failed.
    MovedAside { leftover: Option<String> },
    /// Written into the existing file, for the reason given.
    InPlace(&'static str),
    /// The target was moved to [`ReplaceOptions::keep_previous`] (`at`) and the
    /// part renamed into place.
    KeptPrevious { at: String },
}

impl Replaced {
    /// What the user should be told, if anything: a hidden copy of the
    /// previous version that could not be removed.
    pub(crate) fn note(&self) -> Option<String> {
        match self {
            Replaced::MovedAside { leftover: Some(old) } => {
                Some(format!("The previous version could not be deleted and is still on the server as {old}"))
            }
            _ => None,
        }
    }
}

/// Sees each chunk once it was sent, with its offset in the file, and returns
/// false to cancel. The offset starts again at 0 when the upload is redone in
/// place (a target that could not be renamed), so a hash or a progress count
/// can start again too.
pub(crate) type OnChunk<'a> = dyn FnMut(u64, &[u8]) -> bool + Send + 'a;

/// What [`replace_remote_file_with`] does besides writing the content.
#[derive(Default)]
pub(crate) struct ReplaceOptions<'a> {
    /// An existing file at the name may be replaced (otherwise `Exists`).
    pub allow_replace: bool,
    /// A file that did not exist is created with the local file's permission bits
    /// (on Windows, which has none, with the server's default). The server's
    /// umask still applies, as rsync does for new files: never wider than these
    /// bits nor than what the server allows new files.
    pub keep_mode: bool,
    /// Move the file being replaced here (its folder must exist) instead of
    /// deleting it. Not possible when the file is written in place. When that
    /// place is refused, the old file stays beside the target under its
    /// hidden `.solanum-old` name; the result says where it is.
    pub keep_previous: Option<&'a str>,
    /// A file written in place is finished even when `on_chunk` asks to stop:
    /// stopping there would leave it cut short. (A part file still stops at
    /// once; the target is untouched then.)
    pub finish_in_place: bool,
}

enum Target {
    New(String),
    Existing { path: String, attrs: FileAttributes },
    InPlace { path: String, why: &'static str },
}

fn status_code(e: &SftpError) -> Option<StatusCode> {
    match e {
        SftpError::Status(s) => Some(s.status_code),
        _ => None,
    }
}

pub(crate) fn is_not_found(e: &SftpError) -> bool {
    status_code(e) == Some(StatusCode::NoSuchFile)
}

/// Folder and name of a remote (POSIX) path; the folder is empty for a bare name.
fn split_remote(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(0) => ("/", &path[1..]),
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    }
}

fn join_remote(dir: &str, name: &str) -> String {
    match dir {
        "" => name.to_string(),
        "/" => format!("/{name}"),
        _ => format!("{dir}/{name}"),
    }
}

/// `.<name>.<8 hex>.<suffix>`, the name shortened (on a character boundary) so
/// the result stays a valid file name.
pub(crate) fn hidden_sibling_name(name: &str, suffix: &str) -> String {
    let mut end = name.len().min(MAX_NAME_IN_PART);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!(".{}.{}.{}", &name[..end], random_hex(4), suffix)
}

fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// What an upload sends.
#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    Path(&'a Path),
    /// Opened before the server was asked anything: it decides how long that takes.
    Open(&'a std::fs::File),
    /// A file that must be one of the folder `root`'s own when it is opened, not
    /// one behind a link (`inside::open`): the server decides how long its
    /// answers take until then.
    Inside { root: &'a Root, path: &'a Path },
}

async fn open_source(source: Source<'_>) -> Result<tokio::fs::File, ReplaceError> {
    let opened = match source {
        Source::Path(path) => tokio::fs::File::open(path).await.map_err(|e| format!("read {}: {e}", path.display())),
        Source::Open(file) => file.try_clone().map(tokio::fs::File::from_std).map_err(|e| format!("read the local file: {e}")),
        Source::Inside { root, path } => inside::open_async(root, path).await,
    };
    opened.map_err(ReplaceError::Failed)
}

/// The permission bits of the open local file.
#[cfg(unix)]
async fn mode_of(local: &tokio::fs::File) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    local.metadata().await.ok().map(|meta| meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
async fn mode_of(_: &tokio::fs::File) -> Option<u32> {
    None
}

/// Upload the local file `source` to `remote_path` without ever leaving a
/// half-written file under that name (see the module comment for the cases
/// written in place). `allow_replace` false: an existing file at the name is
/// `Exists`, never touched.
pub(crate) async fn replace_remote_file(
    sftp: &SftpSession,
    remote_path: &str,
    source: &Path,
    allow_replace: bool,
    on_chunk: &mut OnChunk<'_>,
) -> Result<Replaced, ReplaceError> {
    let options = ReplaceOptions { allow_replace, ..ReplaceOptions::default() };
    replace_remote_file_with(sftp, remote_path, Source::Path(source), &options, on_chunk).await
}

/// [`replace_remote_file`] with [`ReplaceOptions`].
pub(crate) async fn replace_remote_file_with(
    sftp: &SftpSession,
    remote_path: &str,
    source: Source<'_>,
    options: &ReplaceOptions<'_>,
    on_chunk: &mut OnChunk<'_>,
) -> Result<Replaced, ReplaceError> {
    let target = plan_target(sftp, remote_path, options.allow_replace).await?;
    // Once: its mode and its content are the same file's.
    let mut local = open_source(source).await?;
    match target {
        Target::New(path) => write_through_part(sftp, &path, None, &mut local, options, on_chunk).await,
        Target::Existing { path, attrs } => {
            write_through_part(sftp, &path, Some(attrs), &mut local, options, on_chunk).await
        }
        Target::InPlace { path, why } => write_in_place(sftp, &path, &mut local, options, on_chunk, why).await,
    }
}

async fn plan_target(sftp: &SftpSession, remote_path: &str, allow_replace: bool) -> Result<Target, ReplaceError> {
    let meta = match sftp.symlink_metadata(remote_path).await {
        Ok(m) => m,
        Err(e) if is_not_found(&e) => return Ok(Target::New(remote_path.to_string())),
        Err(e) => return Err(ReplaceError::Failed(format!("{remote_path}: {e}"))),
    };
    let kind = meta.file_type();
    if kind.is_dir() {
        return Err(ReplaceError::Failed(format!("{remote_path} is a folder")));
    }
    if !allow_replace {
        return Err(ReplaceError::Exists);
    }
    if kind.is_symlink() {
        // Replace the file the link leads to, so the link stays a link
        // (OpenSSH's realpath resolves links). Anything else is written
        // through the link, as before.
        if let Ok(real) = sftp.canonicalize(remote_path).await {
            if let Ok(real_meta) = sftp.symlink_metadata(&real).await {
                if real_meta.file_type().is_file() {
                    return Ok(existing_or_in_place(real, real_meta));
                }
            }
        }
        return Ok(Target::InPlace {
            path: remote_path.to_string(),
            why: "it is a link that does not lead to a regular file",
        });
    }
    if kind.is_file() {
        return Ok(existing_or_in_place(remote_path.to_string(), meta));
    }
    if meta.permissions.is_none() {
        return Ok(Target::InPlace { path: remote_path.to_string(), why: UNREPORTED });
    }
    Ok(Target::InPlace { path: remote_path.to_string(), why: "it is not a regular file" })
}

const UNREPORTED: &str = "the server does not report its permissions and owner";

/// A regular file is replaced through a part file only when its identity is
/// known and may be reproduced. A file nobody may write is written in place,
/// which fails as it did before (unless the account may write anything):
/// replacing it would go around its read-only mode.
fn existing_or_in_place(path: String, attrs: FileAttributes) -> Target {
    match attrs.permissions {
        Some(p) if p & 0o222 == 0 => Target::InPlace { path, why: "it is read-only" },
        Some(_) if attrs.uid.is_some() && attrs.gid.is_some() => Target::Existing { path, attrs },
        _ => Target::InPlace { path, why: UNREPORTED },
    }
}

async fn write_through_part(
    sftp: &SftpSession,
    target: &str,
    existing: Option<FileAttributes>,
    local: &mut tokio::fs::File,
    options: &ReplaceOptions<'_>,
    on_chunk: &mut OnChunk<'_>,
) -> Result<Replaced, ReplaceError> {
    let allow_replace = options.allow_replace;
    let (dir, name) = split_remote(target);
    let part = join_remote(dir, &hidden_sibling_name(name, "solanum-part"));
    let mode = match &existing {
        Some(attrs) => attrs.permissions.map(|p| p & 0o7777),
        None if options.keep_mode => mode_of(local).await,
        None => None,
    };

    // Created exclusively, never readable by more people than the target.
    let mut create_attrs = FileAttributes::empty();
    create_attrs.permissions = mode.map(|m| m & 0o777);
    let mut file = match sftp
        .open_with_flags_and_attributes(&part, OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE, create_attrs)
        .await
    {
        Ok(f) => f,
        Err(e) if existing.is_some() && status_code(&e) == Some(StatusCode::PermissionDenied) => {
            return write_in_place(sftp, target, local, options, on_chunk, "its folder is not writable").await;
        }
        Err(e) => {
            // No answer (a timeout): the request may still reach the server
            // and create the part file, so ask for it to go too.
            if status_code(&e).is_none() {
                let _ = sftp.remove_file(&part).await;
            }
            return Err(ReplaceError::Failed(format!("create {part}: {e}")));
        }
    };

    if let Some(attrs) = &existing {
        if let Err(why) = keep_identity(&file, attrs, mode).await {
            drop(file);
            let _ = sftp.remove_file(&part).await;
            return write_in_place(sftp, target, local, options, on_chunk, why).await;
        }
    }

    let written = pump(local, &mut file, on_chunk).await;
    // A replaced file gets its exact mode back; a new one keeps what it was
    // created with (the server's umask applied).
    let exact_mode = if existing.is_some() { mode } else { None };
    let finished = match written {
        Ok(()) => finish_part(&mut file, exact_mode, existing.is_some()).await,
        Err(e) => Err(e),
    };
    if let Err(e) = finished {
        drop(file);
        let _ = sftp.remove_file(&part).await;
        return Err(e);
    }
    drop(file);

    // Keeping the old version means moving it away first, so the one-step
    // rename (which would replace it on servers that allow that) is skipped.
    let keep = options.keep_previous.filter(|_| existing.is_some());
    if keep.is_none() {
        let first_error = match sftp.rename(&part, target).await {
            Ok(()) => return Ok(if existing.is_some() { Replaced::Renamed } else { Replaced::New }),
            Err(e) => e,
        };
        // The rename failed. If the target exists, this server does not replace on
        // rename (OpenSSH): move the old file aside first.
        match sftp.symlink_metadata(target).await {
            Ok(_) => {}
            Err(e) => {
                let _ = sftp.remove_file(&part).await;
                let detail = if is_not_found(&e) { first_error.to_string() } else { e.to_string() };
                return Err(ReplaceError::Failed(format!("rename into {target}: {detail}")));
            }
        }
        if !allow_replace {
            let _ = sftp.remove_file(&part).await;
            return Err(ReplaceError::Exists);
        }
        if existing.is_none() {
            // A file appeared at the name while uploading; its owner and mode
            // were never read, so do not replace it blindly.
            let _ = sftp.remove_file(&part).await;
            return Err(ReplaceError::Failed(format!("{target} appeared while uploading; try again")));
        }
    }
    let hidden_aside = || join_remote(dir, &hidden_sibling_name(name, "solanum-old"));
    let mut aside = match keep {
        Some(at) => at.to_string(),
        None => hidden_aside(),
    };
    let mut moved = sftp.rename(target, &aside).await;
    if keep.is_some() {
        if let Err(e) = &moved {
            // The keeping place was refused (another file system, a name
            // already taken) and the file is still there: move it aside as
            // usual, and keep it there instead of deleting it.
            if status_code(e).is_some() && sftp.symlink_metadata(target).await.is_ok() {
                aside = hidden_aside();
                moved = sftp.rename(target, &aside).await;
            }
        }
    }
    if let Err(e) = moved {
        let _ = sftp.remove_file(&part).await;
        return match sftp.symlink_metadata(target).await {
            // The server refused and the file is where it was (a mount point,
            // an immutable file): write it in place, as before.
            Ok(_) if status_code(&e).is_some() => {
                write_in_place(sftp, target, local, options, on_chunk, "it cannot be renamed (for example a mount point)").await
            }
            Ok(_) => Err(ReplaceError::Failed(format!("could not move {target} aside: {e}"))),
            // No answer came back, but the rename may have happened: put it back.
            Err(_) => Err(ReplaceError::Failed(match sftp.rename(&aside, target).await {
                Ok(()) => format!("could not move {target} aside: {e}"),
                Err(_) => format!("could not move {target} aside: {e}; if it is missing, the previous file may be at {aside}"),
            })),
        };
    }
    if let Err(e) = sftp.rename(&part, target).await {
        let restored = sftp.rename(&aside, target).await;
        let _ = sftp.remove_file(&part).await;
        return Err(ReplaceError::Failed(match restored {
            Ok(()) => format!("rename into {target}: {e}"),
            Err(r) => format!("rename into {target}: {e}; the previous file is kept as {aside} ({r})"),
        }));
    }
    if keep.is_some() {
        return Ok(Replaced::KeptPrevious { at: aside });
    }
    let leftover = match sftp.remove_file(&aside).await {
        Ok(()) => None,
        Err(_) => Some(aside),
    };
    Ok(Replaced::MovedAside { leftover })
}

/// Give the (still empty) part file the target's owner, group and mode, or say
/// why that is not possible. Checked before any content is sent.
async fn keep_identity(
    file: &russh_sftp::client::fs::File,
    target: &FileAttributes,
    mode: Option<u32>,
) -> Result<(), &'static str> {
    const OWNER: &str = "its owner or group cannot be kept";
    const MODE: &str = "its permissions cannot be kept";
    let now = file.metadata().await.map_err(|_| OWNER)?;
    let differs = |want: Option<u32>, have: Option<u32>| want.is_some() && want != have;
    if differs(target.uid, now.uid) || differs(target.gid, now.gid) {
        let mut owner = FileAttributes::empty();
        owner.uid = target.uid.or(now.uid);
        owner.gid = target.gid.or(now.gid);
        if owner.uid.is_none() || owner.gid.is_none() {
            return Err(OWNER);
        }
        file.set_metadata(owner).await.map_err(|_| OWNER)?;
    }
    if let Some(m) = mode {
        let mut perms = FileAttributes::empty();
        perms.permissions = Some(m);
        file.set_metadata(perms).await.map_err(|_| MODE)?;
    }
    let after = file.metadata().await.map_err(|_| OWNER)?;
    if differs(target.uid, after.uid) || differs(target.gid, after.gid) {
        return Err(OWNER);
    }
    if mode.is_some() && after.permissions.map(|p| p & 0o7777) != mode {
        return Err(MODE);
    }
    Ok(())
}

/// After the content: the exact mode again (a write by a non-owner clears
/// setuid/setgid), fsync when replacing (if the server offers it), close.
async fn finish_part(
    file: &mut russh_sftp::client::fs::File,
    mode: Option<u32>,
    replacing: bool,
) -> Result<(), ReplaceError> {
    if let Some(m) = mode {
        let mut perms = FileAttributes::empty();
        perms.permissions = Some(m);
        file.set_metadata(perms).await.map_err(|e| ReplaceError::Failed(format!("set permissions: {e}")))?;
    }
    if replacing {
        file.sync_all().await.map_err(|e| ReplaceError::Failed(format!("sync: {e}")))?;
    }
    file.shutdown().await.map_err(|e| ReplaceError::Failed(format!("close: {e}")))
}

async fn write_in_place(
    sftp: &SftpSession,
    target: &str,
    local: &mut tokio::fs::File,
    options: &ReplaceOptions<'_>,
    on_chunk: &mut OnChunk<'_>,
    why: &'static str,
) -> Result<Replaced, ReplaceError> {
    // A part may have taken all of it already.
    local.rewind().await.map_err(|e| ReplaceError::Failed(format!("read: {e}")))?;
    let mut file = sftp
        .open_with_flags(target, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
        .await
        .map_err(|e| ReplaceError::Failed(format!("open {target}: {e}")))?;
    let mut finishing = |offset: u64, chunk: &[u8]| {
        let go_on = on_chunk(offset, chunk);
        go_on || options.finish_in_place
    };
    if let Err(e) = pump(local, &mut file, &mut finishing).await {
        let _ = file.shutdown().await;
        return Err(e);
    }
    file.shutdown().await.map_err(|e| ReplaceError::Failed(format!("close {target}: {e}")))?;
    Ok(Replaced::InPlace(why))
}

async fn pump(
    source: &mut tokio::fs::File,
    file: &mut russh_sftp::client::fs::File,
    on_chunk: &mut OnChunk<'_>,
) -> Result<(), ReplaceError> {
    let mut buf = vec![0u8; CHUNK];
    let mut offset: u64 = 0;
    loop {
        let n = source.read(&mut buf).await.map_err(|e| ReplaceError::Failed(format!("read: {e}")))?;
        if n == 0 {
            return Ok(());
        }
        file.write_all(&buf[..n]).await.map_err(|e| ReplaceError::Failed(format!("write: {e}")))?;
        if !on_chunk(offset, &buf[..n]) {
            return Err(ReplaceError::Cancelled);
        }
        offset += n as u64;
    }
}

/// A download in progress: `<name>.<hex>.part` in the target's folder, put in
/// its place by [`LocalPart::commit`]. Dropped without a commit (an error, a
/// cancel), the part file is removed and the target was never touched.
///
/// The folder is held open from the start, and everything is done in it by name:
/// whatever is at its path by then, a link most of all, nothing lands elsewhere.
pub(crate) struct LocalPart {
    folder: Folder,
    part: OsString,
    target: OsString,
    file: Option<tokio::fs::File>,
    /// The same open file: `file` may still be writing when it is dropped, and
    /// Windows deletes a part through nothing else meanwhile.
    own: Option<std::fs::File>,
    /// The mode it gets, if that is known: the one of the very file it was
    /// decided to replace, or one for the user alone. Otherwise what has the name
    /// says it.
    mode: Option<u32>,
    committed: bool,
}

#[derive(Debug)]
pub(crate) enum CommitError {
    /// A file appeared at the target and replacing was not allowed.
    Exists,
    Io(String),
}

impl From<io::Error> for CommitError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Why [`LocalPart::commit_over`] put nothing in place.
#[derive(Debug)]
pub(crate) enum CommitOverError {
    /// The file to replace is not the one the decision was made about any more.
    Changed,
    /// The file to replace is gone.
    Gone,
    Commit(CommitError),
}

impl From<CommitError> for CommitOverError {
    fn from(e: CommitError) -> Self {
        Self::Commit(e)
    }
}

/// A local file as it was when something was decided about it: another length
/// or modification time means it changed since. Read with [`inside::look`], or
/// from the open file ([`LocalPart::put`]), never from a folder listing's
/// record, which may be older on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    pub(crate) fn of(there: &Entry) -> Self {
        Self { len: there.len, modified: there.modified }
    }
}

/// A local file that may be replaced: its stamp, and what also changes when
/// another version is put there with the same length and time kept (`cp -p`,
/// `rsync -t`). Only for a file nobody but the user touches in between: placing a
/// download changes these on its own file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Exact {
    stamp: Stamp,
    changed: Option<SystemTime>,
    /// Unix alone: some file servers make theirs up for Windows.
    id: Option<crate::file_id::FileId>,
    mode: Option<u32>,
}

impl Exact {
    pub(crate) fn of(there: &Entry) -> Self {
        Self { stamp: Stamp::of(there), changed: there.changed, id: there.id.filter(|_| cfg!(unix)), mode: there.mode }
    }

    pub(crate) fn stamp(&self) -> Stamp {
        self.stamp
    }
}

impl LocalPart {
    /// `target`, a name in `folder`, must already be checked
    /// (`local_path::download_target`, or the folder download's and the mirror's
    /// checks). `over`: the file it was decided to replace; `None`: whatever is
    /// there by now.
    pub(crate) async fn create(folder: Folder, target: &OsStr, over: Option<Exact>) -> io::Result<Self> {
        Self::create_as(folder, target, over.and_then(|file| file.mode)).await
    }

    async fn create_as(folder: Folder, target: &OsStr, mode: Option<u32>) -> io::Result<Self> {
        let target = target.to_os_string();
        inside::aside(move || {
            // A file being replaced: the part is never readable by more people
            // than the file it replaces (the umask may narrow it further; `put`
            // sets the exact mode).
            let at_first = mode.or_else(|| folder.mode_to_keep(&target)).unwrap_or(0o666);
            let mut part = Self { folder, part: OsString::new(), target, file: None, own: None, mode, committed: true };
            for _ in 0..8 {
                part.part = local_part_name(&part.target.to_string_lossy()).into();
                match part.folder.create_part(&part.part, at_first) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    made => {
                        let file = made?;
                        part.committed = false;
                        part.own = file.try_clone().ok();
                        part.file = Some(tokio::fs::File::from_std(file));
                        return Ok(part);
                    }
                }
            }
            Err(io::Error::other("could not pick a free temporary name"))
        })
        .await
    }

    /// Add `data`. It is written when this returns, not only on its way: a part
    /// dropped then is gone at once.
    pub(crate) async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let file = self.file.as_mut().expect("the part file is open until commit");
        file.write_all(data).await?;
        file.flush().await
    }

    /// Put the finished part in place. `replace`: the user agreed to replace
    /// whatever is at the target (synced to disk first, then renamed over it,
    /// which replaces a symlink there rather than writing through it).
    /// Otherwise nothing at the target is ever replaced: `Exists` if a file
    /// appeared meanwhile.
    pub(crate) async fn commit(self, replace: bool) -> Result<(), CommitError> {
        self.put(replace, None, |_, _| Ok(())).await.map(drop)
    }

    /// Put the finished part in place of the file `over` describes, and of no
    /// other: `Changed` or `Gone` if the target is not that file any more, looked
    /// at as the last thing before the rename. `None`: there was no file, and
    /// one that appeared meanwhile is kept (`Exists`). `mtime` (Unix seconds)
    /// goes on the part before it can be seen: set later, it could land on
    /// what the user saved in between. Answers with the stamp of what is there
    /// now.
    pub(crate) async fn commit_over(self, over: Option<Exact>, mtime: Option<u32>) -> Result<Stamp, CommitOverError> {
        // A server that gives no time: the one it is finished at, written down,
        // so that closing the file cannot move it (Windows, network shares) and
        // the stamp holds.
        let modified = mtime.map_or_else(SystemTime::now, |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs.into()));
        self.put(over.is_some(), Some(modified), move |folder, target| {
            let Some(expected) = over else { return Ok(()) };
            match folder.look(target) {
                Ok(there) if there.kind == Kind::File && Exact::of(&there) == expected => Ok(()),
                Ok(_) => Err(CommitOverError::Changed),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Err(CommitOverError::Gone),
                Err(e) => Err(CommitError::from(e).into()),
            }
        })
        .await
    }

    /// The last things done to the complete part, all on the open file: another
    /// user who can write in this folder may have put a link in its place, and
    /// by its name a mode or a time would go to what that leads to. A part that
    /// `replaces` a file takes its mode and is on the disk before it does.
    /// `agreed`: what is looked at last, before it gets its name.
    async fn put<E: From<CommitError> + Send + 'static>(
        mut self,
        replaces: bool,
        modified: Option<SystemTime>,
        agreed: impl FnOnce(&Folder, &OsStr) -> Result<(), E> + Send + 'static,
    ) -> Result<Stamp, E> {
        let mut file = self.file.take().expect("a part is committed once");
        file.flush().await.map_err(CommitError::from)?;
        let file = file.into_std().await;
        let put = tokio::task::spawn_blocking(move || {
            // On every way out the file is closed before the part is removed,
            // which Windows needs: the last of these is dropped first.
            let mut part = self;
            let file = file;
            if replaces {
                take_mode(&file, part.mode.or_else(|| part.folder.mode_to_keep(&part.target))).map_err(CommitError::from)?;
            }
            if let Some(time) = modified {
                // Best effort: without it the mirror's next start compares by content.
                let _ = file.set_modified(time);
            }
            if replaces {
                file.sync_all().map_err(CommitError::from)?;
            }
            let meta = file.metadata().map_err(CommitError::from)?;
            agreed(&part.folder, &part.target)?;
            // `file` alone from here on: `place` may have to close it.
            drop(part.own.take());
            match part.folder.place(file, &part.part, &part.target, replaces) {
                Ok(()) => {
                    part.committed = true;
                    Ok(Stamp { len: meta.len(), modified: meta.modified().ok() })
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(CommitError::Exists.into()),
                Err(e) => Err(CommitError::from(e).into()),
            }
        });
        put.await.unwrap_or_else(|e| Err(CommitError::Io(e.to_string()).into()))
    }
}

/// The folder `target` is in, whatever links lead there, and its name.
async fn followed(target: &Path) -> io::Result<(Folder, OsString)> {
    let (Some(dir), Some(name)) = (target.parent().map(Path::to_path_buf), target.file_name()) else {
        return Err(io::Error::other("the target has no folder"));
    };
    Ok((inside::aside(move || Folder::followed(&dir)).await?, name.to_os_string()))
}

/// Write `content` to the file the user has just picked in a "Save as" dialog,
/// which follows links as every program does. What has the name there, a link most
/// of all (the name offered can be guessed, and somebody else may have put one
/// there), is replaced once everything is written, and never written through.
/// `private`: for the user's eyes alone (Unix), whatever it replaces.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) async fn save_as(picked: &Path, content: &mut (impl AsyncRead + Unpin), private: bool) -> Result<(), String> {
    let (folder, name) = followed(picked).await.map_err(|e| e.to_string())?;
    let mut part = LocalPart::create_as(folder, &name, private.then_some(0o600)).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; CHUNK];
    loop {
        match content.read(&mut buf).await.map_err(|e| e.to_string())? {
            0 => break,
            n => part.write(&buf[..n]).await.map_err(|e| e.to_string())?,
        }
    }
    part.commit(true).await.map_err(|e| match e {
        CommitError::Exists => "a file with this name appeared meanwhile".into(),
        CommitError::Io(e) => e,
    })
}

impl Drop for LocalPart {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.file.take());
            let _ = match self.own.take() {
                Some(own) => self.folder.discard(own, &self.part),
                None => self.folder.remove(&self.part),
            };
        }
    }
}

/// Overwriting used to truncate the file in place, which kept its mode (a 0600
/// file stays 0600). Setuid/setgid are not carried over: a write by its owner
/// would have cleared them too.
#[cfg(unix)]
fn take_mode(file: &std::fs::File, mode: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    mode.map_or(Ok(()), |mode| file.set_permissions(std::fs::Permissions::from_mode(mode)))
}

#[cfg(not(unix))]
fn take_mode(_: &std::fs::File, _: Option<u32>) -> io::Result<()> {
    Ok(())
}

/// `<name>.<8 hex>.part`, or `solanum-<16 hex>.part` when that would not be a
/// usable name here (too long).
fn local_part_name(name: &str) -> String {
    let candidate = format!("{}.{}.part", name, random_hex(4));
    let fits = candidate.len() <= 255 && candidate.encode_utf16().count() <= 255;
    if fits && crate::local_path::local_name_problem(&candidate, crate::local_path::LocalOs::current()).is_none() {
        candidate
    } else {
        format!("solanum-{}.part", random_hex(8))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("solanum-atomic-{tag}-{}", random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    fn there(path: &Path) -> Entry {
        Folder::followed(path.parent().unwrap()).unwrap().look(path.file_name().unwrap()).unwrap()
    }

    /// Where `part` is.
    #[cfg(unix)]
    fn at(part: &LocalPart) -> PathBuf {
        part.folder.path().join(&part.part)
    }

    async fn write_part(target: &Path, data: &[u8]) -> LocalPart {
        let (folder, name) = followed(target).await.unwrap();
        let mut part = LocalPart::create(folder, &name, None).await.unwrap();
        part.write(data).await.unwrap();
        part
    }

    /// The mirror's downloads replace only the file they were decided on: one
    /// changed, gone or turned into a link since stays, and no part file is left.
    /// What lands has the server's time from the first moment it is there.
    #[tokio::test]
    async fn a_download_replaces_only_the_file_it_was_compared_with() {
        let dir = scratch("over");
        let target = dir.join("a.txt");
        let exact = |p: &Path| Exact::of(&there(p));
        let at = |p: &Path| filetime::FileTime::from_last_modification_time(&std::fs::metadata(p).unwrap()).unix_seconds();

        std::fs::write(&target, b"old").unwrap();
        let compared = exact(&target);
        let landed = write_part(&target, b"the server's").await.commit_over(Some(compared), Some(1_700_000_000)).await.unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"the server's");
        let landed_as = exact(&target);
        assert_eq!((at(&target), landed), (1_700_000_000, landed_as.stamp()));

        // Saved since: another length; the same length at another time; and
        // (known only where the file's own identity is) the same of both, as
        // a copy that keeps its times leaves it.
        let same_time = |p: &Path| filetime::set_file_mtime(p, filetime::FileTime::from_unix_time(1_700_000_000, 0)).unwrap();
        let saves: [(&[u8], bool); 3] = [(b"a save meanwhile", false), (b"THE SERVER'S", false), (b"THE server'S", true)];
        for (saved, keeps_time) in saves.into_iter().filter(|s| cfg!(unix) || !s.1) {
            // File times advance in steps of a few milliseconds.
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            std::fs::write(&target, saved).unwrap();
            if keeps_time {
                same_time(&target);
                assert_eq!(exact(&target).stamp(), landed, "nothing but its identity tells it");
            }
            let refused = write_part(&target, b"the server's").await.commit_over(Some(landed_as), Some(1_700_000_000)).await;
            assert!(matches!(refused, Err(CommitOverError::Changed)), "{refused:?}");
            assert_eq!(std::fs::read(&target).unwrap(), saved);
        }
        std::fs::remove_file(&target).unwrap();
        let refused = write_part(&target, b"x").await.commit_over(Some(landed_as), None).await;
        assert!(matches!(refused, Err(CommitOverError::Gone)), "{refused:?}");
        assert!(names(&dir).is_empty(), "no part file and no target: {:?}", names(&dir));

        // A folder, or a link, where the file was.
        std::fs::create_dir(&target).unwrap();
        assert!(matches!(write_part(&target, b"x").await.commit_over(Some(landed_as), None).await, Err(CommitOverError::Changed)));
        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::fs::write(dir.join("elsewhere"), b"old").unwrap();
            let elsewhere = exact(&dir.join("elsewhere"));
            std::os::unix::fs::symlink(dir.join("elsewhere"), &link).unwrap();
            assert!(matches!(write_part(&link, b"x").await.commit_over(Some(elsewhere), None).await, Err(CommitOverError::Changed)));
            assert_eq!(std::fs::read(dir.join("elsewhere")).unwrap(), b"old");
        }

        // Nothing was there: one that appeared is kept.
        let new = dir.join("new.txt");
        write_part(&new, b"n").await.commit_over(None, Some(1_700_000_000)).await.unwrap();
        assert_eq!(at(&new), 1_700_000_000);
        let refused = write_part(&new, b"m").await.commit_over(None, None).await;
        assert!(matches!(refused, Err(CommitOverError::Commit(CommitError::Exists))), "{refused:?}");
        assert_eq!(std::fs::read(&new).unwrap(), b"n");
        assert!(!names(&dir).iter().any(|n| n.ends_with(".part")), "{:?}", names(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn remote_paths_split_and_join() {
        assert_eq!(split_remote("/etc/nginx/nginx.conf"), ("/etc/nginx", "nginx.conf"));
        assert_eq!(split_remote("/top"), ("/", "top"));
        assert_eq!(split_remote("bare"), ("", "bare"));
        assert_eq!(join_remote("/", "x"), "/x");
        assert_eq!(join_remote("", "x"), "x");
        assert_eq!(join_remote("/a/b", "x"), "/a/b/x");
    }

    #[test]
    fn hidden_names_stay_short_and_valid() {
        let n = hidden_sibling_name("config.yml", "solanum-part");
        assert!(n.starts_with(".config.yml.") && n.ends_with(".solanum-part"), "{n}");
        let long = "é".repeat(200); // 400 bytes
        let n = hidden_sibling_name(&long, "solanum-part");
        assert!(n.len() <= 255, "{} bytes", n.len());
        assert!(!n.contains('/'));
    }

    #[tokio::test]
    async fn a_finished_download_appears_and_leaves_no_part() {
        let dir = scratch("new");
        let target = dir.join("report.pdf");
        write_part(&target, b"complete").await.commit(false).await.unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"complete");
        assert_eq!(names(&dir), vec!["report.pdf"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// F-025: an overwriting download that fails or is cancelled leaves the
    /// existing file as it was (the old code truncated it when opening it).
    #[tokio::test]
    async fn a_failed_overwriting_download_keeps_the_old_file() {
        let dir = scratch("keep");
        let target = dir.join("report.pdf");
        std::fs::write(&target, b"the old, complete content").unwrap();
        drop(write_part(&target, b"partial").await);
        assert_eq!(std::fs::read(&target).unwrap(), b"the old, complete content");
        assert_eq!(names(&dir), vec!["report.pdf"], "the part file is removed");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A download given up while a piece of it is on its way to the disk (a task
    /// that is aborted): the part goes when that is done, on Windows too, where
    /// nobody else can delete it as long as it is open.
    #[tokio::test]
    async fn a_part_dropped_while_it_is_written_goes_too() {
        let dir = scratch("in-flight");
        let data = vec![7u8; 2 * CHUNK];
        for _ in 0..50 {
            let mut part = write_part(&dir.join("report.pdf"), b"").await;
            // Returns with the write still running.
            part.file.as_mut().unwrap().write_all(&data).await.unwrap();
            drop(part);
        }
        assert!(crate::ssh_test_server::eventually(|| names(&dir).is_empty()).await, "{:?}", names(&dir));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn replacing_puts_the_new_content_in_place() {
        let dir = scratch("replace");
        let target = dir.join("report.pdf");
        std::fs::write(&target, b"old").unwrap();
        write_part(&target, b"new and longer").await.commit(true).await.unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new and longer");
        assert_eq!(names(&dir), vec!["report.pdf"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_file_that_appeared_meanwhile_is_not_replaced() {
        let dir = scratch("race");
        let target = dir.join("report.pdf");
        let part = write_part(&target, b"downloaded").await;
        std::fs::write(&target, b"someone else's").unwrap();
        assert!(matches!(part.commit(false).await, Err(CommitError::Exists)));
        assert_eq!(std::fs::read(&target).unwrap(), b"someone else's");
        assert_eq!(names(&dir), vec!["report.pdf"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_name_too_long_for_a_suffix_gets_a_short_part_name() {
        let dir = scratch("long");
        let target = dir.join("n".repeat(250));
        let part = write_part(&target, b"x").await;
        let part_name = part.part.to_string_lossy().into_owned();
        assert!(part_name.starts_with("solanum-") && part_name.ends_with(".part"), "{part_name}");
        part.commit(false).await.unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"x");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Overwriting keeps the local file's mode, as the old in-place write did.
    #[cfg(unix)]
    #[tokio::test]
    async fn overwriting_keeps_the_local_file_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        let target = dir.join(".env");
        std::fs::write(&target, b"SECRET=old").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let part = write_part(&target, b"SECRET=new").await;
        let while_writing = std::fs::metadata(at(&part)).unwrap().permissions().mode() & 0o777;
        assert_eq!(while_writing & !0o600, 0, "the part is never wider than the file it replaces: {while_writing:o}");
        part.commit(true).await.unwrap();
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&target).unwrap(), b"SECRET=new");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// What replaces a file it was compared with has that one's mode from the start,
    /// whatever has the name by then.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_part_takes_the_mode_of_the_file_that_was_compared() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode-compared");
        let target = dir.join("key");
        std::fs::write(&target, b"old").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let compared = Exact::of(&there(&target));
        // Somebody else's, which everybody may read and write.
        std::fs::rename(&target, dir.join("aside")).unwrap();
        std::fs::write(&target, b"theirs").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o666)).unwrap();
        let folder = Folder::followed(&dir).unwrap();
        let mut part = LocalPart::create(folder, OsStr::new("key"), Some(compared)).await.unwrap();
        part.write(b"a secret").await.unwrap();
        assert_eq!(std::fs::metadata(at(&part)).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(matches!(part.commit_over(Some(compared), None).await, Err(CommitOverError::Changed)));
        assert_eq!(names(&dir), ["aside", "key"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Only the file that was written is put in place, not one that took its name
    /// since. (On Windows nobody can move it while it is open.)
    #[cfg(unix)]
    #[tokio::test]
    async fn a_part_another_file_took_the_place_of_is_not_put_there() {
        let dir = scratch("swapped");
        let part = write_part(&dir.join("a.txt"), b"the server's").await;
        std::fs::rename(at(&part), dir.join("aside")).unwrap();
        std::fs::write(at(&part), b"somebody else's").unwrap();
        let refused = part.commit_over(None, None).await;
        assert!(matches!(refused, Err(CommitOverError::Commit(CommitError::Io(_)))), "{refused:?}");
        assert_eq!(names(&dir), ["aside"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The two "Save as" dialogs: what is at the picked name is replaced as a whole.
    #[tokio::test]
    async fn a_file_saved_as_replaces_what_has_the_name() {
        let dir = scratch("save-as");
        let target = dir.join("notes.txt");
        for text in ["first", "a second and longer one", ""] {
            save_as(&target, &mut text.as_bytes(), false).await.unwrap();
            assert_eq!(std::fs::read_to_string(&target).unwrap(), text);
        }
        assert_eq!(names(&dir), ["notes.txt"]);
        assert!(save_as(&dir.join("none").join("notes.txt"), &mut "x".as_bytes(), false).await.is_err());
        // Something that fails on the way leaves the old file.
        std::fs::write(&target, b"before").unwrap();
        assert_eq!(save_as(&target, &mut failing(), false).await.unwrap_err(), "the source fails");
        assert_eq!((std::fs::read(&target).unwrap(), names(&dir)), (b"before".to_vec(), vec!["notes.txt".to_string()]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            // The folder the user picked may be a link, the file's name must not
            // lead anywhere.
            std::fs::create_dir(dir.join("real")).unwrap();
            symlink(dir.join("real"), dir.join("folder")).unwrap();
            symlink(&target, dir.join("real").join("copy.solanum")).unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
            for _ in 0..2 {
                save_as(&dir.join("folder").join("copy.solanum"), &mut "a profile".as_bytes(), true).await.unwrap();
                let saved = dir.join("real").join("copy.solanum");
                assert!(!std::fs::symlink_metadata(&saved).unwrap().is_symlink());
                assert_eq!((std::fs::read(&saved).unwrap(), mode(&saved)), (b"a profile".to_vec(), 0o600));
                assert_eq!((std::fs::read(&target).unwrap(), mode(&target)), (b"before".to_vec(), 0o644));
                // An older copy that others can read.
                std::fs::set_permissions(&saved, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Gives some of its bytes, and then an error.
    fn failing() -> impl AsyncRead + Unpin {
        struct Failing(bool);
        impl AsyncRead for Failing {
            fn poll_read(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<io::Result<()>> {
                if std::mem::replace(&mut self.0, true) {
                    return std::task::Poll::Ready(Err(io::Error::other("the source fails")));
                }
                buf.put_slice(b"some of it");
                std::task::Poll::Ready(Ok(()))
            }
        }
        Failing(false)
    }

    /// A folder that is a link by the time the part is complete: the file is put
    /// in place in the folder it was made in, wherever that is by now, and nothing
    /// of what the link leads to is touched, a part of the same name included.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_part_stays_in_the_folder_it_was_made_in() {
        let (base, outside) = (scratch("behind"), scratch("behind-outside"));
        let (dir, aside) = (base.join("dir"), base.join("aside"));
        for commit in [true, false] {
            std::fs::create_dir(&dir).unwrap();
            let part = write_part(&dir.join("a.txt"), b"the server's").await;
            std::fs::rename(&dir, &aside).unwrap();
            std::os::unix::fs::symlink(&outside, &dir).unwrap();
            for name in [OsStr::new("a.txt"), part.part.as_os_str()] {
                std::fs::write(outside.join(name), b"somebody else's").unwrap();
            }
            let there = names(&outside);
            if commit { part.commit(true).await.unwrap() } else { drop(part) }
            assert_eq!(names(&aside), if commit { vec!["a.txt"] } else { vec![] });
            assert_eq!(names(&outside), there);
            assert!(there.iter().all(|name| std::fs::read(outside.join(name)).unwrap() == b"somebody else's"));
            std::fs::remove_file(&dir).unwrap();
            std::fs::remove_dir_all(&aside).unwrap();
        }
        for dir in [base, outside] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// Another user who can write in the folder puts a link where the part is:
    /// what the link leads to gets neither the mode of the file being replaced
    /// (also theirs to choose) nor the server's time.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_in_the_parts_place_passes_nothing_on() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (dir, outside) = (scratch("planted"), scratch("planted-outside"));
        let (target, mine) = (dir.join("a"), outside.join("mine"));
        std::fs::write(&mine, b"mine").unwrap();
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o600)).unwrap();
        let look = |p: &Path| std::fs::symlink_metadata(p).unwrap();
        let state = |p: &Path| (look(p).mode(), look(p).mtime(), look(p).ctime(), look(p).ctime_nsec());
        let before = state(&mine);
        for way in ["overwrite", "over", "changed", "new"] {
            let _ = std::fs::remove_file(&target);
            std::fs::write(&target, b"wide open").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o777)).unwrap();
            let compared = Exact::of(&there(&target));
            let part = write_part(&target, b"the server's").await;
            std::fs::remove_file(at(&part)).unwrap();
            std::os::unix::fs::symlink(&mine, at(&part)).unwrap();
            let refused = match way {
                "overwrite" => part.commit(true).await.unwrap_err().into(),
                "over" => part.commit_over(Some(compared), Some(1_700_000_000)).await.unwrap_err(),
                "changed" => {
                    std::fs::write(&target, b"changed since").unwrap();
                    part.commit_over(Some(compared), Some(1_700_000_000)).await.unwrap_err()
                }
                _ => {
                    std::fs::remove_file(&target).unwrap();
                    part.commit_over(None, Some(1_700_000_000)).await.unwrap_err()
                }
            };
            assert_eq!(matches!(refused, CommitOverError::Changed), way == "changed", "{way}: {refused:?}");
            assert_eq!(names(&dir), if way == "new" { vec![] } else { vec!["a"] }, "{way}");
            assert_eq!(state(&mine), before, "{way}");
        }
        for dir in [dir, outside] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replacing_a_symlink_replaces_the_link_not_what_it_points_to() {
        let dir = scratch("link");
        let outside = scratch("outside");
        let elsewhere = outside.join("precious.txt");
        std::fs::write(&elsewhere, b"keep me").unwrap();
        std::fs::set_permissions(&elsewhere, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
        let target = dir.join("report.pdf");
        std::os::unix::fs::symlink(&elsewhere, &target).unwrap();
        write_part(&target, b"downloaded").await.commit(true).await.unwrap();
        assert!(!std::fs::symlink_metadata(&target).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"downloaded");
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"keep me");
        // Anybody can make a link to a file everybody may write to.
        assert_eq!(there(&target).mode, Some(0o644));
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }
}
