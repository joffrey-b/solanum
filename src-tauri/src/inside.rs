//! Folders held open, and what is done in them by one name at a time, so that
//! nothing Solanum reads, writes or deletes here goes through a link, even while
//! somebody swaps folders for links: another user of a shared folder can do that
//! between any look at a path and its use. What counts is the folder that is
//! open, not where a path led a moment before.
//!
//! The way to a folder ([`reach`]) is taken literally. Links are followed once,
//! when a path is typed, picked or listed ([`real_path`]); a link on the way of a
//! path that was real then means that something changed since, and nothing is
//! done. From there on every step takes one plain name in an open [`Folder`]: on
//! Unix by `openat` and its like, on Windows by `NtCreateFile` relative to the
//! folder's handle, where the system is also asked where what was opened is
//! (inside/windows.rs says why).
//!
//! The folder mirror's folder ([`Root`]) may be a link: the user chose it, and it
//! is known by its identity. It is opened for each file anew, not kept open, which
//! would keep the USB stick it is on from being removed; so each time it must
//! still be the folder it was at first. Hard links are files like any other, and a
//! network share follows its own links on its server: neither is seen here.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use crate::file_id::{self, FileId};

#[cfg(unix)]
#[path = "inside/unix.rs"]
mod system;
#[cfg(windows)]
#[path = "inside/windows.rs"]
mod system;
#[cfg(test)]
pub(crate) mod tests;

const NOT_A_FILE: &str = "no longer a regular file here";
/// Said with the kind `NotADirectory`: see [`behind_a_link`].
const BEHIND_A_LINK: &str = "a folder on the way to it is a link now, or none; nothing goes through it";
const ANOTHER_ROOT: &str = "the folder there is another one now than the one chosen (replaced? another drive?); start again to use it";

/// The folder everything of a mirror is reached from: the one that was at `path`
/// when this was made. Whoever can write in the folder above can put another one
/// there, or a link, and so can a drive that is mounted at the same place.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Default))]
pub(crate) struct Root {
    path: PathBuf,
    /// Where that was, links followed.
    real: PathBuf,
    /// `None`: the file system does not say.
    id: Option<FileId>,
}

impl Root {
    pub(crate) fn at(path: PathBuf) -> io::Result<Self> {
        // Its links are followed once: the folder that is known from here on is the
        // one at `real`, whatever the path leads to a moment later.
        let real = real_path(&path)?;
        let id = reach(&real)?.id();
        Ok(Self { path, real, id })
    }

    /// Where the folder really was when this was made: what a policy judges and
    /// the user is shown.
    pub(crate) fn real(&self) -> &Path {
        &self.real
    }

    /// The folder, open, if it still is that one.
    pub(crate) fn hold(&self) -> io::Result<Folder> {
        let folder = Folder::followed(&self.path)?;
        if self.id.is_some() && self.id != folder.id() {
            return Err(io::Error::other(ANOTHER_ROOT));
        }
        Ok(folder)
    }
}

/// Its path, for what is not about reaching a file.
impl std::ops::Deref for Root {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

/// An open folder. Each call takes one plain name and is about what has that name
/// in this very folder, wherever the folder is by now.
#[derive(Debug)]
pub(crate) struct Folder {
    /// Good for going through it and no more: what is done in it asks for its own
    /// rights, so a folder one may write in but not list works.
    open: File,
    /// The way it was reached.
    path: PathBuf,
}

/// What a name in a folder stands for, a link not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Folder,
    /// A symbolic link; on Windows a junction too.
    Link,
    /// A pipe, a socket, a device.
    #[cfg_attr(windows, allow(dead_code))]
    Other,
}

/// What is at a name, as of one moment.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub(crate) kind: Kind,
    pub(crate) len: u64,
    pub(crate) modified: Option<SystemTime>,
    pub(crate) accessed: Option<SystemTime>,
    /// Differs for another version put there with the same length and time: on
    /// Unix when anything of it last changed, on Windows when it was made.
    pub(crate) changed: Option<SystemTime>,
    /// The permission bits. `None` on Windows, which has others.
    pub(crate) mode: Option<u32>,
    /// `None`: the file system does not say.
    pub(crate) id: Option<FileId>,
}

/// `AlreadyExists` if something has the name `to`, for the systems that cannot
/// give a file a name only where nothing has it. Not to know is an error too.
fn nothing_at(folder: &Folder, to: &OsStr) -> io::Result<()> {
    match folder.look(to) {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// On the way down there is something else than a folder: a link most of all.
fn behind_a_link() -> io::Error {
    io::Error::new(io::ErrorKind::NotADirectory, BEHIND_A_LINK)
}

/// `name`, if it is one plain name and not a way to somewhere else. On Windows a
/// `:` would name one of a file's streams.
fn one_name(name: &OsStr) -> io::Result<&OsStr> {
    let bytes = name.as_encoded_bytes();
    let way = |b: &u8| matches!(b, 0 | b'/') || cfg!(windows) && matches!(b, b'\\' | b':');
    if matches!(bytes, b"" | b"." | b"..") || bytes.iter().any(way) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("not a single plain name: {name:?}")));
    }
    Ok(name)
}

/// The folder at `path`, which must be its real path ([`real_path`]): one that
/// leads through a link, or is spelled otherwise than the system does (Windows,
/// macOS), is refused, and the message says where it leads.
pub(crate) fn reach(path: &Path) -> io::Result<Folder> {
    let plain = |c| matches!(c, Component::Prefix(_) | Component::RootDir | Component::Normal(_));
    if !path.is_absolute() || !path.components().all(plain) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("not a plain absolute path: {}", path.display())));
    }
    // To compare two paths passes over a `.` and a second separator; whoever reads the
    // folder's path as a text (the write policy) must not find them there.
    system::reach(&path.components().collect::<PathBuf>())
}

/// `reach`, for a folder that need not be there yet: the deepest one on the way
/// that is, and the names left to `make` in it.
pub(crate) fn reach_new(path: &Path) -> io::Result<(Folder, Vec<OsString>)> {
    as_far_as_it_is_there(path, reach)
}

/// `reach_new`, links followed: for a path the user typed, picked or set, and that
/// is looked at for the first time.
pub(crate) fn find_new(path: &Path) -> io::Result<(Folder, Vec<OsString>)> {
    as_far_as_it_is_there(path, |there| reach(&real_path(there)?))
}

fn as_far_as_it_is_there(path: &Path, open: impl Fn(&Path) -> io::Result<Folder>) -> io::Result<(Folder, Vec<OsString>)> {
    let (mut there, mut missing) = (path, Vec::new());
    loop {
        match (open(there), there.parent(), there.file_name()) {
            (Err(e), Some(above), Some(name)) if e.kind() == io::ErrorKind::NotFound => {
                missing.insert(0, name.to_owned());
                there = above;
            }
            (opened, ..) => return Ok((opened?, missing)),
        }
    }
}

/// Where the folder at `path` really is, links followed, as [`reach`] takes it.
pub(crate) fn real_path(path: &Path) -> io::Result<PathBuf> {
    system::real_path(path)
}

/// Whether Windows, or a file server for it, may have made `name` up to stand for a
/// longer one (`GITCON~1`, `A FILE~1.TXT`).
pub(crate) fn may_be_short(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    let (start, end) = name.rsplit_once('.').unwrap_or((&name, ""));
    start.contains('~') && start.chars().count() <= 8 && end.chars().count() <= 3
}

/// `path` with what its drive letter stands for (a network share, another folder) in
/// that one's place, where a drive has a letter and it stands for something else.
pub(crate) fn behind_its_letter(path: &Path) -> Option<PathBuf> {
    system::behind_its_letter(path)
}

/// `e` with the path it is about, once.
pub(crate) fn about(path: &Path, e: &io::Error) -> String {
    let (path, e) = (path.display().to_string(), e.to_string());
    if e.starts_with(&path) { e } else { format!("{path}: {e}") }
}

/// `path` was a folder's real path and is none now. Somebody else may have picked
/// the names in the other one, and the user is asked to judge it.
fn leads_elsewhere(path: &Path, real: &Path) -> io::Error {
    use crate::open_guard::{shown_path, visible_text};
    let [path, real] = [path, real].map(|path| visible_text(&shown_path(path)));
    io::Error::other(format!("{path} is reached through a link now, which leads to {real}; open that folder if it is the one you mean"))
}

impl Folder {
    /// The folder `path` leads to, through links too.
    pub(crate) fn followed(path: &Path) -> io::Result<Self> {
        Ok(Self { open: system::open_folder(path)?, path: path.to_path_buf() })
    }

    /// The way it was reached, for messages and for programs that take a path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// What tells it from another one, where the file system says.
    pub(crate) fn id(&self) -> Option<FileId> {
        file_id::of(&self.open).ok()
    }

    fn below(&self, name: &OsStr, open: File) -> Self {
        Self { open, path: self.path.join(name) }
    }

    /// The folder at `name`, never a link to one.
    pub(crate) fn enter(&self, name: &OsStr) -> io::Result<Self> {
        Ok(self.below(name, system::enter(self, one_name(name)?)?))
    }

    /// A new folder at `name`, where nothing may be yet. `mode`: its permissions
    /// on Unix, as the umask allows.
    pub(crate) fn make_new(&self, name: &OsStr, mode: u32) -> io::Result<Self> {
        Ok(self.below(name, system::make_new(self, one_name(name)?, mode)?))
    }

    /// The folder at `name`, made if it is not there.
    pub(crate) fn make(&self, name: &OsStr, mode: u32) -> io::Result<Self> {
        match self.make_new(name, mode) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => self.enter(name),
            made => made,
        }
    }

    /// This folder, held once more.
    pub(crate) fn again(&self) -> io::Result<Self> {
        Ok(Self { open: self.open.try_clone()?, path: self.path.clone() })
    }

    /// The folder at `dir`, this one or one reached from it through folders alone.
    pub(crate) fn go(self, dir: &Path) -> io::Result<Self> {
        let names = names(&self.path, dir)?;
        names.into_iter().try_fold(self, |at, name| at.enter(name))
    }

    /// The regular file at `path`, reached from here through folders alone, open for
    /// reading.
    pub(crate) fn open_at(&self, path: &Path) -> io::Result<File> {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return Err(io::Error::other(NOT_A_FILE)) };
        self.again()?.go(dir)?.open_file(name)
    }

    /// Down from here through the folders `names`, made where they are missing.
    pub(crate) fn make_all(&self, names: &[impl AsRef<OsStr>]) -> io::Result<Self> {
        names.iter().try_fold(self.again()?, |at, name| match at.enter(name.as_ref()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => at.make(name.as_ref(), 0o777),
            entered => entered,
        })
    }

    /// `make_all`, for names that go below a folder the user has files in. One
    /// that has another spelling of an existing folder (a case variant on a disk
    /// that ignores case, a Windows short name like `GIT~1`) is refused: a server's
    /// `.GIT/hooks/x` would land in `.git/hooks`.
    pub(crate) fn make_way(&self, names: &[&str]) -> io::Result<Self> {
        let mut at = self.again()?;
        let mut making = false;
        for (n, name) in names.iter().enumerate() {
            at = match at.enter(OsStr::new(name)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Nothing is made in a wrong one either.
                    if !std::mem::replace(&mut making, true) {
                        at.is_the_one_named(self, &names[..n])?;
                    }
                    // It may be there by now: other downloads make it too.
                    at.make(OsStr::new(name), 0o777)?
                }
                entered => entered?,
            };
        }
        at.is_the_one_named(self, names)?;
        Ok(at)
    }

    /// An error if this folder, reached from `above` by `names`, is spelled otherwise.
    pub(crate) fn is_the_one_named(&self, above: &Folder, names: &[&str]) -> io::Result<()> {
        if self.is_spelled(above, names)? {
            return Ok(());
        }
        let why = format!("{:?} is another spelling of a folder that is there; nothing is written in it (to bring the two together, give them one name)", names.join("/"));
        Err(io::Error::new(io::ErrorKind::NotADirectory, why))
    }

    /// A new file at `name`, where nothing may be yet, open for writing.
    pub(crate) fn create(&self, name: &OsStr, mode: u32) -> io::Result<File> {
        system::create(self, one_name(name)?, mode, false)
    }

    /// `create`, for a file that [`Folder::place`] puts in place when it is
    /// complete, or that may have to be deleted again ([`Folder::discard`]).
    pub(crate) fn create_part(&self, name: &OsStr, mode: u32) -> io::Result<File> {
        system::create(self, one_name(name)?, mode, true)
    }

    /// What is at `name`.
    pub(crate) fn look(&self, name: &OsStr) -> io::Result<Entry> {
        system::look(self, one_name(name)?)
    }

    /// The name the system has for what is at `name`, a link itself: `.vimrc` for
    /// Windows' `VIMRC~1`. As given on the other systems, where another spelling of a
    /// name is no other text to the write policy.
    pub(crate) fn stored(&self, name: &OsStr) -> io::Result<OsString> {
        system::stored(self, one_name(name)?)
    }

    /// The permission bits of the regular file at `name`, or of the one a link
    /// there leads to, for a file that is to take its place. Those others may
    /// write to count for the file itself alone: anybody can make a link.
    pub(crate) fn mode_to_keep(&self, name: &OsStr) -> Option<u32> {
        match self.look(name).ok()? {
            Entry { kind: Kind::File, mode, .. } => mode,
            Entry { kind: Kind::Link, .. } => system::mode_behind(self, name).map(|mode| mode & !0o022),
            _ => None,
        }
    }

    /// Whether the way from `above` down to here, `names`, is spelled as the
    /// system has it: not in other capitals, nor by a short name. Linux does not
    /// say, and yes stands for that. No names, nothing to ask: a file server may
    /// refuse the question for a folder the user can only pass on the way.
    pub(crate) fn is_spelled(&self, above: &Folder, names: &[&str]) -> io::Result<bool> {
        Ok(names.is_empty() || system::is_spelled(self, above, names)?)
    }

    /// The regular file at `name`, open for reading.
    pub(crate) fn open_file(&self, name: &OsStr) -> io::Result<File> {
        system::open_file(self, one_name(name)?)
    }

    /// The names in it, in no order. The first error is the end of them: a disk or
    /// a server that fails would go on failing.
    pub(crate) fn names(&self) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
        Ok(to_the_first_error(system::names(self)?))
    }

    /// `part`, made here by `create_part` as `from`, gets the name `to`. `over`:
    /// in place of a file or a link that has it; otherwise only if nothing has
    /// (`AlreadyExists`). On an error the part is still at `from`.
    pub(crate) fn place(&self, part: File, from: &OsStr, to: &OsStr, over: bool) -> io::Result<()> {
        system::place(self, part, one_name(from)?, one_name(to)?, over)
    }

    /// Delete `part`, made here by `create_part` as `name`, also while something
    /// is still being written to it by another handle.
    pub(crate) fn discard(&self, part: File, name: &OsStr) -> io::Result<()> {
        system::discard(self, part, one_name(name)?)
    }

    /// What is at `name`, a link itself, gets the name `new` in `to` (which may be
    /// this folder) if nothing has it there. The same name in other capitals is no
    /// other one, where the disk does not tell them apart.
    pub(crate) fn move_to(&self, name: &OsStr, to: &Folder, new: &OsStr) -> io::Result<()> {
        let (name, new) = (one_name(name)?, one_name(new)?);
        let lower = |name: &OsStr| name.to_string_lossy().to_lowercase();
        let id = |name: &OsStr| self.look(name).ok()?.id;
        let respelled = || lower(name) == lower(new) && self.id().is_some() && self.id() == to.id() && id(name).is_some_and(|this| id(new) == Some(this));
        match nothing_at(to, new) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && respelled() => {}
            nothing => nothing?,
        }
        system::move_to(self, name, to, new)
    }

    /// Delete what is at `name`: a file, a link (not what it leads to) or an empty
    /// folder.
    pub(crate) fn remove(&self, name: &OsStr) -> io::Result<()> {
        system::remove(self, one_name(name)?)
    }
}

/// Deletes what is at `name` in `folder`: a file, a link itself, or a folder with
/// everything in it, never through a link. What somebody else deletes meanwhile is
/// gone too; anything else ends it.
pub(crate) fn delete_all(folder: &Folder, name: &OsStr) -> io::Result<()> {
    /// A folder on the way to its end.
    struct Emptied {
        folder: Folder,
        name: OsString,
        /// What is left in it.
        folders: Vec<OsString>,
    }
    fn gone(result: io::Result<()>) -> io::Result<()> {
        result.or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
    }
    // A list, not a call within a call: somebody else can make a tree without end.
    let start = |above: &Folder, name: OsString| -> io::Result<Emptied> {
        let folder = above.enter(&name)?;
        let mut folders = Vec::new();
        // All names first: some systems lose their place when what they list goes.
        for inner in folder.names()?.collect::<io::Result<Vec<_>>>()? {
            match folder.look(&inner) {
                Ok(there) if there.kind == Kind::Folder => folders.push(inner),
                Ok(_) => gone(folder.remove(&inner))?,
                Err(e) => gone(Err(e))?,
            }
        }
        Ok(Emptied { folder, name, folders })
    };
    if folder.look(name)?.kind != Kind::Folder {
        return folder.remove(name);
    }
    let mut way = vec![start(folder, name.to_owned())?];
    while let Some(at) = way.last_mut() {
        if let Some(inner) = at.folders.pop() {
            match start(&at.folder, inner) {
                Ok(next) => way.push(next),
                Err(e) => gone(Err(e))?,
            }
            continue;
        }
        let Some(Emptied { folder: empty, name, .. }) = way.pop() else { break };
        // Closed first: on some disks Windows deletes nothing that is open.
        drop(empty);
        gone(way.last().map_or(folder, |above| &above.folder).remove(&name))?;
    }
    Ok(())
}

fn to_the_first_error<T>(mut items: impl Iterator<Item = io::Result<T>>) -> impl Iterator<Item = io::Result<T>> {
    let mut failed = false;
    std::iter::from_fn(move || {
        let item = if failed { None } else { items.next() };
        failed |= matches!(item, Some(Err(_)));
        item
    })
}

/// The names that lead from `root` to `path`, each a plain one.
fn names<'a>(root: &Path, path: &'a Path) -> io::Result<Vec<&'a OsStr>> {
    let below = path.strip_prefix(root).ok();
    below
        .and_then(|rel| rel.components().map(|c| if let Component::Normal(name) = c { Some(name) } else { None }).collect())
        .ok_or_else(|| io::Error::other("not a path in this folder"))
}

/// The folder at `dir`, or the nearest one above it that is there, reached from
/// `root` through folders alone.
pub(crate) fn nearest(root: &Root, dir: &Path) -> io::Result<Folder> {
    let mut at = root.hold()?;
    for name in names(root, dir)? {
        match at.enter(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            entered => at = entered?,
        }
    }
    Ok(at)
}

/// The folder at `dir`, if it is `root` or reached from it through folders alone.
pub(crate) fn folder(root: &Root, dir: &Path) -> io::Result<Folder> {
    root.hold()?.go(dir)
}

/// The folder `path` is in, as [`folder`] gives it, and its name there.
fn parent<'a>(root: &Root, path: &'a Path) -> io::Result<(&'a Path, &'a OsStr)> {
    let names = names(root, path)?;
    names.last().and_then(|name| Some((path.parent()?, *name))).ok_or_else(|| io::Error::other(NOT_A_FILE))
}

/// What is at `path`, reached from `root` through folders alone. `None`: nothing,
/// and maybe not even the folder it was in.
pub(crate) fn look(root: &Root, path: &Path) -> io::Result<Option<Entry>> {
    let (dir, name) = parent(root, path)?;
    let there = nearest(root, dir)?;
    if there.path() != dir {
        return Ok(None);
    }
    match there.look(name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        found => found.map(Some),
    }
}

/// The file at `path` open for reading, if it is a regular one, reached from
/// `root` through folders alone.
pub(crate) fn open(root: &Root, path: &Path) -> Result<File, String> {
    let open = || {
        let (dir, name) = parent(root, path)?;
        folder(root, dir)?.open_file(name)
    };
    open().map_err(|e: io::Error| format!("local {path:?}: {e}"))
}

/// `open`, off the async workers.
pub(crate) async fn open_async(root: &Root, path: &Path) -> Result<tokio::fs::File, String> {
    let (root, path) = (root.clone(), path.to_path_buf());
    let opened = tokio::task::spawn_blocking(move || open(&root, &path)).await;
    opened.unwrap_or_else(|e| Err(e.to_string())).map(tokio::fs::File::from_std)
}

/// `look`, off the async workers.
pub(crate) async fn look_async(root: &Root, path: &Path) -> io::Result<Option<Entry>> {
    let (root, path) = (root.clone(), path.to_path_buf());
    aside(move || look(&root, &path)).await
}

/// `work`, off the async workers.
pub(crate) async fn aside<T: Send + 'static>(work: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<T> {
    tokio::task::spawn_blocking(work).await.unwrap_or_else(|e| Err(io::Error::other(e)))
}
