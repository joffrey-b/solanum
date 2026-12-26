//! Linux, Android and macOS: `openat` and its like, one name at a time.
//! `O_NOFOLLOW` is about the last name of a path, so each call gets one name.

use super::*;
use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{self, AtFlags, FcntlArg, OFlag};
use nix::sys::stat::{fstatat, mkdirat, FileStat, Mode, SFlag};
use nix::unistd::{linkat, unlinkat, UnlinkatFlags};
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

/// The right to pass is enough. `O_DIRECTORY` also has an automounted folder
/// mounted.
#[cfg(not(target_os = "macos"))]
const FOLDER: OFlag = OFlag::O_PATH.union(OFlag::O_DIRECTORY).union(OFlag::O_CLOEXEC);
#[cfg(target_os = "macos")]
const FOLDER: OFlag = OFlag::O_SEARCH.union(OFlag::O_DIRECTORY).union(OFlag::O_CLOEXEC);
pub(super) const ANOTHER_PART: &str = "the part file is not there any more, or another file is in its place; nothing was put in place";
/// How long another program gets to give up its hold on a file.
const LEASE_WAIT: Duration = Duration::from_secs(3);

fn uninterrupted<T>(mut call: impl FnMut() -> nix::Result<T>) -> nix::Result<T> {
    loop {
        match call() {
            Err(Errno::EINTR) => {}
            done => return done,
        }
    }
}

pub(super) fn open_folder(path: &Path) -> io::Result<File> {
    Ok(uninterrupted(|| fcntl::open(path, FOLDER, Mode::empty()))?.into())
}

/// Down from `/`, each folder opened in the one before.
#[cfg(not(target_os = "macos"))]
pub(super) fn reach(path: &Path) -> io::Result<Folder> {
    let names = path.components().filter_map(|c| if let Component::Normal(name) = c { Some(name) } else { None });
    names.into_iter().try_fold(Folder::followed(Path::new("/"))?, |at, name| at.enter(name)).map_err(|e| {
        // The end of it may be missing: as far as there is something, then.
        let there = path.ancestors().find_map(|there| Some((there, there.canonicalize().ok()?)));
        there.filter(|(there, real)| there != real).map_or(e, |(there, real)| leads_elsewhere(there, &real))
    })
}

#[cfg(not(target_os = "macos"))]
pub(super) fn real_path(path: &Path) -> io::Result<PathBuf> {
    path.canonicalize()
}

/// Opened once, by its path; then the system says where that is. Opening a folder
/// makes nothing, so it does not matter where the path led. Not `canonicalize`,
/// which finds a spelling of its own (`/System/Volumes/Data/Users`). The folder goes
/// by the system's answer, whose letters may have the other form (`same`): the write
/// policy reads it as a text.
#[cfg(target_os = "macos")]
pub(super) fn reach(path: &Path) -> io::Result<Folder> {
    let open = open_folder(path)?;
    let real = where_is(&open)?;
    if same(&real, path) { Ok(Folder { open, path: real }) } else { Err(leads_elsewhere(path, &real)) }
}

/// The same names one by one, an `é` in one character or in two: some disks (HFS+,
/// FAT) keep or give another of the two forms than the one they were asked for.
#[cfg(target_os = "macos")]
fn same(a: &Path, b: &Path) -> bool {
    let form = |name: Component| {
        let name = name.as_os_str();
        name.to_str().map_or_else(|| name.to_owned(), |text| icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(text).into_owned().into())
    };
    a.components().map(form).eq(b.components().map(form))
}

#[cfg(target_os = "macos")]
pub(super) fn real_path(path: &Path) -> io::Result<PathBuf> {
    where_is(&open_folder(path)?)
}

/// Not through `nix`, which panics on a name that is not UTF-8.
#[cfg(target_os = "macos")]
fn where_is(folder: &File) -> io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    let mut path = [0u8; nix::libc::PATH_MAX as usize];
    // SAFETY: the system writes at most `PATH_MAX` bytes there, the ending zero
    // among them, and the descriptor stays open while `folder` lives.
    Errno::result(unsafe { nix::libc::fcntl(folder.as_raw_fd(), nix::libc::F_GETPATH, path.as_mut_ptr()) })?;
    let end = path.iter().position(|byte| *byte == 0).unwrap_or(path.len());
    Ok(PathBuf::from(OsStr::from_bytes(&path[..end])))
}

pub(super) fn behind_its_letter(_: &Path) -> Option<PathBuf> {
    None
}

pub(super) fn enter(folder: &Folder, name: &OsStr) -> io::Result<File> {
    let opened = uninterrupted(|| fcntl::openat(&folder.open, name, FOLDER | OFlag::O_NOFOLLOW, Mode::empty()));
    opened.map(File::from).map_err(|e| match e {
        // Which of the two a link gives depends on the system.
        Errno::ENOTDIR | Errno::ELOOP => behind_a_link(),
        e => e.into(),
    })
}

pub(super) fn make_new(folder: &Folder, name: &OsStr, mode: u32) -> io::Result<File> {
    uninterrupted(|| mkdirat(&folder.open, name, bits(mode)))?;
    enter(folder, name)
}

fn bits(mode: u32) -> Mode {
    Mode::from_bits_truncate(mode as nix::libc::mode_t)
}

pub(super) fn create(folder: &Folder, name: &OsStr, mode: u32, _part: bool) -> io::Result<File> {
    let new = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    Ok(uninterrupted(|| fcntl::openat(&folder.open, name, new, bits(mode)))?.into())
}

pub(super) fn look(folder: &Folder, name: &OsStr) -> io::Result<Entry> {
    Ok(entry(&uninterrupted(|| fstatat(&folder.open, name, AtFlags::AT_SYMLINK_NOFOLLOW))?))
}

// The fields' types differ between these systems.
#[allow(clippy::unnecessary_cast)]
fn entry(stat: &FileStat) -> Entry {
    let kind = match SFlag::from_bits_truncate(stat.st_mode as nix::libc::mode_t) & SFlag::S_IFMT {
        SFlag::S_IFREG => Kind::File,
        SFlag::S_IFDIR => Kind::Folder,
        SFlag::S_IFLNK => Kind::Link,
        _ => Kind::Other,
    };
    let time = |secs: i64, nanos: i64| {
        let whole = Duration::from_secs(secs.unsigned_abs());
        let second = if secs < 0 { SystemTime::UNIX_EPOCH.checked_sub(whole) } else { SystemTime::UNIX_EPOCH.checked_add(whole) };
        second?.checked_add(Duration::from_nanos(nanos.try_into().ok()?))
    };
    Entry {
        kind,
        len: stat.st_size as u64,
        modified: time(stat.st_mtime as i64, stat.st_mtime_nsec as i64),
        accessed: time(stat.st_atime as i64, stat.st_atime_nsec as i64),
        changed: time(stat.st_ctime as i64, stat.st_ctime_nsec as i64),
        mode: Some(stat.st_mode as u32 & 0o777),
        // As the standard library widens them (macOS: a device is an i32).
        id: Some((stat.st_dev as u64, stat.st_ino as u64)),
    }
}

pub(super) fn mode_behind(folder: &Folder, link: &OsStr) -> Option<u32> {
    let there = entry(&uninterrupted(|| fstatat(&folder.open, link, AtFlags::empty())).ok()?);
    there.mode.filter(|_| there.kind == Kind::File)
}

#[cfg(target_os = "macos")]
pub(super) fn is_spelled(folder: &Folder, above: &Folder, names: &[&str]) -> io::Result<bool> {
    Ok(where_is(&folder.open)?.strip_prefix(where_is(&above.open)?).is_ok_and(|way| same(way, &names.iter().collect::<PathBuf>())))
}

#[cfg(not(target_os = "macos"))]
pub(super) fn is_spelled(_: &Folder, _: &Folder, _: &[&str]) -> io::Result<bool> {
    Ok(true)
}

pub(super) fn stored(_: &Folder, name: &OsStr) -> io::Result<OsString> {
    Ok(name.to_os_string())
}

pub(super) fn open_file(folder: &Folder, name: &OsStr) -> io::Result<File> {
    // Without O_NONBLOCK a pipe would wait for its writer, for ever.
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let started = Instant::now();
    let file = loop {
        match uninterrupted(|| fcntl::openat(&folder.open, name, flags, Mode::empty())) {
            Ok(file) => break File::from(file),
            // A program holds a lease on the file (Linux; a file server, for a
            // client that has it open) and was asked to end it: an open that may
            // block waits for that.
            Err(Errno::EAGAIN) if started.elapsed() < LEASE_WAIT => std::thread::sleep(Duration::from_millis(50)),
            Err(Errno::EAGAIN) => return Err(io::Error::other("in use by another program")),
            // A link, a socket.
            Err(Errno::ELOOP | Errno::ENXIO) => return Err(io::Error::other(NOT_A_FILE)),
            Err(e) => return Err(e.into()),
        }
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(NOT_A_FILE));
    }
    // Read as any other file from here on.
    fcntl::fcntl(&file, FcntlArg::F_SETFL(OFlag::empty()))?;
    Ok(file)
}

pub(super) fn names(folder: &Folder) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
    let list = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let folder = Dir::from_fd(uninterrupted(|| fcntl::openat(&folder.open, ".", list, Mode::empty()))?)?;
    Ok(folder.into_iter().filter_map(|entry| match entry {
        Ok(entry) if matches!(entry.file_name().to_bytes(), b"." | b"..") => None,
        Ok(entry) => Some(Ok(OsStr::from_bytes(entry.file_name().to_bytes()).to_owned())),
        Err(e) => Some(Err(e.into())),
    }))
}

/// By name, because nothing here renames an open file: somebody who can write in
/// the folder could have put a file of their own in the part's place, so that is
/// looked at last. What they do after it still ends in this folder.
pub(super) fn place(folder: &Folder, part: File, from: &OsStr, to: &OsStr, over: bool) -> io::Result<()> {
    if look(folder, from).ok().and_then(|there| there.id) != Some(file_id::of(&part)?) {
        return Err(io::Error::other(ANOTHER_PART));
    }
    let at = &folder.open;
    let rename = || Ok(uninterrupted(|| fcntl::renameat(at, from, at, to))?);
    if over {
        return rename();
    }
    match uninterrupted(|| linkat(at, from, at, to, AtFlags::empty())) {
        Ok(()) => {
            let _ = unlinkat(at, from, UnlinkatFlags::NoRemoveDir);
            Ok(())
        }
        Err(Errno::EEXIST) => Err(Errno::EEXIST.into()),
        // No hard links here (FAT, some network shares, Android's shared
        // storage): check, then rename.
        Err(_) => nothing_at(folder, to).and_then(|()| rename()),
    }
}

pub(super) fn move_to(folder: &Folder, name: &OsStr, to: &Folder, new: &OsStr) -> io::Result<()> {
    Ok(uninterrupted(|| fcntl::renameat(&folder.open, name, &to.open, new))?)
}

pub(super) fn discard(folder: &Folder, _part: File, name: &OsStr) -> io::Result<()> {
    remove(folder, name)
}

pub(super) fn remove(folder: &Folder, name: &OsStr) -> io::Result<()> {
    let what = if look(folder, name)?.kind == Kind::Folder { UnlinkatFlags::RemoveDir } else { UnlinkatFlags::NoRemoveDir };
    Ok(uninterrupted(|| unlinkat(&folder.open, name, what))?)
}
