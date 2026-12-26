//! Windows: names opened relative to a folder's handle (`NtCreateFile`), and
//! files renamed and deleted through their own.
//!
//! A folder that is held open can still be turned into a junction, in place,
//! while it is empty, and nobody documents where a name opened in it leads then.
//! Whether it is one at the moment says nothing: it can be a folder again before
//! anybody looks. So the one function that opens a name in a folder
//! ([`open_or_make`]) asks the system where what it opened is, and compares that
//! with where the folder is, before anything is read, written or deleted.

use super::*;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Prefix;
use windows::core::{PCWSTR, PWSTR};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FileDispositionInformation, FileDispositionInformationEx, FileRenameInformation, FileRenameInformationEx, NtCreateFile,
    NtSetInformationFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_DELETE, FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_POSIX_SEMANTICS, FILE_INFORMATION_CLASS, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT,
    NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS,
};
use windows::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_BAD_NETPATH, ERROR_BAD_NET_NAME, ERROR_FILE_NOT_FOUND, ERROR_INVALID_DRIVE,
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_NO_MORE_FILES, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE,
    STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, UNICODE_STRING, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    FileFullDirectoryInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, MoveFileExW, QueryDosDeviceW, DELETE, FILE_ACCESS_RIGHTS,
    FILE_ATTRIBUTE_NORMAL, FILE_FULL_DIR_INFO, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
    FILE_NAME_NORMALIZED, FILE_NAME_OPENED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GETFINALPATHNAMEBYHANDLE_FLAGS, MOVEFILE_REPLACE_EXISTING, MOVE_FILE_FLAGS, SYNCHRONIZE, VOLUME_NAME_DOS, VOLUME_NAME_NT,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;

/// What passing through a folder and looking at a file take: next to nothing.
const LOOK: FILE_ACCESS_RIGHTS = FILE_ACCESS_RIGHTS(FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0);
const SHARED: FILE_SHARE_MODE = FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0);
const NO_OPTION: NTCREATEFILE_CREATE_OPTIONS = NTCREATEFILE_CREATE_OPTIONS(0);

fn handle(file: &File) -> HANDLE {
    HANDLE(file.as_raw_handle())
}

/// As the errors of the standard library, with their texts and their kinds; but a
/// file server or a drive that went away, which it may call "not found" too, does
/// not say that a file is gone: a deletion could follow from it.
pub(super) fn os_error(code: WIN32_ERROR) -> io::Error {
    let error = io::Error::from_raw_os_error(code.0 as i32);
    if [ERROR_BAD_NETPATH, ERROR_BAD_NET_NAME, ERROR_INVALID_DRIVE].contains(&code) { io::Error::other(error) } else { error }
}

/// The three below alone say that nothing has a name: a drive that was pulled out
/// becomes "file not found" as well.
pub(super) fn done(status: NTSTATUS) -> io::Result<()> {
    if status.is_ok() {
        return Ok(());
    }
    // SAFETY: a number in, a number out.
    let error = os_error(WIN32_ERROR(unsafe { RtlNtStatusToDosError(status) }));
    let gone = [STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_NO_SUCH_FILE].contains(&status);
    Err(if error.kind() == io::ErrorKind::NotFound && !gone { io::Error::other(error) } else { error })
}

fn called<T>(result: windows::core::Result<T>) -> io::Result<T> {
    result.map_err(|e| WIN32_ERROR::from_error(&e).map_or_else(|| io::Error::other(e.message()), os_error))
}

/// Whether the system, or this file system, does not know what it was asked for.
/// An older way may do then, never on any other error.
pub(super) fn unknown_here(e: &io::Error) -> bool {
    [ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER].iter().any(|code| e.raw_os_error() == Some(code.0 as i32))
}

/// What a junction or a link there leads to.
pub(super) fn open_folder(path: &Path) -> io::Result<File> {
    let folder = file_id::handle(path)?;
    if folder.metadata()?.is_dir() { Ok(folder) } else { Err(io::ErrorKind::NotADirectory.into()) }
}

/// Opened once, by its path; then the system says where that is. Opening a folder
/// makes nothing, so it does not matter where the path led.
pub(super) fn reach(path: &Path) -> io::Result<Folder> {
    let folder = Folder::followed(path)?;
    let real = where_is(&folder.open)?;
    if same(path, &real) { Ok(folder) } else { Err(leads_elsewhere(path, &real)) }
}

pub(super) fn real_path(path: &Path) -> io::Result<PathBuf> {
    where_is(&open_folder(path)?)
}

fn where_is(folder: &File) -> io::Result<PathBuf> {
    let said = |form| path_of(folder, form, VOLUME_NAME_DOS).map(|path| PathBuf::from(OsString::from_wide(&path)));
    // The first one needs access to every folder above, which a share in a company
    // may not give.
    if let Ok(path) = said(FILE_NAME_NORMALIZED) {
        return Ok(path);
    }
    // The folder is there, it is open: this must not read like one that is missing.
    let unsaid = |e| io::Error::other(format!("Windows does not say where this folder is (a drive made by a program of its own?): {e}"));
    without_short_names(said(FILE_NAME_OPENED).map_err(unsaid)?)
}

/// `path`, which is as it was opened: a short name in it would stay one, and the write
/// policy, which reads the path, would not know a protected folder by it.
pub(super) fn without_short_names(path: PathBuf) -> io::Result<PathBuf> {
    let short = path.iter().find(|name| may_be_short(name));
    let why = short.map(|name| io::Error::other(format!("{name:?} in its path may be a short name, and the file server does not say for what")));
    why.map_or(Ok(path), Err)
}

/// `path` without its drive letter, if that stands for a network share or, by `subst`,
/// for a folder: spelled as the system then says where a folder is ([`real_path`]). This
/// computer's own list of its letters is read; no file server is asked.
pub(super) fn behind_its_letter(path: &Path) -> Option<PathBuf> {
    let Some(Component::Prefix(start)) = path.components().next() else { return None };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = start.kind() else { return None };
    let start = stands_for(&device_behind(&format!("{}:", char::from(drive)))?)?;
    Some(path.components().skip(2).fold(PathBuf::from(start), |path, step| path.join(step)))
}

/// What the system has for `letter` (`H:`), if anything.
pub(super) fn device_behind(letter: &str) -> Option<String> {
    let letter = wide(OsStr::new(letter));
    let mut device = vec![0u16; 2048];
    // SAFETY: the name ends in a zero, and both outlive the call.
    let length = unsafe { QueryDosDeviceW(PCWSTR(letter.as_ptr()), Some(&mut device)) } as usize;
    // Each of its answers ends in a zero; the first one holds.
    let device = device.get(..length)?.split(|unit| *unit == 0).next()?;
    Some(String::from_utf16_lossy(device)).filter(|device| !device.is_empty())
}

/// `\??\C:\folder` and `\??\UNC\server\share` (`subst`), or a network's
/// `\Device\LanmanRedirector\;H:0000000000012345\server\share`; `None` for a disk's
/// own letter (`\Device\HarddiskVolume3`).
pub(super) fn stands_for(device: &str) -> Option<String> {
    if let Some(folder) = device.strip_prefix(r"\??\") {
        return Some(folder.strip_prefix(r"UNC\").map_or_else(|| folder.to_string(), |share| format!(r"\\{share}")));
    }
    let (_, share) = device.rsplit_once(r"\;")?.1.split_once('\\')?;
    Some(format!(r"\\{share}"))
}

/// Whether the two are spelled the same, but for the `\\?\` that the system's
/// answers have and a path shown to the user has not.
fn same(a: &Path, b: &Path) -> bool {
    let start = |path: &Path| match path.components().next() {
        Some(Component::Prefix(start)) => match start.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => Some((OsString::from(char::from(drive).to_ascii_uppercase().to_string()), None)),
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => Some((server.to_owned(), Some(share.to_owned()))),
            _ => None,
        },
        _ => None,
    };
    start(a).is_some() && start(a) == start(b) && a.components().skip(1).eq(b.components().skip(1))
}

/// Where `file` is, as the system says.
fn path_of(file: &File, form: GETFINALPATHNAMEBYHANDLE_FLAGS, volume: GETFINALPATHNAMEBYHANDLE_FLAGS) -> io::Result<Vec<u16>> {
    let mut path = vec![0u16; 512];
    for _ in 0..3 {
        // SAFETY: the handle stays open while `file` lives.
        let length = unsafe { GetFinalPathNameByHandleW(handle(file), &mut path, GETFINALPATHNAMEBYHANDLE_FLAGS(form.0 | volume.0)) } as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        // Longer than the room it had: the length it needs.
        if length < path.len() {
            path.truncate(length);
            return Ok(path);
        }
        path.resize(length + 1, 0);
    }
    Err(io::Error::other("its folder keeps being renamed"))
}

/// Whether `file` is in the folder open as `folder`, itself and not further down.
/// Both answers come from the same call, so that upper and lower case, short
/// names, a `subst` drive and network paths need no care.
pub(super) fn is_in(folder: &File, file: &File, form: GETFINALPATHNAMEBYHANDLE_FLAGS) -> io::Result<bool> {
    const SEPARATOR: u16 = b'\\' as u16;
    // `\Device\HarddiskVolume3\...`: the one form every volume has.
    let mut folder = path_of(folder, form, VOLUME_NAME_NT)?;
    if folder.last() != Some(&SEPARATOR) {
        folder.push(SEPARATOR);
    }
    let file = path_of(file, form, VOLUME_NAME_NT)?;
    Ok(file.strip_prefix(folder.as_slice()).is_some_and(|name| !name.contains(&SEPARATOR)))
}

/// What is at `name` in `folder`: a link there itself, never what it leads to,
/// and only if it really is in this folder. A file that another program replaces
/// or deletes right after it was opened is in no folder any more: the name is asked
/// for again then.
fn open_in(folder: &Folder, name: &OsStr, access: FILE_ACCESS_RIGHTS) -> io::Result<File> {
    let open = || open_or_make(folder, name, access, SHARED, FILE_OPEN, NO_OPTION);
    let mut opened = open();
    for _ in 0..2 {
        match &opened {
            // `behind_a_link`: the system's own error of this kind has a number.
            Err(e) if e.kind() == io::ErrorKind::NotADirectory && e.raw_os_error().is_none() => opened = open(),
            _ => break,
        }
    }
    opened
}

/// The same, and with `FILE_CREATE` for something new.
fn open_or_make(
    folder: &Folder,
    name: &OsStr,
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    how: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
) -> io::Result<File> {
    let file = open_from(&folder.open, name, access, share, how, options | FILE_OPEN_REPARSE_POINT)?;
    // No answer is a no: whoever turned the folder into a junction can also move
    // or delete it before it is asked about. The second form is the one every
    // file system has; the first may need access to every folder above, and asks a
    // file server about each of them, so there the second one comes first.
    let says = |form| is_in(&folder.open, &file, form);
    let there = if is_remote(&file) {
        says(FILE_NAME_OPENED).unwrap_or(false) || says(FILE_NAME_NORMALIZED).unwrap_or(false)
    } else {
        says(FILE_NAME_NORMALIZED).or_else(|_| says(FILE_NAME_OPENED)).unwrap_or(false)
    };
    if !there {
        // What this very call made goes again; what was there is somebody's.
        if how == FILE_CREATE {
            let _ = delete(&file).or_else(|_| delete(&reopen(&file, DELETE, FILE_OPEN_REPARSE_POINT)?));
        }
        return Err(behind_a_link());
    }
    Ok(file)
}

/// Another handle to the very same file or folder, with other rights: what an empty
/// name stands for. Not `ReOpenFile`, which refuses folders ("access denied").
fn reopen(file: &File, access: FILE_ACCESS_RIGHTS, options: NTCREATEFILE_CREATE_OPTIONS) -> io::Result<File> {
    open_from(file, OsStr::new(""), access, SHARED, FILE_OPEN, options)
}

/// What the system finds, or makes, at `name` from `start` on.
fn open_from(
    start: &File,
    name: &OsStr,
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    how: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
) -> io::Result<File> {
    let mut wide = wide(name);
    let length = u16::try_from((wide.len() - 1) * 2).map_err(|_| io::Error::from(io::ErrorKind::InvalidFilename))?;
    let name = UNICODE_STRING { Length: length, MaximumLength: length, Buffer: PWSTR(wide.as_mut_ptr()) };
    let what = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: handle(start),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    // A `File` reads and writes one thing after the other and waits for it.
    let options = options | FILE_SYNCHRONOUS_IO_NONALERT;
    let (mut opened, mut status) = (HANDLE::default(), IO_STATUS_BLOCK::default());
    // SAFETY: `what`, the name in it and both results outlive the call, and
    // `start` keeps its handle open.
    done(unsafe { NtCreateFile(&mut opened, access | LOOK, &what, &mut status, None, FILE_ATTRIBUTE_NORMAL, share, how, options, None, 0) })?;
    // SAFETY: the call succeeded, so this is an open handle, and nobody else's.
    Ok(unsafe { File::from_raw_handle(opened.0) })
}

/// The handle that reads a file or lists a folder as any program would, also one
/// that is only partly here (OneDrive), or kept in another way. Always this one:
/// Windows may hide from a program that a file is of that kind. A link never gets
/// here, but the file may have become one since it was looked at.
fn as_programs_see_it(file: &File, access: FILE_ACCESS_RIGHTS) -> io::Result<File> {
    let opened = reopen(file, access, NO_OPTION)?;
    if file_id::of(&opened).ok() == file_id::of(file).ok() { Ok(opened) } else { Err(behind_a_link()) }
}

pub(super) fn enter(folder: &Folder, name: &OsStr) -> io::Result<File> {
    let entered = open_in(folder, name, LOOK)?;
    // To the standard library a junction is a link.
    if entered.metadata()?.is_dir() { Ok(entered) } else { Err(behind_a_link()) }
}

pub(super) fn make_new(folder: &Folder, name: &OsStr, _mode: u32) -> io::Result<File> {
    open_or_make(folder, name, LOOK, SHARED, FILE_CREATE, FILE_DIRECTORY_FILE)
}

/// A part file is open for `place`, and does not share its deletion: nobody can
/// move it out while it is open, so its folder is not empty and stays a folder.
/// Any other file leaves both alone, or programs could not read it meanwhile.
pub(super) fn create(folder: &Folder, name: &OsStr, _mode: u32, part: bool) -> io::Result<File> {
    let (access, share) = if part { (FILE_GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE) } else { (FILE_GENERIC_WRITE, SHARED) };
    // Not `FILE_NON_DIRECTORY_FILE`: a folder that has the name would be "access
    // denied" then, not a name that is taken.
    open_or_make(folder, name, access, share, FILE_CREATE, NO_OPTION)
}

pub(super) fn look(folder: &Folder, name: &OsStr) -> io::Result<Entry> {
    let file = open_in(folder, name, LOOK)?;
    let meta = file.metadata()?;
    let kind = match meta.file_type() {
        what if what.is_symlink() => Kind::Link,
        what if what.is_dir() => Kind::Folder,
        _ => Kind::File,
    };
    Ok(Entry {
        kind,
        len: meta.len(),
        modified: meta.modified().ok(),
        accessed: meta.accessed().ok(),
        changed: meta.created().ok(),
        mode: None,
        id: file_id::of(&file).ok(),
    })
}

pub(super) fn mode_behind(_: &Folder, _: &OsStr) -> Option<u32> {
    None
}

/// The normalized form alone says the stored names.
pub(super) fn is_spelled(folder: &Folder, above: &Folder, names: &[&str]) -> io::Result<bool> {
    let path = |folder: &Folder| path_of(&folder.open, FILE_NAME_NORMALIZED, VOLUME_NAME_NT);
    let (above, folder) = (path(above)?, path(folder)?);
    let way = folder.strip_prefix(above.as_slice()).map(|way| String::from_utf16_lossy(way));
    Ok(way.is_some_and(|way| way.split('\\').filter(|name| !name.is_empty()).eq(names.iter().copied())))
}

pub(super) fn stored(folder: &Folder, name: &OsStr) -> io::Result<OsString> {
    let there = open_in(folder, name, LOOK)?;
    // It is open: no answer must not read like nothing there.
    let path = path_of(&there, FILE_NAME_NORMALIZED, VOLUME_NAME_NT).map_err(io::Error::other)?;
    Ok(OsString::from_wide(path.rsplit(|unit| *unit == u16::from(b'\\')).next().unwrap_or_default()))
}

pub(super) fn open_file(folder: &Folder, name: &OsStr) -> io::Result<File> {
    let file = open_in(folder, name, LOOK)?;
    if file.metadata()?.is_file() { as_programs_see_it(&file, FILE_GENERIC_READ) } else { Err(io::Error::other(NOT_A_FILE)) }
}

pub(super) fn names(folder: &Folder) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
    let folder = as_programs_see_it(&folder.open, FILE_LIST_DIRECTORY)?;
    let some = std::iter::from_fn(move || match next_names(&folder) {
        Ok(names) => Some(names.into_iter().map(Ok).collect::<Vec<_>>()),
        Err(e) if e.raw_os_error() == Some(ERROR_NO_MORE_FILES.0 as i32) => None,
        // The top folder of an empty drive, or a drive that went away: that one says
        // nothing of the folder any more.
        Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.0 as i32) => folder.metadata().err().map(|e| vec![Err(e)]),
        Err(e) => Some(vec![Err(e)]),
    });
    Ok(some.flatten().filter(|name| !matches!(name, Ok(name) if name == "." || name == "..")))
}

/// The next ones the system gives for `folder`, a handle that lists.
fn next_names(folder: &File) -> io::Result<Vec<OsString>> {
    // 64 KiB, the most some file servers take, and aligned for the structure.
    let mut buffer = vec![0u64; 8 * 1024];
    let size = buffer.len() * size_of::<u64>();
    // SAFETY: `buffer` has the size given with it.
    called(unsafe { GetFileInformationByHandleEx(handle(folder), FileFullDirectoryInfo, buffer.as_mut_ptr().cast(), size as u32) })?;
    let (mut names, mut at) = (Vec::new(), 0usize);
    loop {
        let entry = buffer.as_ptr().wrapping_byte_add(at).cast::<FILE_FULL_DIR_INFO>();
        let name_at = at + offset_of!(FILE_FULL_DIR_INFO, FileName);
        if name_at > size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: the start of the entry is within the buffer. Some file systems
        // do not align theirs as they should, so nothing here counts on it.
        let (next, length) = unsafe { ((&raw const (*entry).NextEntryOffset).read_unaligned() as usize, (&raw const (*entry).FileNameLength).read_unaligned() as usize) };
        if length > size - name_at {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: the name is within the buffer too.
        let name = (0..length / 2).map(|n| unsafe { (&raw const (*entry).FileName).cast::<u16>().add(n).read_unaligned() });
        names.push(OsString::from_wide(&name.collect::<Vec<_>>()));
        if next == 0 {
            return Ok(names);
        }
        at += next;
    }
}

/// The open part itself gets the name: another file in its place changes nothing.
pub(super) fn place(folder: &Folder, part: File, from: &OsStr, to: &OsStr, over: bool) -> io::Result<()> {
    let placed = rename(&part, to, over);
    or_by_path(placed, part, (folder, from), (folder, to), over)
}

/// `renamed`, what came of renaming `what` through its handle; on a file server that
/// takes neither way of that, by path, as programs do. Never on a disk of this
/// computer, where somebody could turn the way meanwhile.
pub(super) fn or_by_path(renamed: io::Result<()>, what: File, from: (&Folder, &OsStr), to: (&Folder, &OsStr), over: bool) -> io::Result<()> {
    match renamed {
        Err(e) if unknown_here(&e) && is_remote(&what) => {}
        renamed => return renamed,
    }
    drop(what);
    // Not by the way a folder was reached, which may lead through a link here.
    let path = |(folder, name): (&Folder, &OsStr)| Ok::<_, io::Error>(wide(where_is(&folder.open)?.join(name).as_os_str()));
    let (from, to) = (path(from)?, path(to)?);
    // `std::fs::rename` would replace a file in any case.
    let flags = if over { MOVEFILE_REPLACE_EXISTING } else { MOVE_FILE_FLAGS::default() };
    // SAFETY: both end in a zero and outlive the call.
    called(unsafe { MoveFileExW(PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr()), flags) })
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// In the folder it is in: that is what a plain name without a folder means here.
/// POSIX: also over a file that programs have open, never over a read-only one.
fn rename(file: &File, to: &OsStr, over: bool) -> io::Result<()> {
    let replace = if over { FILE_RENAME_REPLACE_IF_EXISTS } else { 0 };
    rename_as(file, None, to, FileRenameInformationEx, FILE_RENAME_POSIX_SEMANTICS | replace)
        .or_else(|e| if unknown_here(&e) { rename_as(file, None, to, FileRenameInformation, replace) } else { Err(e) })
}

/// Into another folder, a file of this call's own is in that one meanwhile and does
/// not share its deletion: a folder that is not empty stays a folder, and where this
/// one is was asked when the file was made.
pub(super) fn move_to(folder: &Folder, name: &OsStr, to: &Folder, new: &OsStr) -> io::Result<()> {
    let what = open_in(folder, name, DELETE)?;
    if folder.id().is_some() && folder.id() == to.id() {
        let renamed = rename(&what, new, false);
        return or_by_path(renamed, what, (folder, name), (to, new), false);
    }
    let holder = OsString::from(format!(".solanum-{:016x}.tmp", rand::random::<u64>()));
    let held = create(to, &holder, 0, true)?;
    let moved = rename_as(&what, Some(&to.open), new, FileRenameInformationEx, FILE_RENAME_POSIX_SEMANTICS)
        .or_else(|e| if unknown_here(&e) { rename_as(&what, Some(&to.open), new, FileRenameInformation, 0) } else { Err(e) });
    let moved = or_by_path(moved, what, (folder, name), (to, new), false);
    let _ = discard(to, held, &holder);
    moved
}

/// `folder`: where to, if not the one it is in. The older class takes one byte for
/// its flags, and 1 says the same there.
pub(super) fn rename_as(file: &File, folder: Option<&File>, to: &OsStr, class: FILE_INFORMATION_CLASS, flags: u32) -> io::Result<()> {
    let name: Vec<u16> = to.encode_wide().collect();
    let length = name.len() * size_of::<u16>();
    // The structure and the name, as is written down, though the name starts in it.
    let size = size_of::<FILE_RENAME_INFORMATION>() + length;
    // Aligned for the structure, and with room for the name behind it.
    let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: `info` points to `size` bytes, all zero, which is a valid value; the
    // name fits behind the structure's start.
    unsafe {
        (*info).Anonymous.Flags = flags;
        (*info).RootDirectory = folder.map_or(HANDLE::default(), handle);
        (*info).FileNameLength = length as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast(), name.len());
    }
    set_information(file, class, info.cast(), size)
}

/// Whatever `file` is by now: a link itself, a folder only if it is empty.
fn delete(file: &File) -> io::Result<()> {
    let flags = FILE_DISPOSITION_DELETE.0 | FILE_DISPOSITION_POSIX_SEMANTICS.0 | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE.0;
    delete_as(file, FileDispositionInformationEx, &flags)
        // One byte, a yes.
        .or_else(|e| if unknown_here(&e) { delete_as(file, FileDispositionInformation, &1u8) } else { Err(e) })
}

pub(super) fn delete_as<T: Copy>(file: &File, class: FILE_INFORMATION_CLASS, info: &T) -> io::Result<()> {
    set_information(file, class, std::ptr::from_ref(info).cast(), size_of::<T>())
}

fn set_information(file: &File, class: FILE_INFORMATION_CLASS, info: *const core::ffi::c_void, size: usize) -> io::Result<()> {
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the callers' `info` is the class's structure, `size` bytes long; the
    // handle stays open while `file` lives.
    done(unsafe { NtSetInformationFile(handle(file), &mut status, info, size as u32, class) })
}

/// Whether `file` is on another computer.
fn is_remote(file: &File) -> bool {
    let network: Vec<u16> = r"\Device\Mup\".encode_utf16().collect();
    path_of(file, FILE_NAME_OPENED, VOLUME_NAME_NT).is_ok_and(|path| path.starts_with(&network))
}

/// Through a handle of its own: the part does not share its deletion, so nobody
/// else can open it for that while anything holds it. It goes with the last one.
pub(super) fn discard(folder: &Folder, part: File, name: &OsStr) -> io::Result<()> {
    delete(&part).or_else(|_| {
        drop(part);
        remove(folder, name)
    })
}

pub(super) fn remove(folder: &Folder, name: &OsStr) -> io::Result<()> {
    delete(&open_in(folder, name, DELETE)?)
}
