//! Files in an RDP session's clipboard (schema 10's `rdp_files`, on by default
//! while the clipboard is shared; desktop only). Ctrl+C and Ctrl+V of files,
//! both ways, as with Windows' own client (owner, 2026-11-18).
//!
//! - **This computer to the server** (`Offered`): the files and folders copied
//!   here are read from the clipboard when the remote desktop takes the focus
//!   (`rdp_clipboard`), walked (folders' content, at most `MAX_ENTRIES`
//!   entries, never through a link) and announced as a file list; the server
//!   then asks for sizes and ranges (`Offered::serve`), each read fresh from
//!   the file it names, which must still be the file walked at the copy: its
//!   identity (device and inode; on Windows the volume and the file ID) is
//!   kept with the entry and compared on the file opened (`open_same_file`),
//!   so another file put under that name meanwhile, or a link, is refused,
//!   while the file itself, changed since, is served as it is now. Only the
//!   files copied are ever read.
//! - **The server to this computer** (`Incoming`): a file list copied on the
//!   server is fetched while its desktop is in use (`Clip`'s rule), into a
//!   private folder of the session (at most `AUTO_FETCH_BYTES`), then put in
//!   the clipboard as files; a larger copy is offered with "Save to…" instead.
//!   Every name the server gives goes through `local_path` as a download's
//!   does, and in a folder the user chose so does where it lands (`may_land`: no
//!   start-up files, no `~/.ssh`); the folder is held open, each one in it is
//!   made one at a time refusing anything that is not a plain folder, and every
//!   file is made new (never over another one, never through a link:
//!   `inside.rs`), its size held to what the server declared. A file listed without a size is left out (Windows always gives
//!   one): nothing else would bound it.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::file_id::{self, FileId};
use crate::inside::{self, Folder, Kind};
use ironrdp_cliprdr::pdu::{ClipboardFileAttributes, FileContentsFlags, FileContentsRequest, FileContentsResponse, FileDescriptor};

/// The most entries (files and folders) offered or fetched at once.
pub(crate) const MAX_ENTRIES: usize = 10_000;
/// The longest name with its folders a file list carries (UTF-16 units).
pub(crate) const MAX_WIRE_NAME: usize = 259;
/// The most a copy made on the server is fetched by itself; above, "Save to…".
pub(crate) const AUTO_FETCH_BYTES: u64 = 2 << 30;
/// What is asked of the server at a time.
pub(crate) const CHUNK: u32 = 1 << 20;
/// The most served to the server at a time, whatever it asks.
pub(crate) const MAX_SERVED: u32 = 8 << 20;

/// A Windows FILETIME (100 ns since 1601) from a file's modification time.
fn filetime(modified: std::time::SystemTime) -> Option<u64> {
    let since = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    (since.as_secs().checked_add(11_644_473_600)?).checked_mul(10_000_000)?.checked_add(u64::from(since.subsec_nanos() / 100))
}

// ---------------------------------------------------------------------------
// This computer to the server
// ---------------------------------------------------------------------------

struct OfferedEntry {
    /// Its folder's real path, and its name there.
    folder: std::sync::Arc<PathBuf>,
    name: std::ffi::OsString,
    /// The file's identity when it was copied; `None` for a folder.
    id: Option<FileId>,
    descriptor: FileDescriptor,
}

/// The files and folders copied here, as announced to the server.
#[derive(Default)]
pub(crate) struct Offered {
    entries: Vec<OfferedEntry>,
    /// Left out: links, names too long for the list, past `MAX_ENTRIES`.
    pub skipped: usize,
}

impl Offered {
    /// Walks what was copied (folders' content too, never through a link). The way
    /// to it may be one of the user's links: it is followed here, once.
    pub(crate) fn from_paths(paths: &[PathBuf]) -> Offered {
        let mut offered = Offered::default();
        for path in paths {
            let top = path.parent().and_then(|dir| inside::reach(&inside::real_path(dir).ok()?).ok()).zip(path.file_name());
            match top {
                Some((folder, name)) => offered.add(&folder, &std::sync::Arc::new(folder.path().to_path_buf()), name, None),
                None => offered.skipped += 1,
            }
        }
        offered
    }

    /// `at`: the path of `folder`. As deep as a name for the server can be long.
    fn add(&mut self, folder: &Folder, at: &std::sync::Arc<PathBuf>, name: &OsStr, above: Option<&str>) {
        let shown = name.to_string_lossy().into_owned();
        let wire = match above {
            Some(above) => format!("{above}\\{shown}"),
            None => shown.clone(),
        };
        let there = folder.look(name).ok().filter(|there| matches!(there.kind, Kind::File | Kind::Folder));
        let fits = self.entries.len() < MAX_ENTRIES && wire.encode_utf16().count() <= MAX_WIRE_NAME && !shown.contains('\\');
        // Without an identity it could not be told from another file later.
        let Some(there) = there.filter(|there| fits && (there.kind == Kind::Folder || there.id.is_some())) else {
            self.skipped += 1;
            return;
        };
        let mut descriptor = FileDescriptor::new(shown);
        if let Some(above) = above {
            descriptor = descriptor.with_relative_path(above);
        }
        if let Some(time) = there.modified.and_then(filetime) {
            descriptor = descriptor.with_last_write_time(time);
        }
        let is_dir = there.kind == Kind::Folder;
        descriptor = if is_dir {
            descriptor.with_attributes(ClipboardFileAttributes::DIRECTORY).with_file_size(0)
        } else {
            descriptor.with_attributes(ClipboardFileAttributes::empty()).with_file_size(there.len)
        };
        let id = there.id.filter(|_| !is_dir);
        self.entries.push(OfferedEntry { folder: at.clone(), name: name.to_owned(), id, descriptor });
        if is_dir {
            let Ok(inner) = folder.enter(name) else { return };
            let Ok(names) = inner.names() else { return };
            let mut names: Vec<_> = names.flatten().collect();
            names.sort();
            let at = std::sync::Arc::new(inner.path().to_path_buf());
            for name in names {
                self.add(&inner, &at, &name, Some(&wire));
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The file list announced to the server.
    pub(crate) fn descriptors(&self) -> Vec<FileDescriptor> {
        self.entries.iter().map(|e| e.descriptor.clone()).collect()
    }

    /// The answer to the server asking for a size or a range of entry `index`.
    pub(crate) fn serve(&self, req: &FileContentsRequest) -> FileContentsResponse<'static> {
        let refuse = || FileContentsResponse::new_error(req.stream_id);
        let Some(entry) = usize::try_from(req.index).ok().and_then(|i| self.entries.get(i)) else { return refuse() };
        // A folder has no content.
        let Some(copied) = entry.id else { return refuse() };
        let Ok(mut file) = open_same_file(&entry.folder, &entry.name, copied) else { return refuse() };
        if req.flags.contains(FileContentsFlags::SIZE) {
            return match file.metadata() {
                Ok(m) => FileContentsResponse::new_size_response(req.stream_id, m.len()),
                Err(_) => refuse(),
            };
        }
        let wanted = req.requested_size.min(MAX_SERVED) as usize;
        if file.seek(SeekFrom::Start(req.position)).is_err() {
            return refuse();
        }
        let mut data = Vec::with_capacity(wanted);
        match (&mut file).take(wanted as u64).read_to_end(&mut data) {
            Ok(_) => FileContentsResponse::new_data_response(req.stream_id, data),
            Err(_) => refuse(),
        }
    }
}

/// Opens the file `name` in `folder` only if it is still the file copied (`copied`,
/// its identity then): a link, there or on the way, or another file put under that
/// name since, is refused, and so is what is no plain file (a pipe, a device).
fn open_same_file(folder: &Path, name: &OsStr, copied: FileId) -> std::io::Result<File> {
    let file = inside::reach(folder)?.open_file(name)?;
    if file_id::of(&file)? != copied {
        return Err(std::io::Error::other("not the file copied"));
    }
    Ok(file)
}

// ---------------------------------------------------------------------------
// The server to this computer
// ---------------------------------------------------------------------------

struct Planned {
    index: usize,
    /// Its folders below the destination, and its name.
    way: Vec<String>,
    is_dir: bool,
    /// The size the server declared (0 for a folder).
    size: u64,
}

/// What a file list copied on the server would make here.
pub(crate) struct Plan {
    items: Vec<Planned>,
    /// The top-level items, for the clipboard.
    tops: Vec<PathBuf>,
    pub total: u64,
    pub files: usize,
    /// Left out: names this computer cannot take, or not there, files listed
    /// without a size, past `MAX_ENTRIES`.
    pub skipped: usize,
}

/// A name's components (folders, then the name), each a plain local name.
fn components(d: &FileDescriptor) -> Option<Vec<String>> {
    let mut parts: Vec<String> = d.relative_path.as_deref().unwrap_or("").split('\\').filter(|p| !p.is_empty()).map(str::to_string).collect();
    parts.push(d.name.clone());
    parts.iter().all(|p| crate::local_path::is_safe_dir_entry_name(p)).then_some(parts)
}

/// Unique "name (2).ext" in `dir` when `name` is taken.
fn free_name(dir: &Folder, name: &str) -> String {
    let free = |name: &String| dir.look(OsStr::new(name)).is_err();
    let first = name.to_string();
    if free(&first) {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..10_000).map(|n| format!("{stem} ({n}){ext}")).find(free).unwrap_or(first)
}

/// Where a file list lands in `dest`, or nothing for what this computer cannot
/// take: a name it cannot use, a file without a declared size (its fetch would
/// have no end but the server's: D-003), or what `may_land` refuses (from its
/// folders on and its name). Top-level names already in `dest` get a free name
/// ("Save to…" into a folder of the user's).
pub(crate) fn plan(files: &[FileDescriptor], dest: &Folder, may_land: impl Fn(&[String]) -> bool) -> Plan {
    let mut plan = Plan { items: Vec::new(), tops: Vec::new(), total: 0, files: 0, skipped: 0 };
    let mut renamed: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    // The folders the list makes, by the server's names: at most MAX_ENTRIES
    // (every entry's path makes its folders, which count toward no size).
    let mut folders: std::collections::HashSet<Vec<String>> = std::collections::HashSet::new();
    let mut tops = std::collections::HashSet::new();
    // Every entry looked at counts, taken or not: a look asks the disk.
    let mut looked_at = 0;
    for (index, d) in files.iter().enumerate() {
        let is_dir = d.attributes.is_some_and(|a| a.contains(ClipboardFileAttributes::DIRECTORY));
        let sized = is_dir || d.file_size.is_some();
        let Some(parts) = components(d).filter(|_| sized && looked_at < MAX_ENTRIES) else {
            plan.skipped += 1;
            continue;
        };
        looked_at += 1;
        let top = renamed.entry(parts[0].clone()).or_insert_with(|| free_name(dest, &parts[0])).clone();
        let way: Vec<String> = std::iter::once(top).chain(parts[1..].iter().cloned()).collect();
        if !may_land(&way) {
            plan.skipped += 1;
            continue;
        }
        let made = if is_dir { parts.len() } else { parts.len() - 1 };
        let new: Vec<Vec<String>> = (1..=made).map(|k| parts[..k].to_vec()).filter(|f| !folders.contains(f)).collect();
        if folders.len() + new.len() > MAX_ENTRIES {
            plan.skipped += 1;
            continue;
        }
        folders.extend(new);
        if tops.insert(way[0].clone()) {
            plan.tops.push(dest.path().join(&way[0]));
        }
        let size = if is_dir { 0 } else { d.file_size.unwrap_or(0) };
        if !is_dir {
            plan.files += 1;
            plan.total = plan.total.saturating_add(size);
        }
        plan.items.push(Planned { index, way, is_dir, size });
    }
    plan
}

/// What a fetch does next.
#[derive(Debug, PartialEq)]
pub(crate) enum Step {
    Ask(FileContentsRequest),
    /// Everything fetched: the top-level items, for the clipboard.
    Done(Vec<PathBuf>),
    Failed(String),
}

/// A file list being fetched from the server into `dest`.
pub(crate) struct Incoming {
    dest: Folder,
    plan: Plan,
    data_id: Option<u32>,
    at: usize,
    /// The file being written, its folder and its name.
    file: Option<(File, Folder, String)>,
    written: u64,
    stream_id: u32,
}

impl Incoming {
    pub(crate) fn new(dest: Folder, plan: Plan, data_id: Option<u32>, first_stream: u32) -> Self {
        Incoming { dest, plan, data_id, at: 0, file: None, written: 0, stream_id: first_stream }
    }

    pub(crate) fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The first request, or the end.
    pub(crate) fn start(&mut self) -> Step {
        self.next()
    }

    /// Asks for the next chunk: never past the size the server declared
    /// (IronRDP refuses such a range).
    fn request(&mut self) -> Step {
        let item = &self.plan.items[self.at];
        let left = item.size.saturating_sub(self.written);
        self.stream_id = self.stream_id.wrapping_add(1);
        Step::Ask(FileContentsRequest {
            stream_id: self.stream_id,
            index: i32::try_from(item.index).unwrap_or(i32::MAX),
            flags: FileContentsFlags::RANGE,
            position: self.written,
            requested_size: u32::try_from(left.min(u64::from(CHUNK))).unwrap_or(CHUNK),
            data_id: self.data_id,
        })
    }

    /// Opens the next file (making folders on the way) and asks for it.
    fn next(&mut self) -> Step {
        while self.at < self.plan.items.len() {
            let item = &self.plan.items[self.at];
            let made = match item.way.split_last() {
                Some((name, folders)) if !item.is_dir => self.dest.make_all(folders).and_then(|folder| {
                    let file = folder.create_part(OsStr::new(name), 0o666)?;
                    self.file = Some((file, folder, name.clone()));
                    Ok(())
                }),
                _ => self.dest.make_all(&item.way).map(drop),
            };
            if let Err(e) = made {
                let local = item.way.iter().fold(self.dest.path().to_path_buf(), |path, name| path.join(name));
                return self.fail(format!("{} could not be written ({e}).", crate::open_guard::visible_text(&local.to_string_lossy())));
            }
            if item.is_dir || item.size == 0 {
                self.file = None;
                self.at += 1;
                continue;
            }
            self.written = 0;
            return self.request();
        }
        Step::Done(self.plan.tops.clone())
    }

    fn fail(&mut self, why: String) -> Step {
        self.discard();
        Step::Failed(why)
    }

    /// Ends it, with everything in the folder it has for itself.
    pub(crate) fn remove(self) -> std::io::Result<()> {
        let dest = self.dest.path().to_path_buf();
        drop(self);
        std::fs::remove_dir_all(dest)
    }

    /// Removes the file being written.
    fn discard(&mut self) {
        if let Some((file, folder, name)) = self.file.take() {
            let _ = folder.discard(file, OsStr::new(&name));
        }
    }

    /// The server's answer to the last request.
    pub(crate) fn on_data(&mut self, stream_id: u32, error: bool, data: &[u8]) -> Option<Step> {
        if stream_id != self.stream_id || self.file.is_none() {
            return None;
        }
        if error {
            return Some(self.fail("The server did not send a file copied there.".into()));
        }
        let item = &self.plan.items[self.at];
        let room = item.size.saturating_sub(self.written);
        let take = (data.len() as u64).min(room) as usize;
        if let Some((file, ..)) = &mut self.file {
            if let Err(e) = file.write_all(&data[..take]) {
                return Some(self.fail(format!("A file copied on the server could not be written ({e}).")));
            }
        }
        self.written += take as u64;
        if self.written >= item.size || data.is_empty() {
            if self.written < item.size {
                return Some(self.fail("The server sent less of a file than it said it held.".into()));
            }
            self.file = None;
            self.at += 1;
            return Some(self.next());
        }
        Some(self.request())
    }
}

/// A fetch dropped before its end (the session ended, a new copy replaced it,
/// the profile locked) removes the file it was writing, so what is left in a
/// folder of the user's is whole files only (D-015).
impl Drop for Incoming {
    fn drop(&mut self) {
        self.discard();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("solanum-files-{tag}-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        inside::real_path(&dir).unwrap()
    }

    /// A plan where every place is allowed.
    fn planned(files: &[FileDescriptor], dest: &Path) -> Plan {
        plan(files, &inside::reach(dest).unwrap(), |_| true)
    }

    fn fetching(dest: &Path, plan: Plan, data_id: Option<u32>, first_stream: u32) -> Incoming {
        Incoming::new(inside::reach(dest).unwrap(), plan, data_id, first_stream)
    }

    fn range(stream_id: u32, index: i32, position: u64, size: u32) -> FileContentsRequest {
        FileContentsRequest { stream_id, index, flags: FileContentsFlags::RANGE, position, requested_size: size, data_id: None }
    }

    /// Copied here: files and a folder with its content are announced; the
    /// server gets sizes and ranges of those files only.
    #[test]
    fn files_copied_here_are_announced_and_served() {
        let dir = scratch("offer");
        fs::write(dir.join("a.txt"), b"hello world").unwrap();
        fs::create_dir(dir.join("docs")).unwrap();
        fs::write(dir.join("docs/b.bin"), vec![7u8; 3000]).unwrap();
        let offered = Offered::from_paths(&[dir.join("a.txt"), dir.join("docs")]);
        let names: Vec<(String, Option<String>, Option<u64>)> =
            offered.descriptors().into_iter().map(|d| (d.name, d.relative_path, d.file_size)).collect();
        assert_eq!(names, vec![("a.txt".into(), None, Some(11)), ("docs".into(), None, Some(0)), ("b.bin".into(), Some("docs".into()), Some(3000))]);

        let size = offered.serve(&FileContentsRequest { flags: FileContentsFlags::SIZE, ..range(1, 0, 0, 0) });
        assert_eq!(size.data_as_size().unwrap(), 11);
        assert_eq!(offered.serve(&range(2, 0, 6, 100)).data(), b"world");
        assert_eq!(offered.serve(&range(3, 2, 2990, 100)).data().len(), 10);
        assert!(offered.serve(&range(4, 1, 0, 10)).is_error(), "a folder has no content");
        assert!(offered.serve(&range(5, 9, 0, 10)).is_error(), "only entries announced");
        assert!(offered.serve(&range(6, -1, 0, 10)).is_error());
        assert!(offered.serve(&range(7, 0, 0, u32::MAX)).data().len() <= MAX_SERVED as usize);
        let _ = fs::remove_dir_all(dir);
    }

    /// A link is never announced nor followed, and a file swapped for a link
    /// after it was copied is not read.
    #[cfg(unix)]
    #[test]
    fn links_are_never_offered_or_followed() {
        let dir = scratch("links");
        fs::write(dir.join("secret"), b"not for the server").unwrap();
        fs::write(dir.join("a.txt"), b"fine").unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("link")).unwrap();
        let offered = Offered::from_paths(&[dir.join("link"), dir.join("a.txt")]);
        assert_eq!(offered.len(), 1);
        assert_eq!(offered.skipped, 1);
        fs::remove_file(dir.join("a.txt")).unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("a.txt")).unwrap();
        assert!(offered.serve(&range(1, 0, 0, 100)).is_error(), "swapped for a link");
        let _ = fs::remove_dir_all(dir);
    }

    /// A file replaced by another one under the same name since it was copied
    /// is not served (the server reads only the files copied); the file
    /// itself, changed in place, still is. Runs on every system: on Windows
    /// it is the file index that tells them apart (D-014).
    #[test]
    fn a_file_replaced_since_the_copy_is_not_served() {
        let dir = scratch("replaced");
        fs::write(dir.join("a.txt"), b"copied").unwrap();
        fs::write(dir.join("kept.txt"), b"kept").unwrap();
        let offered = Offered::from_paths(&[dir.join("a.txt"), dir.join("kept.txt")]);
        assert_eq!(offered.serve(&range(1, 0, 0, 100)).data(), b"copied");

        // Another file, same size, moved over it: a new file under the old name.
        fs::write(dir.join("other"), b"OTHER!").unwrap();
        fs::rename(dir.join("other"), dir.join("a.txt")).unwrap();
        assert!(offered.serve(&range(2, 0, 0, 100)).is_error(), "another file under the copied name");
        assert!(offered.serve(&FileContentsRequest { flags: FileContentsFlags::SIZE, ..range(3, 0, 0, 0) }).is_error());

        // The copied file itself, written to since: still that file.
        fs::OpenOptions::new().append(true).open(dir.join("kept.txt")).unwrap().write_all(b" and more").unwrap();
        assert_eq!(offered.serve(&range(4, 1, 0, 100)).data(), b"kept and more");
        let _ = fs::remove_dir_all(dir);
    }

    fn descriptor(name: &str, folder: Option<&str>, size: Option<u64>, dir: bool) -> FileDescriptor {
        let mut d = FileDescriptor::new(name).with_attributes(if dir { ClipboardFileAttributes::DIRECTORY } else { ClipboardFileAttributes::empty() });
        if let Some(f) = folder {
            d = d.with_relative_path(f);
        }
        if let Some(s) = size {
            d = d.with_file_size(s);
        }
        d
    }

    /// Feeds an incoming fetch from in-memory files, as a server would.
    fn fetch(incoming: &mut Incoming, contents: &[&[u8]]) -> Step {
        let mut step = incoming.start();
        loop {
            match step {
                Step::Ask(req) => {
                    let body = contents[req.index as usize];
                    let from = (req.position as usize).min(body.len());
                    let to = (from + req.requested_size as usize).min(body.len());
                    step = incoming.on_data(req.stream_id, false, &body[from..to]).unwrap();
                }
                other => return other,
            }
        }
    }

    /// Copied on the server: files and folders land under the destination,
    /// and the top-level items go to the clipboard.
    #[test]
    fn files_copied_there_land_here() {
        let dest = scratch("fetch");
        let big = vec![3u8; CHUNK as usize * 2 + 5];
        let files = vec![
            descriptor("report.txt", None, Some(5), false),
            descriptor("photos", None, Some(0), true),
            descriptor("big.bin", Some("photos"), Some(big.len() as u64), false),
            descriptor("empty", Some("photos"), Some(0), false),
        ];
        let plan = planned(&files, &dest);
        assert_eq!((plan.files, plan.total, plan.skipped), (3, 5 + big.len() as u64, 0));
        let mut incoming = fetching(&dest, plan, Some(9), 100);
        let step = fetch(&mut incoming, &[b"hello", b"", &big, b""]);
        assert_eq!(step, Step::Done(vec![dest.join("report.txt"), dest.join("photos")]));
        assert_eq!(fs::read(dest.join("report.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(dest.join("photos/big.bin")).unwrap(), big);
        assert_eq!(fs::read(dest.join("photos/empty")).unwrap(), b"");
        let _ = fs::remove_dir_all(dest);
    }

    /// Names this computer cannot take are left out; nothing is written over
    /// a file already there (it gets "name (2)"), nor through a link; and a
    /// server sending more than it declared is held to its word.
    #[test]
    fn the_servers_names_and_sizes_are_held_to_the_rules() {
        let dest = scratch("rules");
        fs::write(dest.join("notes.txt"), b"mine").unwrap();
        let files = vec![
            descriptor("..", None, Some(1), false),
            descriptor("a\u{202e}txt.exe", None, Some(1), false),
            descriptor("ok", Some(".."), Some(1), false),
            descriptor("notes.txt", None, Some(3), false),
        ];
        let plan = planned(&files, &dest);
        assert_eq!((plan.files, plan.skipped), (1, 3));
        let mut incoming = fetching(&dest, plan, None, 0);
        assert_eq!(fetch(&mut incoming, &[b"", b"", b"", b"theirs and more"]), Step::Done(vec![dest.join("notes (2).txt")]));
        assert_eq!(fs::read(dest.join("notes.txt")).unwrap(), b"mine");
        assert_eq!(fs::read(dest.join("notes (2).txt")).unwrap(), b"the", "held to the declared size");
        let _ = fs::remove_dir_all(dest);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_way_stops_the_fetch() {
        let dest = scratch("link-in-way");
        let elsewhere = scratch("elsewhere");
        let files = vec![descriptor("dir", None, Some(0), true), descriptor("x", Some("dir"), Some(1), false)];
        let plan = planned(&files, &dest);
        // Made between the plan and the fetch.
        std::os::unix::fs::symlink(&elsewhere, dest.join("dir")).unwrap();
        let mut incoming = fetching(&dest, plan, None, 0);
        assert!(matches!(fetch(&mut incoming, &[b"", b"x"]), Step::Failed(_)));
        assert!(fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing written through the link");
        let _ = fs::remove_dir_all(dest);
        let _ = fs::remove_dir_all(elsewhere);
    }

    /// Never a range past the size the server declared (IronRDP refuses
    /// one, as Windows' "RANGE request exceeds file bounds" showed).
    #[test]
    fn ranges_stay_within_the_declared_size() {
        let dest = scratch("ranges");
        let size = u64::from(CHUNK) * 2 + 1000;
        let files = vec![descriptor("small", None, Some(140_000), false), descriptor("big", None, Some(size), false)];
        let mut incoming = fetching(&dest, planned(&files, &dest), None, 0);
        let mut asked = Vec::new();
        let mut step = incoming.start();
        while let Step::Ask(req) = step {
            asked.push((req.index, req.position, req.requested_size));
            step = incoming.on_data(req.stream_id, false, &vec![0u8; req.requested_size as usize]).unwrap();
        }
        assert!(matches!(step, Step::Done(_)));
        assert_eq!(asked, vec![(0, 0, 140_000), (1, 0, CHUNK), (1, u64::from(CHUNK), CHUNK), (1, u64::from(CHUNK) * 2, 1000)]);
        let _ = fs::remove_dir_all(dest);
    }

    /// D-003: a file listed without a size is left out (Windows always sends
    /// one): fetched, it would have no bound but the server's goodwill. A
    /// server answering every request with a full chunk is held to what it
    /// declared.
    #[test]
    fn a_file_listed_without_a_size_is_not_fetched() {
        let dest = scratch("sizeless");
        let chunk = vec![7u8; CHUNK as usize];
        let mut incoming = fetching(&dest, planned(&[descriptor("f", None, None, false)], &dest), None, 0);
        let mut step = incoming.start();
        let mut answers = 0;
        while let Step::Ask(req) = step {
            answers += 1;
            assert!(answers <= 4, "still asking after {answers} full chunks of a file of no declared size");
            step = incoming.on_data(req.stream_id, false, &chunk[..req.requested_size as usize]).unwrap();
        }
        assert!(!dest.join("f").exists(), "nothing written for it");

        let files = vec![descriptor("f", None, None, false), descriptor("g", None, Some(3), false)];
        let plan = planned(&files, &dest);
        assert_eq!((plan.files, plan.skipped, plan.total), (1, 1, 3));
        let mut incoming = fetching(&dest, plan, None, 0);
        let mut step = incoming.start();
        while let Step::Ask(req) = step {
            step = incoming.on_data(req.stream_id, false, &chunk[..req.requested_size as usize]).unwrap();
        }
        assert_eq!(step, Step::Done(vec![dest.join("g")]));
        assert_eq!(fs::read(dest.join("g")).unwrap(), b"\x07\x07\x07");
        let _ = fs::remove_dir_all(dest);
    }

    /// D-015: a fetch that ends before its end (the session ended, a new copy
    /// replaced it) removes the file it was writing; whole files stay.
    #[test]
    fn a_fetch_dropped_midway_leaves_no_partial_file() {
        let dest = scratch("dropped");
        let files = vec![descriptor("whole", None, Some(3), false), descriptor("part", None, Some(u64::from(CHUNK) * 2), false)];
        let mut incoming = fetching(&dest, planned(&files, &dest), None, 0);
        let Step::Ask(req) = incoming.start() else { panic!() };
        let Some(Step::Ask(req)) = incoming.on_data(req.stream_id, false, b"abc") else { panic!() };
        assert!(matches!(incoming.on_data(req.stream_id, false, &vec![1u8; CHUNK as usize]), Some(Step::Ask(_))));
        assert!(dest.join("part").exists());
        drop(incoming);
        assert!(!dest.join("part").exists(), "the partial file is removed");
        assert_eq!(fs::read(dest.join("whole")).unwrap(), b"abc", "a whole file stays");
        let _ = fs::remove_dir_all(dest);
    }

    /// D-003 (review): a file list makes at most `MAX_ENTRIES` folders: deep
    /// paths in every entry would otherwise make over a hundred each, outside
    /// the 2 GiB rule. Entries that would go past it are left out.
    #[test]
    fn a_file_list_makes_a_bounded_number_of_folders() {
        let dest = scratch("folders");
        let deep = vec!["a"; 59].join("\\");
        let files: Vec<FileDescriptor> = (0..300).map(|n| descriptor("f", Some(&format!("d{n}\\{deep}")), Some(0), false)).collect();
        let deep_plan = planned(&files, &dest);
        assert_eq!((deep_plan.files, deep_plan.skipped), (166, 134), "60 folders an entry, 10,000 in all");
        let shallow: Vec<FileDescriptor> = (0..5000).map(|n| descriptor(&format!("f{n}"), Some("docs"), Some(1), false)).collect();
        assert_eq!(planned(&shallow, &dest).skipped, 0, "one folder for all of them");
        let _ = fs::remove_dir_all(dest);
    }

    /// "Save to…" into a folder of the user's: each item meets the rules of a
    /// download, not the folder alone. What may not be there is left out, with
    /// what is in it, and the rest is saved.
    #[test]
    fn what_may_not_be_there_is_left_out() {
        let dest = scratch("may-land");
        let files = vec![
            descriptor("report.txt", None, Some(1), false),
            descriptor(".bash_aliases", None, Some(1), false),
            descriptor("autostart", None, Some(0), true),
            descriptor("x.desktop", Some("autostart"), Some(1), false),
        ];
        let may_land = |way: &[String]| way[0] != "autostart" && !way[0].starts_with('.');
        let plan = plan(&files, &inside::reach(&dest).unwrap(), may_land);
        assert_eq!((plan.files, plan.total, plan.skipped, &plan.tops), (1, 1, 3, &vec![dest.join("report.txt")]));
        assert!(matches!(fetch(&mut fetching(&dest, plan, None, 0), &[b"1"]), Step::Done(_)));
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 1);
        let _ = fs::remove_dir_all(dest);
    }

    /// A list of names that are all refused ends as soon as one of names that are taken.
    #[test]
    fn refused_names_count_as_much_as_others() {
        let dest = scratch("all-refused");
        let files: Vec<FileDescriptor> = (0..MAX_ENTRIES + 500).map(|n| descriptor(&format!("f{n}"), None, Some(1), false)).collect();
        let asked = std::cell::Cell::new(0);
        let plan = plan(&files, &inside::reach(&dest).unwrap(), |_| {
            asked.set(asked.get() + 1);
            false
        });
        assert_eq!((asked.get(), plan.files, plan.skipped), (MAX_ENTRIES, 0, files.len()));
        let _ = fs::remove_dir_all(dest);
    }

    /// A folder on the way to the copied file, swapped for a link since.
    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_a_link_since_the_copy_is_not_read_through() {
        let dir = scratch("folder-swapped");
        fs::create_dir_all(dir.join("docs/deep")).unwrap();
        fs::write(dir.join("docs/deep/a.txt"), b"copied").unwrap();
        let offered = Offered::from_paths(&[dir.join("docs")]);
        assert_eq!(offered.serve(&range(1, 2, 0, 100)).data(), b"copied");
        // The very file copied, by another way: only the way there is wrong.
        fs::rename(dir.join("docs/deep"), dir.join("moved")).unwrap();
        std::os::unix::fs::symlink(dir.join("moved"), dir.join("docs/deep")).unwrap();
        assert!(offered.serve(&range(2, 2, 0, 100)).is_error());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_server_that_stops_short_or_refuses_fails_cleanly() {
        let dest = scratch("short");
        let files = vec![descriptor("f", None, Some(10), false)];
        let mut incoming = fetching(&dest, planned(&files, &dest), None, 0);
        assert!(matches!(fetch(&mut incoming, &[b"abc"]), Step::Failed(_)));
        assert!(!dest.join("f").exists(), "the partial file is removed");
        let mut incoming = fetching(&dest, planned(&files, &dest), None, 0);
        let Step::Ask(req) = incoming.start() else { panic!() };
        assert_eq!(incoming.on_data(req.stream_id + 1, false, b"x"), None, "another stream's answer");
        assert!(matches!(incoming.on_data(req.stream_id, true, b""), Some(Step::Failed(_))));
        assert!(!dest.join("f").exists());
        let _ = fs::remove_dir_all(dest);
    }
}
