//! The file browser's transfers: a file or a folder, down or up. What the window
//! asks and is told is in lib.rs; here is what moves, with a [`Card`] that says how
//! far it is and whether the user cancelled it, so that all of it runs in tests.

use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh_sftp::client::SftpSession;
use tokio::io::AsyncReadExt;

use crate::atomic_transfer::{self, CommitError, LocalPart, ReplaceError, ReplaceOptions, Source};
use crate::inside::{self, Folder, Kind};
use crate::local_path::{self, is_safe_dir_entry_name, NoPlace, Place, Rules};
use crate::sftp_list;

/// What a transfer's card shows.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub(crate) struct Shown {
    pub(crate) bytes: u64,
    /// 0: not known, some servers do not say.
    pub(crate) total: u64,
    /// "progress", or how it ended: "done", "cancelled", "error".
    pub(crate) status: &'static str,
    pub(crate) error: Option<String>,
    /// Entries left out because they cannot be made here.
    pub(crate) skipped: u64,
}

/// A transfer as the window shows it.
pub(crate) struct Card {
    now: Shown,
    last: Instant,
    /// Set by the user's Cancel.
    cancel: Arc<AtomicBool>,
    show: Box<dyn Fn(&Shown) + Send + Sync>,
}

impl Card {
    pub(crate) fn new(cancel: Arc<AtomicBool>, show: impl Fn(&Shown) + Send + Sync + 'static) -> Self {
        Self { now: Shown::default(), last: Instant::now(), cancel, show: Box::new(show) }
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn end(&mut self, status: &'static str, error: Option<String>) {
        (self.now.status, self.now.error) = (status, error);
        (self.show)(&self.now);
    }

    fn progress(&mut self) {
        self.end("progress", None);
        self.last = Instant::now();
    }

    /// Ten times a second is enough for a bar, and each one goes to the window.
    fn moved(&mut self) {
        if self.last.elapsed() >= Duration::from_millis(100) {
            self.progress();
        }
    }

    /// The error of the whole transfer: the card says it, and so does the command.
    fn fail(&mut self, why: String) -> String {
        self.end("error", Some(why.clone()));
        why
    }

    fn stop(&mut self) -> String {
        self.end("cancelled", None);
        "cancelled".into()
    }
}

/// Download the file at `remote` to `target` (`local_path::download_target`). It goes to
/// `<name>.<hex>.part` beside the target and takes its place only once complete
/// (F-025): an error or a cancel removes the part and never touches a file that is
/// there. Where a link at the target leads was checked too; `replace` replaces the
/// link itself.
pub(crate) async fn download_file(sftp: &SftpSession, remote: &str, target: Place, replace: bool, card: &mut Card) -> Result<(), String> {
    let path = target.path();
    card.now.total = sftp.metadata(remote).await.ok().and_then(|there| there.size).unwrap_or(0);
    card.progress();
    let from = sftp.open(remote).await.map_err(|e| card.fail(format!("Failed to open remote file: {e}")))?;
    let (folder, name) = target.made(0o777).map_err(|e| card.fail(format!("Failed to create local file: {e}")))?;
    let part = LocalPart::create(folder, &name, None).await.map_err(|e| card.fail(format!("Failed to create local file: {e}")))?;
    let part = fill(part, from, card, remote).await?;
    match part.commit(replace).await {
        Ok(()) => {}
        Err(CommitError::Exists) => {
            card.end("error", Some("a file with this name appeared meanwhile".into()));
            return Err(format!("EXISTS:{}", path.display()));
        }
        Err(CommitError::Io(e)) => return Err(card.fail(format!("save {}: {e}", path.display()))),
    }
    card.end("done", None);
    Ok(())
}

/// Everything `from` gives, into `part`. On an error or a cancel the part is gone
/// before the window hears of it.
async fn fill(mut part: LocalPart, mut from: russh_sftp::client::fs::File, card: &mut Card, remote: &str) -> Result<LocalPart, String> {
    let mut buf = vec![0u8; atomic_transfer::CHUNK];
    let why = loop {
        if card.cancelled() {
            drop(part);
            return Err(card.stop());
        }
        let n = match from.read(&mut buf).await {
            Ok(0) => return Ok(part),
            Ok(n) => n,
            Err(e) => break format!("read {remote}: {e}"),
        };
        if let Err(e) = part.write(&buf[..n]).await {
            break format!("write the copy of {remote}: {e}");
        }
        card.now.bytes = card.now.bytes.saturating_add(n as u64);
        card.moved();
    };
    drop(part);
    Err(card.fail(why))
}

/// The files below the server's folder `root`, as paths below it with their sizes.
/// Every listing shares one budget, and the walk goes no deeper than
/// `MAX_WALK_DEPTH` (A-002); a listing cut short ends it before any download.
async fn remote_files(sftp: &SftpSession, root: &str, card: &mut Card) -> Result<Vec<(String, u64)>, String> {
    let mut files = Vec::new();
    let mut budget = sftp_list::WalkBudget::new();
    let mut folders = vec![(root.to_string(), 0)];
    while let Some((dir, depth)) = folders.pop() {
        if card.cancelled() {
            return Err(card.stop());
        }
        if depth > sftp_list::MAX_WALK_DEPTH {
            return Err(card.fail(sftp_list::walk_too_large(root)));
        }
        let cancel = Arc::clone(&card.cancel);
        let listing = match sftp_list::list_dir_unless(sftp, &dir, Some(&mut budget), &|| cancel.load(Ordering::Relaxed)).await {
            Err(sftp_list::ListError::Stopped) => return Err(card.stop()),
            Err(e) => return Err(card.fail(format!("read_dir {dir}: {}", e.describe(root)))),
            Ok(listing) => listing,
        };
        if let Some(cut) = listing.cut {
            return Err(card.fail(format!("{dir}: the folder is too large to download from here: {}", cut.describe())));
        }
        for entry in listing.entries {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            // A hostile server can answer `../../x`, `..\x`, `C:x` or `CON`: joined
            // to a local folder that would lead out of it, or be something Windows
            // treats specially. See local_path.
            if !is_safe_dir_entry_name(&name) {
                card.now.skipped += 1;
                continue;
            }
            let full = format!("{}/{}", dir.trim_end_matches('/'), name);
            // Links and everything else are left out, as in the folder mirror.
            if entry.file_type().is_dir() {
                folders.push((full, depth + 1));
            } else if entry.file_type().is_file() {
                let size = entry.metadata().size.unwrap_or(0);
                let rel = full.strip_prefix(root).map_or(name, |rel| rel.trim_start_matches('/').to_string());
                card.now.total = card.now.total.saturating_add(size);
                files.push((rel, size));
            }
        }
    }
    Ok(files)
}

/// Download the folder at `remote` as `target` (`local_path::download_target`). One card
/// for all its files; the first error ends it. `replace`: the user agreed to merge
/// with a folder that is there, and its files are replaced; otherwise a file that
/// appeared meanwhile is left alone and counted as skipped, as is one that may not go
/// where it would (`local_path::place_below`).
pub(crate) async fn download_dir(sftp: &SftpSession, remote: &str, target: Place, replace: bool, card: &mut Card) -> Result<(), String> {
    let path = target.path();
    card.progress();
    let remote = remote.trim_end_matches('/');
    let files = remote_files(sftp, remote, card).await?;
    // Of an empty folder too, or there would be nothing to show for it.
    let top = inside::aside({
        let path = path.clone();
        move || {
            let (folder, name) = target.made(0o777)?;
            let top = folder.make(&name, 0o777).map_err(|e| match e.kind() {
                // Not onto a link: `reach` says where it leads.
                io::ErrorKind::NotADirectory => inside::reach(&path).err().unwrap_or(e),
                _ => e,
            })?;
            // The rules below go by its name: a server's `SOMEON~1` could be the home folder.
            top.is_the_one_named(&folder, &[&name.to_string_lossy()])?;
            Ok((Arc::new(top), Arc::new(Rules::here())))
        }
    });
    let (top, rules) = top.await.map_err(|e| card.fail(format!("create {}", inside::about(&path, &e))))?;
    for (rel, size) in &files {
        if card.cancelled() {
            return Err(card.stop());
        }
        let place = {
            let (top, rules, path, rel) = (Arc::clone(&top), Arc::clone(&rules), path.clone(), rel.clone());
            inside::aside(move || Ok(local_path::place_below(&top, &path, &rel, &rules)))
        };
        let (folder, name) = match place.await.unwrap_or_else(|e| Err(NoPlace::Failed(e.to_string()))) {
            Ok(place) => place,
            Err(NoPlace::Refused(_)) => {
                card.now.skipped += 1;
                card.now.total = card.now.total.saturating_sub(*size);
                continue;
            }
            Err(NoPlace::Failed(why)) => return Err(card.fail(format!("create {why}"))),
        };
        let file = folder.path().join(&name);
        let from = format!("{remote}/{rel}");
        let open = sftp.open(&from).await.map_err(|e| card.fail(format!("open {from}: {e}")))?;
        let part = LocalPart::create(folder, &name, None).await.map_err(|e| card.fail(format!("create {}: {e}", file.display())))?;
        let part = fill(part, open, card, &from).await?;
        match part.commit(replace).await {
            Ok(()) => {}
            Err(CommitError::Exists) => card.now.skipped += 1,
            Err(CommitError::Io(e)) => return Err(card.fail(format!("save {}: {e}", file.display()))),
        }
    }
    card.end("done", None);
    Ok(())
}

/// One file up, on a card of its own or a folder's: through a hidden part file that
/// takes the target's place only once complete (F-025, atomic_transfer).
async fn send(sftp: &SftpSession, file: &File, remote: &str, replace: bool, card: &mut Card) -> Result<atomic_transfer::Replaced, ReplaceError> {
    let before = card.now.bytes;
    let mut on_chunk = |offset: u64, chunk: &[u8]| {
        card.now.bytes = before.saturating_add(offset).saturating_add(chunk.len() as u64);
        card.moved();
        !card.cancelled()
    };
    let options = ReplaceOptions { allow_replace: replace, ..ReplaceOptions::default() };
    atomic_transfer::replace_remote_file_with(sftp, remote, Source::Open(file), &options, &mut on_chunk).await
}

/// Upload `local`, an open file (`local_path::file_to_send`), to `remote`.
pub(crate) async fn upload_file(sftp: &SftpSession, local: &File, remote: &str, replace: bool, card: &mut Card) -> Result<(), String> {
    card.now.total = local.metadata().map_or(0, |here| here.len());
    card.progress();
    match send(sftp, local, remote, replace, card).await {
        Ok(replaced) => {
            // A note on a finished card: a hidden copy of the old version stayed.
            card.end("done", replaced.note());
            Ok(())
        }
        Err(ReplaceError::Cancelled) => Err(card.stop()),
        Err(ReplaceError::Exists) => {
            card.end("error", Some("a file with this name exists".into()));
            Err(format!("EXISTS:{remote}"))
        }
        Err(ReplaceError::Failed(e)) => Err(card.fail(format!("Upload failed: {e}"))),
    }
}

/// What an upload finds in a folder, links and everything else left out: paths below
/// it as the server takes them, each folder after the one it is in, and where the
/// files are.
#[derive(Default)]
struct Tree {
    dirs: Vec<String>,
    files: Vec<(PathBuf, String)>,
    bytes: u64,
}

/// `None`: cancelled. Each folder is opened when its turn comes, so that no more than
/// a few are open at once.
fn local_tree(top: &Folder, cancel: &AtomicBool) -> io::Result<Option<Tree>> {
    let mut tree = Tree::default();
    let mut folders = vec![(top.path().to_path_buf(), String::new(), 0)];
    while let Some((dir, above, depth)) = folders.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let named = |e: io::Error| io::Error::other(format!("{}: {e}", dir.display()));
        if depth > sftp_list::MAX_WALK_DEPTH {
            return Err(named(io::Error::other("too many folders inside each other")));
        }
        let folder = top.again().and_then(|top| top.go(&dir)).map_err(named)?;
        for name in folder.names().map_err(named)? {
            let name = name.map_err(named)?;
            let there = match folder.look(&name) {
                // Deleted since it was listed. Whatever else it is, a file is not left
                // out of what is then called done.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                there => there.map_err(|e| io::Error::other(format!("{}: {e}", dir.join(&name).display())))?,
            };
            let (path, name) = (dir.join(&name), name.to_string_lossy());
            let rel = if above.is_empty() { name.into_owned() } else { format!("{above}/{name}") };
            match there.kind {
                Kind::Folder => {
                    tree.dirs.push(rel.clone());
                    folders.push((path, rel, depth + 1));
                }
                Kind::File => {
                    tree.bytes = tree.bytes.saturating_add(there.len);
                    tree.files.push((path, rel));
                }
                Kind::Link | Kind::Other => {}
            }
        }
    }
    Ok(Some(tree))
}

/// Upload the folder `local` (`local_path::folder_to_send`) as `remote`. One card for all
/// its files; the first error ends it.
pub(crate) async fn upload_dir(sftp: &SftpSession, local: Folder, remote: &str, replace: bool, card: &mut Card) -> Result<(), String> {
    card.progress();
    let remote = remote.trim_end_matches('/');
    let (local, cancel) = (Arc::new(local), Arc::clone(&card.cancel));
    let tree = inside::aside({
        let local = Arc::clone(&local);
        move || local_tree(&local, &cancel)
    });
    let Tree { dirs, files, bytes } = match tree.await {
        Ok(Some(tree)) => tree,
        Ok(None) => return Err(card.stop()),
        Err(e) => return Err(card.fail(format!("read {e}"))),
    };
    card.now.total = bytes;
    // It may be there already, as may every folder in it: an earlier upload, or
    // another one meanwhile.
    let _ = sftp.create_dir(remote).await;
    for dir in &dirs {
        if card.cancelled() {
            return Err(card.stop());
        }
        let dir = format!("{remote}/{dir}");
        if sftp.metadata(&dir).await.is_err() {
            sftp.create_dir(&dir).await.map_err(|e| card.fail(format!("mkdir {dir}: {e}")))?;
        }
    }
    // Replaced files whose previous version could not be deleted.
    let mut leftovers = 0;
    for (path, rel) in files {
        if card.cancelled() {
            return Err(card.stop());
        }
        let to = format!("{remote}/{rel}");
        let open = {
            let (local, path) = (Arc::clone(&local), path.clone());
            inside::aside(move || local.open_at(&path))
        };
        let file = open.await.map_err(|e| card.fail(format!("read {}: {e}", path.display())))?;
        match send(sftp, &file, &to, replace, card).await {
            Ok(replaced) => leftovers += u64::from(replaced.note().is_some()),
            Err(ReplaceError::Cancelled) => return Err(card.stop()),
            Err(ReplaceError::Exists) => {
                card.end("error", Some(format!("{to} exists")));
                return Err(format!("EXISTS:{to}"));
            }
            Err(ReplaceError::Failed(e)) => return Err(card.fail(format!("upload {to}: {e}"))),
        }
    }
    let note = (leftovers > 0).then(|| format!("{leftovers} replaced file(s) left their previous version on the server as a hidden .solanum-old file"));
    card.end("done", note);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sftp_list::test_sftp::{self, *};
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;

    const STAT: u8 = 17;
    const FSTAT: u8 = 8;
    const READ: u8 = 5;

    /// An SFTP session with a server that has `files` (path and content) and lists
    /// `folders` as given, hostile names included. It hands out 1,000 bytes a read.
    async fn server(folders: &[(&str, &[(&str, bool)])], files: &[(&str, &str)]) -> SftpSession {
        server_that(folders, files, |_| {}).await
    }

    /// The same; `opened` is told of each file before the server answers.
    async fn server_that(folders: &[(&str, &[(&str, bool)])], files: &[(&str, &str)], mut opened: impl FnMut(&str) + Send + 'static) -> SftpSession {
        let folders: HashMap<String, Vec<(String, bool)>> =
            folders.iter().map(|(dir, names)| (dir.to_string(), names.iter().map(|(name, dir)| (name.to_string(), *dir)).collect())).collect();
        let files: HashMap<String, Vec<u8>> = files.iter().map(|(path, text)| (path.to_string(), text.as_bytes().to_vec())).collect();
        let mut listed = std::collections::HashSet::new();
        let (stream, _) = serve(&[], move |r: &Request| {
            // A handle is the path it was opened with.
            let at = r.first_string();
            Some(match r.kind {
                STAT | LSTAT | FSTAT if folders.contains_key(&at) => attrs_reply(r.id, true),
                STAT | LSTAT | FSTAT => files.get(&at).map_or(status(r.id, 2), |text| {
                    let size = [1u32.to_be_bytes().to_vec(), (text.len() as u64).to_be_bytes().to_vec()].concat();
                    packet(105, r.id, &size)
                }),
                OPEN if files.contains_key(&at) => {
                    opened(&at);
                    handle(r.id, &at)
                }
                OPENDIR if folders.contains_key(&at) => handle(r.id, &at),
                READ => {
                    let from = &r.body[4 + at.len()..];
                    let from = u64::from_be_bytes(from[..8].try_into().unwrap()) as usize;
                    let text = &files[&at];
                    match text.get(from..).filter(|rest| !rest.is_empty()) {
                        Some(rest) => packet(103, r.id, &test_sftp::string(&rest[..rest.len().min(1000)])),
                        None => status(r.id, 1),
                    }
                }
                READDIR if listed.insert(at.clone()) => {
                    let names: Vec<(&str, bool)> = folders[&at].iter().map(|(name, dir)| (name.as_str(), *dir)).collect();
                    test_sftp::names(r.id, &names)
                }
                READDIR => status(r.id, 1),
                CLOSE => {
                    listed.remove(&at);
                    status(r.id, 0)
                }
                _ => status(r.id, 2),
            })
        });
        crate::new_sftp_session(stream).await.expect("init")
    }

    type Seen = Arc<Mutex<Vec<Shown>>>;

    /// A card, its Cancel, and all it showed.
    fn card() -> (Card, Arc<AtomicBool>, Seen) {
        let (cancel, seen) = (Arc::new(AtomicBool::new(false)), Seen::default());
        let shown = Arc::clone(&seen);
        (Card::new(Arc::clone(&cancel), move |now| shown.lock().unwrap().push(now.clone())), cancel, seen)
    }

    fn last(seen: &Seen) -> Shown {
        seen.lock().unwrap().last().cloned().expect("the card showed something")
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("solanum-transfer-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        inside::real_path(&dir).unwrap()
    }

    fn to(dir: &Path, name: &str) -> Place {
        local_path::download_target(dir.to_str().unwrap(), name).unwrap()
    }

    /// Every file and folder below `dir`, as paths below it with `/`.
    fn all(dir: &Path) -> Vec<String> {
        let (mut found, mut folders) = (Vec::new(), vec![dir.to_path_buf()]);
        while let Some(at) = folders.pop() {
            for entry in std::fs::read_dir(at).unwrap().flatten() {
                found.push(entry.path().strip_prefix(dir).unwrap().to_string_lossy().replace('\\', "/"));
                if entry.file_type().unwrap().is_dir() {
                    folders.push(entry.path());
                }
            }
        }
        found.sort();
        found
    }

    #[tokio::test]
    async fn a_file_comes_whole_and_its_card_says_so() {
        let text = "0123456789".repeat(500);
        let sftp = server(&[], &[("/srv/report.txt", &text)]).await;
        let dir = scratch();
        let (mut card, _, seen) = card();
        download_file(&sftp, "/srv/report.txt", to(&dir, "report.txt"), false, &mut card).await.unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("report.txt")).unwrap(), text);
        assert_eq!(all(&dir), ["report.txt"], "no part file is left");
        assert_eq!(last(&seen), Shown { bytes: 5000, total: 5000, status: "done", ..Default::default() });
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_file_that_is_there_stays_unless_it_is_to_be_replaced() {
        let sftp = server(&[], &[("/srv/a", "theirs")]).await;
        let dir = scratch();
        let target = dir.join("a");
        std::fs::write(&target, "mine").unwrap();
        let (mut first, _, seen) = card();
        let refused = download_file(&sftp, "/srv/a", to(&dir, "a"), false, &mut first).await.unwrap_err();
        assert!(refused.starts_with("EXISTS:"), "{refused}");
        assert_eq!((std::fs::read_to_string(&target).unwrap().as_str(), last(&seen).status), ("mine", "error"));
        let (mut second, _, _) = card();
        download_file(&sftp, "/srv/a", to(&dir, "a"), true, &mut second).await.unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "theirs");
        assert_eq!(all(&dir), ["a"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// F-025: a cancelled or failed download leaves the file that is there, and no part.
    #[tokio::test]
    async fn a_download_that_does_not_end_well_changes_nothing() {
        let sftp = server(&[], &[("/srv/a", "theirs")]).await;
        let dir = scratch();
        std::fs::write(dir.join("a"), "mine").unwrap();
        let (mut stopped, cancel, seen) = card();
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(download_file(&sftp, "/srv/a", to(&dir, "a"), true, &mut stopped).await.unwrap_err(), "cancelled");
        assert_eq!(last(&seen).status, "cancelled");
        let (mut missing, _, seen) = card();
        let why = download_file(&sftp, "/srv/gone", to(&dir, "a"), true, &mut missing).await.unwrap_err();
        assert_eq!((last(&seen).status, last(&seen).error), ("error", Some(why)));
        assert_eq!((std::fs::read_to_string(dir.join("a")).unwrap().as_str(), all(&dir)), ("mine", vec!["a".to_string()]));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A server's names cannot lead out of the folder, and what cannot be made here
    /// is left out and counted.
    #[tokio::test]
    async fn a_folder_comes_with_all_that_can_be_made_here_and_nothing_beside_it() {
        let sftp = server(
            &[
                ("/srv/docs", &[(".", true), ("..", true), ("a.txt", false), ("deep", true), ("../out.txt", false), ("..", false), ("x/y", false)]),
                ("/srv/docs/deep", &[("b.txt", false), ("empty", true)]),
                ("/srv/docs/deep/empty", &[]),
            ],
            &[("/srv/docs/a.txt", "a"), ("/srv/docs/deep/b.txt", "bb"), ("/srv/docs/../out.txt", "out"), ("/srv/docs/x/y", "y")],
        )
        .await;
        let dir = scratch();
        let (mut card, _, seen) = card();
        // The slash at the end is what a typed path may have.
        download_dir(&sftp, "/srv/docs/", to(&dir, "docs"), false, &mut card).await.unwrap();
        assert_eq!(all(&dir), ["docs", "docs/a.txt", "docs/deep", "docs/deep/b.txt"]);
        let end = last(&seen);
        assert_eq!((end.status, end.bytes, end.skipped), ("done", 3, 2));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Merging: the files that are there are replaced only if the user agreed to it.
    #[tokio::test]
    async fn a_folder_merged_leaves_what_is_not_to_be_replaced() {
        for (replace, text, skipped) in [(false, "mine", 1), (true, "theirs", 0)] {
            let sftp = server(&[("/srv/docs", &[("a", false), ("b", false)])], &[("/srv/docs/a", "theirs"), ("/srv/docs/b", "b")]).await;
            let dir = scratch();
            std::fs::create_dir(dir.join("docs")).unwrap();
            std::fs::write(dir.join("docs").join("a"), "mine").unwrap();
            std::fs::write(dir.join("docs").join("other"), "other").unwrap();
            let (mut card, _, seen) = card();
            download_dir(&sftp, "/srv/docs", to(&dir, "docs"), replace, &mut card).await.unwrap();
            assert_eq!(all(&dir), ["docs", "docs/a", "docs/b", "docs/other"]);
            assert_eq!(std::fs::read_to_string(dir.join("docs").join("a")).unwrap(), text);
            assert_eq!((last(&seen).status, last(&seen).skipped), ("done", skipped));
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// In a merge, a folder on the way that is a link to elsewhere is not followed.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_does_not_come_through_a_link_in_it() {
        let sftp = server(
            &[("/srv/docs", &[("deep", true), ("c", false)]), ("/srv/docs/deep", &[("b", false)])],
            &[("/srv/docs/deep/b", "theirs"), ("/srv/docs/c", "c")],
        )
        .await;
        let dir = scratch();
        std::fs::create_dir(dir.join("docs")).unwrap();
        std::fs::create_dir(dir.join("elsewhere")).unwrap();
        std::fs::write(dir.join("elsewhere").join("b"), "mine").unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("docs").join("deep")).unwrap();
        let (mut card, _, seen) = card();
        download_dir(&sftp, "/srv/docs", to(&dir, "docs"), true, &mut card).await.unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("elsewhere").join("b")).unwrap(), "mine");
        assert_eq!(std::fs::read_to_string(dir.join("docs").join("c")).unwrap(), "c");
        assert_eq!((last(&seen).status, last(&seen).skipped), ("done", 1));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// BACKLOG 45: a folder swapped for a link while the server answers (another user
    /// of a shared folder can) gets nothing: it all goes to the folder that was there.
    #[cfg(unix)]
    #[tokio::test]
    async fn nothing_comes_to_where_a_folder_leads_that_was_swapped_meanwhile() {
        let dir = scratch();
        let swap = |dir: &Path| {
            let dir = dir.to_path_buf();
            let mut swapped = false;
            move |_: &str| {
                if !std::mem::replace(&mut swapped, true) {
                    std::fs::rename(dir.join("shared"), dir.join("moved")).unwrap();
                    std::os::unix::fs::symlink(dir.join("private"), dir.join("shared")).unwrap();
                }
            }
        };
        let ready = || {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("shared")).unwrap();
            std::fs::create_dir(dir.join("private")).unwrap();
            dir.join("shared")
        };

        let shared = ready();
        let sftp = server_that(&[], &[("/srv/a", "a")], swap(&dir)).await;
        let (mut one, _, _) = card();
        download_file(&sftp, "/srv/a", to(&shared, "a"), false, &mut one).await.unwrap();
        assert_eq!(all(&dir.join("moved")), ["a"]);
        assert_eq!(all(&dir.join("private")), Vec::<String>::new());

        let shared = ready();
        let folders: &[(&str, &[(&str, bool)])] = &[("/srv/docs", &[("deep", true), ("c", false)]), ("/srv/docs/deep", &[("b", false)])];
        let sftp = server_that(folders, &[("/srv/docs/deep/b", "b"), ("/srv/docs/c", "c")], swap(&dir)).await;
        let (mut whole, _, seen) = card();
        download_dir(&sftp, "/srv/docs", to(&shared, "docs"), false, &mut whole).await.unwrap();
        assert_eq!(all(&dir.join("moved")), ["docs", "docs/c", "docs/deep", "docs/deep/b"]);
        assert_eq!((all(&dir.join("private")), last(&seen).skipped), (vec![], 0));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A link in the pane stands for itself: neither what it leads to goes up nor does
    /// a folder come down onto it, and the user is told where it leads.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_is_not_taken_for_what_it_leads_to() {
        use std::os::unix::fs::symlink;
        let dir = scratch();
        std::fs::create_dir(dir.join("real")).unwrap();
        std::fs::write(dir.join("real").join("f"), "mine").unwrap();
        symlink("real", dir.join("docs")).unwrap();
        symlink("real/f", dir.join("file")).unwrap();
        let path = |rel: &str| dir.join(rel).to_string_lossy().into_owned();
        let said = |why: String, leads: &str| assert!(why.contains(&path(leads)), "{why}");
        said(local_path::file_to_send(&path("file")).unwrap_err(), "real/f");
        said(local_path::file_to_send(&path("docs/f")).unwrap_err(), "real");
        said(local_path::folder_to_send(&path("docs")).unwrap_err(), "real");
        assert!(local_path::file_to_send(&path("real")).is_err() && local_path::folder_to_send(&path("real/f")).is_err());
        assert!(local_path::file_to_send(&path("real/f")).is_ok() && local_path::folder_to_send(&path("real")).is_ok());

        let sftp = server(&[("/srv/docs", &[("f", false)])], &[("/srv/docs/f", "theirs")]).await;
        let (mut card, _, seen) = card();
        said(download_dir(&sftp, "/srv/docs", to(&dir, "docs"), true, &mut card).await.unwrap_err(), "real");
        assert_eq!((last(&seen).status, std::fs::read_to_string(path("real/f")).unwrap().as_str()), ("error", "mine"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The folder's own name too must be the one that is here: the rules for what comes
    /// into it go by that name. (Linux tells the two names apart.)
    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn a_folder_does_not_come_into_one_of_another_spelling() {
        let sftp = server(&[("/srv/Docs", &[("a", false)])], &[("/srv/Docs/a", "theirs")]).await;
        let dir = scratch();
        std::fs::create_dir(dir.join("docs")).unwrap();
        let (mut card, _, _) = card();
        let why = download_dir(&sftp, "/srv/Docs", to(&dir, "Docs"), true, &mut card).await.unwrap_err();
        assert!(why.contains("another spelling"), "{why}");
        // Said before the user is asked whether to merge the two.
        assert!(to(&dir, "Docs").check_spelling().unwrap_err().contains("another spelling"));
        assert_eq!(all(&dir), ["docs"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The reason is said, not what looking there again gives.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_folder_that_cannot_be_made_says_why() {
        use std::os::unix::fs::PermissionsExt;
        let may_write = |dir: &Path, may: bool| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(if may { 0o700 } else { 0o500 })).unwrap();
        let sftp = server(&[("/srv/docs", &[])], &[]).await;
        let dir = scratch();
        may_write(&dir, false);
        // Root may write everywhere.
        if std::fs::write(dir.join("try"), "").is_err() {
            let (mut card, _, seen) = card();
            let why = download_dir(&sftp, "/srv/docs", to(&dir, "docs"), false, &mut card).await.unwrap_err();
            assert!(why.contains("Permission denied") && why.contains(dir.join("docs").to_str().unwrap()), "{why}");
            assert_eq!(last(&seen).error, Some(why));
        }
        may_write(&dir, true);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_empty_folder_is_made_too() {
        let sftp = server(&[("/srv/none", &[])], &[]).await;
        let dir = scratch();
        let (mut card, _, seen) = card();
        download_dir(&sftp, "/srv/none", to(&dir, "none"), false, &mut card).await.unwrap();
        assert_eq!((all(&dir), last(&seen).status), (vec!["none".to_string()], "done"));
        // There or not, it is the one of that name.
        assert_eq!([to(&dir, "none"), to(&dir, "new")].map(|place| place.check_spelling()), [Ok(()), Ok(())]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What goes up from a folder: files and folders, each folder after the one it is
    /// in, and no link.
    #[test]
    fn a_local_folder_is_walked_without_its_links() {
        let dir = scratch();
        std::fs::create_dir_all(dir.join("a").join("b").join("c")).unwrap();
        std::fs::write(dir.join("a").join("b").join("two"), "22").unwrap();
        std::fs::write(dir.join("one"), "1").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hostname", dir.join("link")).unwrap();
        let top = local_path::folder_to_send(dir.to_str().unwrap()).unwrap();
        let mut tree = local_tree(&top, &AtomicBool::new(false)).unwrap().unwrap();
        tree.files.sort();
        assert_eq!(tree.dirs, ["a", "a/b", "a/b/c"]);
        assert_eq!(tree.files.iter().map(|(_, rel)| rel.as_str()).collect::<Vec<_>>(), ["a/b/two", "one"]);
        assert_eq!(tree.bytes, 3);
        assert!(top.open_at(&tree.files[0].0).is_ok());
        assert!(local_tree(&top, &AtomicBool::new(true)).unwrap().is_none(), "cancelled");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A server's files and folders (`None`), by path.
    type Disk = Arc<Mutex<std::collections::BTreeMap<String, Option<String>>>>;

    /// A server that keeps what it is sent, and does not rename over a file, as OpenSSH
    /// does not. `made` is told of each file that is made before the server answers.
    async fn disk(there: &[(&str, Option<&str>)], mut made: impl FnMut(&str) + Send + 'static) -> (SftpSession, Disk) {
        const WRITE: u8 = 6;
        const SETSTAT: u8 = 9;
        const FSETSTAT: u8 = 10;
        const MKDIR: u8 = 14;
        const RENAME: u8 = 18;
        let disk = Disk::new(Mutex::new(there.iter().map(|(path, text)| (path.to_string(), text.map(String::from))).collect()));
        let on = Arc::clone(&disk);
        let (stream, _) = serve(&[], move |r: &Request| {
            // A handle is the path it was opened with.
            let (at, mut disk) = (r.first_string(), on.lock().unwrap());
            let rest = &r.body[4 + at.len()..];
            let (none, done, no) = (status(r.id, 2), status(r.id, 0), status(r.id, 4));
            Some(match r.kind {
                STAT | LSTAT | FSTAT => match disk.get(&at) {
                    None => none,
                    Some(None) => attrs_reply(r.id, true),
                    Some(Some(text)) => {
                        let numbers = [1000u32, 1000, 0o100644].map(u32::to_be_bytes).concat();
                        packet(105, r.id, &[7u32.to_be_bytes().to_vec(), (text.len() as u64).to_be_bytes().to_vec(), numbers].concat())
                    }
                },
                // Only ever a new part file: 0x20 is "it must not be there".
                OPEN if rest[3] & 0x20 == 0 || disk.contains_key(&at) => no,
                OPEN => {
                    made(&at);
                    disk.insert(at.clone(), Some(String::new()));
                    handle(r.id, &at)
                }
                WRITE => {
                    // After the handle where it goes and how long it is.
                    let text = disk.get_mut(&at).unwrap().as_mut().unwrap();
                    assert_eq!(u64::from_be_bytes(rest[..8].try_into().unwrap()), text.len() as u64, "one after the other");
                    text.push_str(std::str::from_utf8(&rest[12..]).unwrap());
                    done
                }
                SETSTAT | FSETSTAT | CLOSE => done,
                MKDIR if disk.contains_key(&at) => no,
                MKDIR => {
                    assert!(at.rfind('/').is_some_and(|end| end == 0 || disk.contains_key(&at[..end])), "{at} before the folder it is in");
                    disk.insert(at, None);
                    done
                }
                REMOVE => disk.remove(&at).map_or(none, |_| done),
                RENAME => {
                    let to = String::from_utf8(rest[4..].to_vec()).unwrap();
                    match disk.remove(&at) {
                        Some(file) if disk.contains_key(&to) => {
                            disk.insert(at, file);
                            no
                        }
                        Some(file) => {
                            disk.insert(to, file);
                            done
                        }
                        None => none,
                    }
                }
                _ => status(r.id, 8),
            })
        });
        (crate::new_sftp_session(stream).await.expect("init"), disk)
    }

    fn on(disk: &Disk) -> Vec<(String, Option<String>)> {
        disk.lock().unwrap().clone().into_iter().collect()
    }

    fn file(path: &str, text: &str) -> (String, Option<String>) {
        (path.to_string(), Some(text.to_string()))
    }

    #[tokio::test]
    async fn a_file_goes_up_whole_and_replaces_nothing_unasked() {
        let dir = scratch();
        let text = "0123456789".repeat(60_000);
        std::fs::write(dir.join("report"), &text).unwrap();
        let open = || local_path::file_to_send(dir.join("report").to_str().unwrap()).unwrap();
        let (sftp, there) = disk(&[], |_| {}).await;
        let (mut new, _, seen) = card();
        upload_file(&sftp, &open(), "/report", false, &mut new).await.unwrap();
        assert_eq!(on(&there), [file("/report", &text)], "and no part file");
        assert_eq!(last(&seen), Shown { bytes: 600_000, total: 600_000, status: "done", ..Default::default() });

        let (sftp, there) = disk(&[("/report", Some("theirs"))], |_| {}).await;
        let (mut unasked, _, seen) = card();
        assert_eq!(upload_file(&sftp, &open(), "/report", false, &mut unasked).await.unwrap_err(), "EXISTS:/report");
        assert_eq!((on(&there), last(&seen).status), (vec![file("/report", "theirs")], "error"));
        let (mut stopped, cancel, seen) = card();
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(upload_file(&sftp, &open(), "/report", true, &mut stopped).await.unwrap_err(), "cancelled");
        assert_eq!((on(&there), last(&seen).status), (vec![file("/report", "theirs")], "cancelled"));
        let (mut agreed, _, seen) = card();
        upload_file(&sftp, &open(), "/report", true, &mut agreed).await.unwrap();
        assert_eq!((on(&there), last(&seen).status, last(&seen).error), (vec![file("/report", &text)], "done", None));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_folder_goes_up_with_all_that_is_in_it() {
        let dir = scratch();
        std::fs::create_dir_all(dir.join("a").join("empty")).unwrap();
        std::fs::write(dir.join("a").join("two"), "22").unwrap();
        std::fs::write(dir.join("one"), "1").unwrap();
        let open = || local_path::folder_to_send(dir.to_str().unwrap()).unwrap();
        let folder = |path: &str| (path.to_string(), None);
        let (sftp, there) = disk(&[], |_| {}).await;
        let (mut new, _, seen) = card();
        // The slash at the end is what a typed path may have.
        upload_dir(&sftp, open(), "/up/", false, &mut new).await.unwrap();
        let all = [folder("/up"), folder("/up/a"), folder("/up/a/empty"), file("/up/a/two", "22"), file("/up/one", "1")];
        assert_eq!(on(&there), all);
        assert_eq!(last(&seen), Shown { bytes: 3, total: 3, status: "done", ..Default::default() });

        // Merged with a folder that is there: a file in it only if the user agreed.
        let before = [("/up", None), ("/up/one", Some("theirs")), ("/up/other", Some("other"))];
        for replace in [false, true] {
            let (sftp, there) = disk(&before, |_| {}).await;
            let (mut card, _, seen) = card();
            let done = upload_dir(&sftp, open(), "/up", replace, &mut card).await;
            assert_eq!((done.is_ok(), last(&seen).status), (replace, if replace { "done" } else { "error" }), "{done:?}");
            assert!(on(&there).contains(&file("/up/one", if replace { "1" } else { "theirs" })));
            assert!(on(&there).contains(&file("/up/other", "other")));
            if let Err(why) = done {
                assert_eq!(why, "EXISTS:/up/one");
            }
        }

        let (sftp, there) = disk(&[], |_| {}).await;
        let (mut stopped, cancel, seen) = card();
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(upload_dir(&sftp, open(), "/up", false, &mut stopped).await.unwrap_err(), "cancelled");
        assert_eq!((on(&there), last(&seen).status), (vec![], "cancelled"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Whoever can write in the folder too swaps a file that was listed, or the folder
    /// it is in, for a link to one only the user may read, before its turn comes.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_swapped_for_a_link_before_its_turn_is_not_sent() {
        for swapped in ["a", "deep"] {
            let dir = scratch();
            std::fs::create_dir_all(dir.join("shared").join("deep")).unwrap();
            std::fs::create_dir(dir.join("private")).unwrap();
            for rel in ["shared/a", "shared/b", "shared/deep/c", "private/a", "private/b", "private/c"] {
                std::fs::write(dir.join(rel), if rel.starts_with("private") { "secret" } else { "mine" }).unwrap();
            }
            let at = dir.clone();
            let mut first = true;
            // While the first file goes up, all others are swapped.
            let (sftp, there) = disk(&[], move |_| {
                if std::mem::take(&mut first) {
                    let shared = at.join("shared");
                    let links: &[(&str, &str)] = if swapped == "a" { &[("a", "private/a"), ("b", "private/b"), ("deep/c", "private/c")] } else { &[("deep", "private")] };
                    for (n, (name, to)) in links.iter().enumerate() {
                        std::fs::rename(shared.join(name), at.join(format!("moved{n}"))).unwrap();
                        std::os::unix::fs::symlink(at.join(to), shared.join(name)).unwrap();
                    }
                }
            })
            .await;
            let (mut card, _, seen) = card();
            let done = upload_dir(&sftp, local_path::folder_to_send(dir.join("shared").to_str().unwrap()).unwrap(), "/up", false, &mut card).await;
            // By which of them it began, the disk decides.
            assert!(on(&there).iter().all(|(_, text)| text.as_deref() != Some("secret")), "{:?}", on(&there));
            assert_eq!(done.is_err(), last(&seen).status == "error");
            assert!(swapped == "deep" || done.is_err(), "it says that a file was not sent");
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
