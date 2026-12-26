//! Turning names and paths this app does not control into local paths.
//!
//! Two kinds of input are untrusted here:
//!
//! * **Names from the SFTP wire.** A malicious or compromised server picks every
//!   file name it lists, and an SFTP name is an opaque byte string: it can be
//!   `../.bashrc`, `..\..\Startup\x.bat`, `C:x`, `CON`, or `invoice\u{202E}fdp.exe`
//!   (which displays as "invoiceexe.pdf"). Such a name is checked once, at the
//!   point where it becomes a local path ([`local_name_problem`]), with the rules
//!   of the OS this app runs on: a backslash is an ordinary character on Linux but
//!   a separator on Windows. Listings show every entry and remote-side operations
//!   (rename, delete, chmod) keep working on odd names; only turning one into a
//!   local file is refused.
//! * **Paths from the webview.** The local file browser legitimately roams the
//!   user's disk, so it cannot be confined to one folder. Refused is what no file
//!   browser needs: changing system folders, auto-start locations and the user's own
//!   start-up and credential files, deleting the home folder ([`Place`]), and reading
//!   device or kernel files ([`guard_local_path`]).

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use crate::inside::{self, Folder};

/// Whose file-name rules apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalOs {
    /// Linux, macOS, Android: only `/` and NUL are special.
    Unix,
    /// Separators, drive letters, stream names, device names, trailing dots.
    Windows,
}

impl LocalOs {
    pub(crate) fn current() -> Self {
        if cfg!(windows) { LocalOs::Windows } else { LocalOs::Unix }
    }
}

/// Characters that make a name lie about itself on screen: bidi controls (U+202E
/// turns "invoice\u{202E}fdp.exe" into "invoiceexe.pdf") and invisible ones that
/// make look-alike duplicates: soft hyphen, combining grapheme joiner, Hangul
/// and Mongolian fillers, zero-width space, line and paragraph separators, word
/// joiner and invisible operators, deprecated format characters, BOM,
/// interlinear annotation marks and tag characters. ZWNJ/ZWJ (U+200C, U+200D)
/// and variation selectors are not here: Persian, Indic scripts and emoji
/// ("\u{2764}\u{FE0F}") need them.
pub(crate) fn is_spoofing_char(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{180E}'
        | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}'
        | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// Device names Windows reserves in every folder, with or without an extension
/// and in any case (`con`, `Con.txt`, `NUL .tar.gz`).
fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(&stem[3..], "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "\u{B9}" | "\u{B2}" | "\u{B3}")
}

/// Why `name` cannot be used as a single local file name on `os`, or `None` if it can.
pub(crate) fn local_name_problem(name: &str, os: LocalOs) -> Option<&'static str> {
    if name.is_empty() {
        return Some("the name is empty");
    }
    if name == "." || name == ".." {
        return Some("the name is a path step");
    }
    if name.contains('/') {
        return Some("the name contains a path separator");
    }
    // Cc: NUL and the other C0 controls, DEL, and the C1 controls.
    if name.chars().any(char::is_control) {
        return Some("the name contains control characters");
    }
    if name.chars().any(is_spoofing_char) {
        return Some("the name contains invisible or text-direction characters");
    }
    match os {
        LocalOs::Unix => {
            if name.len() > 255 {
                return Some("the name is too long");
            }
        }
        LocalOs::Windows => {
            if name.encode_utf16().count() > 255 {
                return Some("the name is too long");
            }
            if name.contains(['\\', ':', '*', '?', '"', '<', '>', '|']) {
                return Some("the name contains a character Windows does not allow (\\ : * ? \" < > |)");
            }
            if name.ends_with('.') || name.ends_with(' ') {
                return Some("the name ends with a dot or a space, which Windows drops");
            }
            if is_windows_device_name(name) {
                return Some("the name is reserved for a device on Windows");
            }
        }
    }
    None
}

/// True when an SFTP directory-entry name can be joined onto a local folder as
/// one plain file name on this OS (see [`local_name_problem`]). Callers skip a
/// rejected entry.
pub(crate) fn is_safe_dir_entry_name(name: &str) -> bool {
    local_name_problem(name, LocalOs::current()).is_none()
}

/// The last component of a remote (POSIX) path: the name its local copy gets.
/// A path with `.`/`..` steps or a NUL is refused: listings never produce one
/// (folders come from the server's `realpath`, and a real name cannot contain
/// `/`), so it can only come from a listed name that smuggles in a `/`.
pub(crate) fn remote_leaf(remote_path: &str) -> Result<&str, String> {
    let trimmed = remote_path.trim_end_matches('/');
    let unsafe_path = trimmed.contains('\0') || trimmed.split('/').any(|c| c == "." || c == "..");
    let leaf = trimmed.rsplit('/').next().unwrap_or("");
    if unsafe_path || leaf.is_empty() {
        return Err(format!("[UNSAFE_NAME] {:?} does not name a single remote file or folder", remote_path));
    }
    Ok(leaf)
}

/// Where the download of a remote item named `leaf` lands in the user's chosen
/// folder `local_dir`, or why it cannot. The folder must exist and `local_dir` be its
/// real path, as listed (`inside::reach`); the name must be a plain local name on
/// this OS; the joined path must sit directly in the folder; and it must pass the
/// write policy.
pub(crate) fn download_target(local_dir: &str, leaf: &str) -> Result<Place, String> {
    download_target_for(local_dir, leaf, &Rules::here())
}

fn download_target_for(local_dir: &str, leaf: &str, rules: &Rules) -> Result<Place, String> {
    if let Some(why) = local_name_problem(leaf, rules.os) {
        return Err(format!(
            "[UNSAFE_NAME] {:?} can't be saved under that name on this computer: {}. Rename it on the server first.",
            leaf, why
        ));
    }
    let dir = Path::new(local_dir);
    let target = dir.join(leaf);
    // The validator is the gate; this is the proof. Nothing the join produced may
    // have replaced the folder (a drive-relative name on Windows does) or added steps.
    if target.parent() != Some(dir) || target.file_name() != Some(OsStr::new(leaf)) {
        return Err(format!("[UNSAFE_NAME] {:?} would not land inside the chosen folder", leaf));
    }
    check_form(&target, rules.os)?;
    let place = Place::of(&target, only_there, LocalAccess::Write, rules).map_err(|e| format!("Destination folder: {e}"))?;
    if hidden_at_home(place.folder.path(), [leaf], rules) {
        return Err(format!(
            "Refusing to save {:?} directly in your home folder: names starting with a dot there are configuration files. Download it into another folder.",
            leaf
        ));
    }
    check_stored(&place.folder, leaf, rules)?;
    Ok(place)
}

/// Whether going down from the real folder `dir` by `names`, a server's, meets a dot
/// name directly in the home folder: a configuration file that the shell or some
/// program may load (`.bash_aliases`, `.bashrc.d/`, `.vimrc`, ...). They are too many
/// to list, and no download needs to make one there.
fn hidden_at_home<'a>(dir: &Path, names: impl IntoIterator<Item = &'a str>, rules: &Rules) -> bool {
    let mut at = dir.to_path_buf();
    names.into_iter().any(|name| {
        // Also as the policy reads it: HFS+ passes over some characters before the dot.
        let dot = name.starts_with('.') || normalize_for_policy(name).starts_with('.');
        let hidden = dot && rules.is_home(&at);
        at.push(name);
        hidden
    })
}

/// `VIMRC~1` can be `.vimrc` on Windows: the same rule, for the name that what is there
/// really has. (The policy's list is asked about that in `check_own`.)
fn check_stored(folder: &Folder, leaf: &str, rules: &Rules) -> Result<(), String> {
    let hidden = |name: &OsStr| hidden_at_home(folder.path(), [&*name.to_string_lossy()], rules);
    let refused = rules.is_home(folder.path())
        && match folder.stored(OsStr::new(leaf)) {
            Ok(name) => hidden(&name),
            Err(e) => e.kind() != std::io::ErrorKind::NotFound && inside::may_be_short(OsStr::new(leaf)),
        };
    if refused {
        return Err(format!("Refusing to save {leaf:?} directly in your home folder: there it stands for a configuration file"));
    }
    Ok(())
}

/// The regular file at `path`, open for an upload: its real path, as listed or
/// resolved (`resolve`). Not a link: it may have been put there since.
pub(crate) fn file_to_send(path: &str) -> Result<std::fs::File, String> {
    to_send(path, |place| place.folder.open_file(&place.name))
}

/// The folder at `path`, for an upload, as `file_to_send`.
pub(crate) fn folder_to_send(path: &str) -> Result<Folder, String> {
    to_send(path, |place| place.folder.enter(&place.name))
}

fn to_send<T>(path: &str, open: impl Fn(&Place) -> std::io::Result<T>) -> Result<T, String> {
    use crate::open_guard::{shown_path, visible_text};
    let place = pane_place(path, only_there, LocalAccess::Read)?;
    let path = Path::new(path);
    open(&place).map_err(|e| match path.canonicalize() {
        Ok(real) if std::fs::symlink_metadata(path).is_ok_and(|there| there.is_symlink()) => {
            let [path, real] = [path, &real].map(|path| visible_text(&shown_path(path)));
            format!("{path} is a link to {real}: choose that one if it is the one you mean")
        }
        _ => format!("{}: {e}", path.display()),
    })
}

/// The local pane's New folder, with the folders on the way to it.
pub(crate) fn make_folder(path: &str) -> Result<(), String> {
    let place = pane_place(path, inside::reach_new, LocalAccess::Write)?;
    let shown = place.path();
    place.made(0o777).and_then(|(folder, name)| folder.make(&name, 0o777)).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotADirectory => format!("{}: something that is not a folder has that name", shown.display()),
        _ => format!("{}: {e}", shown.display()),
    })?;
    Ok(())
}

/// The local pane's Delete: a link itself, a folder with everything in it.
/// `is_folder`: what the user was asked about.
pub(crate) fn delete(path: &str, is_folder: bool) -> Result<(), String> {
    let Place { folder, name, .. } = pane_place(path, only_there, LocalAccess::Remove)?;
    let delete = || {
        if !is_folder && folder.look(&name)?.kind == inside::Kind::Folder {
            return Err(std::io::Error::other("it is a folder by now"));
        }
        inside::delete_all(&folder, &name)
    };
    delete().map_err(|e| format!("{path}: {e}"))
}

/// The local pane's Rename and Move, with the folders on the way to the new place.
pub(crate) fn rename(from: &str, to: &str) -> Result<(), String> {
    // Moving something away is removing it from where it was.
    let from = pane_place(from, only_there, LocalAccess::Remove)?;
    let to = pane_place(to, inside::reach_new, LocalAccess::Write)?;
    let (was, will) = (from.path(), to.path());
    let moved = to.made(0o777).and_then(|(folder, name)| from.folder.move_to(&from.name, &folder, &name));
    moved.map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!("{} is there already", will.display()),
        _ => format!("{} to {}: {e}", was.display(), will.display()),
    })
}

fn only_there(dir: &Path) -> std::io::Result<(Folder, Vec<OsString>)> {
    Ok((inside::reach(dir)?, Vec::new()))
}

/// `path` as the pane has it: real, as it was listed.
fn pane_place(path: &str, open: impl Fn(&Path) -> std::io::Result<(Folder, Vec<OsString>)>, access: LocalAccess) -> Result<Place, String> {
    pane_place_for(Path::new(path), open, access, &Rules::for_access(access))
}

fn pane_place_for(
    path: &Path,
    open: impl Fn(&Path) -> std::io::Result<(Folder, Vec<OsString>)>,
    access: LocalAccess,
    rules: &Rules,
) -> Result<Place, String> {
    check_form(path, rules.os)?;
    if path.components().any(|step| step == Component::ParentDir) {
        return Err(format!("{}: \"..\" is not taken here; \"Move to…\" is for another folder", path.display()));
    }
    Place::of(path, open, access, rules)
}

/// Whether what a server names may be made at `names`, going down from the real
/// folder `dir` the user picked: the rules of a download (`download_target`).
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn may_land(dir: &Path, names: &[String], rules: &Rules) -> bool {
    target_below(dir, &names.iter().map(String::as_str).collect::<Vec<_>>(), rules).is_ok()
}

/// Whether anything at all may be saved in `folder` ("Save to…"); then `may_land`.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn may_save_in(folder: &Folder, rules: &Rules) -> Result<(), String> {
    target_below(folder.path(), &["solanum-save-check"], rules).map(drop)
}

/// The path of `names` below the real folder `dir`, if a server may name it. As a text:
/// what `dir` leads to by now is not where things are made, which is in the folder that
/// is open. A link or another spelling on the way there is for `Folder::make_way`. But
/// the disk is asked what has the last name (`check_own`): a server's `GITCON~1` can be
/// the `.gitconfig` that is there.
fn target_below(dir: &Path, names: &[&str], rules: &Rules) -> Result<PathBuf, String> {
    let target = names.iter().fold(dir.to_path_buf(), |path, name| path.join(name));
    if hidden_at_home(dir, names.iter().copied(), rules) {
        return Err(format!("{}: a dot name directly in your home folder is a configuration file", target.display()));
    }
    check_form(&target, rules.os)?;
    check_own(&target, LocalAccess::Write, rules)?;
    Ok(target)
}

/// Why a file does not go where it was to go.
#[derive(Debug)]
pub(crate) enum NoPlace {
    /// It may not: the write policy, or a link or something else than a folder on
    /// the way. Others may still go.
    Refused(String),
    /// The disk says no.
    Failed(String),
}

impl NoPlace {
    pub(crate) fn why(self) -> String {
        match self {
            Self::Refused(why) | Self::Failed(why) => why,
        }
    }
}

/// Where the file `rel` goes below `top`, whose real path is `real`, for a mirror's or
/// a folder's download (F-008): its folder, open, and its name there. The file must
/// pass a download's rules first (no auto-start folders, `~/.ssh`, ...; checked before
/// any folder is made); every folder on the way must be a real folder, never a link
/// (nothing may land outside `top` through one), and be the one named, not another
/// spelling of one (`Folder::make_way`); missing ones are made one at a time. The names
/// coming from a server were already checked (`is_safe_dir_entry_name`).
pub(crate) fn place_below(top: &Folder, real: &Path, rel: &str, rules: &Rules) -> Result<(Folder, OsString), NoPlace> {
    let names: Vec<&str> = rel.split('/').collect();
    if names.iter().any(|n| n.is_empty() || *n == "." || *n == "..") {
        return Err(NoPlace::Refused(format!("not a plain relative path: {:?}", rel)));
    }
    let (leaf, folders) = names.split_last().expect("a split gives one name at least");
    let target = target_below(real, &names, rules).map_err(NoPlace::Refused)?;
    match top.make_way(folders) {
        Ok(folder) => {
            check_stored(&folder, leaf, rules).map_err(NoPlace::Refused)?;
            Ok((folder, OsString::from(leaf)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => Err(NoPlace::Refused(format!("{}: {e}", target.display()))),
        Err(e) => Err(NoPlace::Failed(format!("{}: {e}", target.display()))),
    }
}

/// Create the session log at `path` ("Always save terminal output to file"):
/// always a new file, owner-only (0600 on Unix), never an existing one. The
/// folder comes from the frontend's settings, so a compromised webview could
/// point it anywhere: the name must end in `.log` and be a plain local name,
/// and the file must pass the write policy. Folders created on the way are
/// owner-only (0700) too. If the name is taken, `-2`, `-3`, ... is appended
/// before `.log`.
pub(crate) fn create_session_log(path: &Path) -> Result<std::fs::File, String> {
    create_session_log_for(path, &Rules::here())
}

fn create_session_log_for(path: &Path, rules: &Rules) -> Result<std::fs::File, String> {
    let name = path.file_name().and_then(OsStr::to_str).unwrap_or("");
    let stem = name.strip_suffix(".log").filter(|s| !s.is_empty())
        .ok_or_else(|| format!("a session log name must end in .log: {:?}", name))?;
    if let Some(why) = local_name_problem(name, rules.os) {
        return Err(format!("unusable session log name {:?}: {}", name, why));
    }
    check_form(path, rules.os)?;
    let place = Place::of(path, inside::find_new, LocalAccess::Write, rules)?;
    let shown = place.path();
    let (folder, _) = place.made(0o700).map_err(|e| format!("{}: {}", shown.display(), e))?;
    for n in 1..=99 {
        let candidate = if n == 1 { name.to_string() } else { format!("{}-{}.log", stem, n) };
        match folder.create(OsStr::new(&candidate), 0o600) {
            Ok(file) => return Ok(file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {}", folder.path().join(candidate).display(), e)),
        }
    }
    Err(format!("too many session logs named {:?} already", name))
}

/// Why the folder at `real` (its real path: `inside::Root::real`) cannot be the
/// local folder of a folder mirror, or `None`. Judged by that path alone: looked
/// up again, it could lead elsewhere by now. A mirror reads every file in that
/// folder and writes downloads into it, so a new file directly inside it must pass the
/// write policy (no system folders, `~/.ssh`, auto-start folders, ...), and it
/// may be neither the filesystem root nor the home folder nor a folder that
/// holds the home folder (the mirror would upload every key and token in it).
/// The folder itself is never replaced, so one that only holds protected
/// entries (`~/.config`) is accepted: each file written later is checked on
/// its own (F-008).
pub(crate) fn mirror_root_problem(real: &Path) -> Option<String> {
    mirror_root_problem_for(real, &Rules::here())
}

fn mirror_root_problem_for(real: &Path, rules: &Rules) -> Option<String> {
    let shown = crate::open_guard::shown_path(real);
    if real.parent().is_none() {
        return Some(format!("Refusing to mirror the filesystem root: {shown}"));
    }
    if rules.home.as_ref().is_some_and(|home| is_at_or_under(&normalized(home), &normalized(real))) {
        return Some(format!("Refusing to mirror your home folder or a folder that contains it: {shown}"));
    }
    check_policy(&real.join("solanum-mirror-check"), LocalAccess::Write, rules)
        .err()
        .map(|why| format!("The mirror cannot write into this folder. {}", why))
}

/// Why `path` may not be an RDP session's shared folder, if it may not (a
/// phrase: the caller names the folder). The folder mirror's rule (an
/// existing folder, not the filesystem root, the home folder or a folder
/// holding it, nothing inside it the write policy refuses), and one more: it
/// may not hold anything the policy protects either (`~/.config`; `Documents`
/// and `AppData` on Windows), by name and where those entries really are
/// (`protected_names`, `where_they_are`: a linked `~/.ssh`, OneDrive's Documents).
/// The mirror checks every file it writes, so it may take such a folder
/// (F-008); IronRDP's backend writes whatever the server asks inside the
/// share, so with writing allowed a server could plant what runs at the next
/// login (D-002). Read-only, such a folder would give credentials away.
// RDP's shared folder only: a phone's sessions have none.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn share_root_problem(path: &Path) -> Option<String> {
    let (os, home) = (LocalOs::current(), home_for_policy());
    let protected = where_they_are(protected_here(os, home.as_deref()));
    share_root_problem_for(path, os, home.as_deref(), &protected)
}

/// `protected_names`, with the folders this system names.
fn protected_here(os: LocalOs, home: Option<&Path>) -> Vec<PathBuf> {
    let base = directories::BaseDirs::new();
    let documents = directories::UserDirs::new().and_then(|u| u.document_dir().map(Path::to_path_buf));
    protected_names(
        os,
        home,
        base.as_ref().map(|b| b.config_dir()),
        base.as_ref().map(|b| b.data_dir()),
        base.as_ref().map(|b| b.data_local_dir()),
        documents.as_deref(),
    )
}

/// The entries the write policy protects, by the folders this system names
/// (D-002, review): the home folder's (`HOME_SENSITIVE`, and on Windows
/// `HOME_SENSITIVE_WINDOWS`), the same entries under the configuration and data
/// folders (`XDG_CONFIG_HOME` elsewhere), and on Windows the PowerShell profiles
/// in the real Documents (OneDrive's, a redirected one, one under another name)
/// and the start-up and PATH folders in the real AppData.
pub(crate) fn protected_names(
    os: LocalOs,
    home: Option<&Path>,
    config: Option<&Path>,
    data: Option<&Path>,
    local: Option<&Path>,
    documents: Option<&Path>,
) -> Vec<PathBuf> {
    let join = |base: &Path, rel: &str| rel.split('/').fold(base.to_path_buf(), |p, c| p.join(c));
    let windows: &[&str] = if os == LocalOs::Windows { HOME_SENSITIVE_WINDOWS } else { &[] };
    let mut wanted = Vec::new();
    if let Some(home) = home {
        wanted.extend(HOME_SENSITIVE.iter().chain(windows).map(|rel| join(home, rel)));
    }
    for rel in HOME_SENSITIVE {
        if let (Some(config), Some(rest)) = (config, rel.strip_prefix(".config/")) {
            wanted.push(join(config, rest));
        }
        if let (Some(data), Some(rest)) = (data, rel.strip_prefix(".local/share/")) {
            wanted.push(join(data, rest));
        }
    }
    if os == LocalOs::Windows {
        if let Some(documents) = documents {
            wanted.extend(["PowerShell", "WindowsPowerShell"].map(|d| documents.join(d)));
        }
        if let Some(data) = data {
            wanted.push(join(data, "Microsoft/Windows"));
        }
        if let Some(local) = local {
            wanted.extend(["Microsoft/Windows", "Microsoft/WindowsApps"].map(|d| join(local, d)));
        }
    }
    wanted
}

/// Where each of them really is, through any link (dotfiles kept in another folder).
/// A missing one counts too, from its nearest existing folder, and so does the place a
/// link leads to where nothing is yet: a server could make it. One the system says
/// nothing about counts by its name.
pub(crate) fn where_they_are(protected: Vec<PathBuf>) -> Vec<PathBuf> {
    let place = |path: &Path| {
        let mut path = path.to_path_buf();
        // As many links as Linux follows.
        for _ in 0..40 {
            if let Ok(real) = resolve_with_new_tail(&path) {
                return Some(real);
            }
            let link = path.ancestors().find(|there| there.symlink_metadata().is_ok())?;
            let (leads_to, below) = (link.parent()?.join(link.read_link().ok()?), path.strip_prefix(link).ok()?);
            // Name by name: to join nothing would add a separator, which follows a link.
            path = below.iter().fold(leads_to, |path, name| path.join(name));
        }
        None
    };
    protected.into_iter().map(|path| place(&path).unwrap_or(path)).collect()
}

// RDP's shared folder only: a phone's sessions have none.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) fn share_root_problem_for(path: &Path, os: LocalOs, home: Option<&Path>, protected: &[PathBuf]) -> Option<String> {
    if !path.is_absolute() {
        return Some("it is not a full path".into());
    }
    let real = match really(path) {
        Ok((real, true)) => real,
        Ok((_, false)) => return Some("it is not a folder".into()),
        Err(e) => return Some(format!("it cannot be used here ({e})")),
    };
    if real.parent().is_none() {
        return Some("it is the filesystem root".into());
    }
    let norm = normalized(&real);
    if home.is_some_and(|h| is_at_or_under(&normalized(h), &norm)) {
        return Some("it is your home folder or a folder that holds it".into());
    }
    let inside = "it is, or is inside, a system, start-up or key folder (such as ~/.ssh)";
    let holds = "it holds start-up folders, SSH keys or the like (such as ~/.config, or Documents and AppData on Windows): share a folder inside it instead";
    let rules = Rules { os, home: home.map(Path::to_path_buf), protected: Vec::new() };
    if check_policy(&real.join("solanum-share-check"), LocalAccess::Write, &rules).is_err() {
        return Some(inside.into());
    }
    if check_policy(&real, LocalAccess::Write, &rules).is_err() {
        return Some(holds.into());
    }
    // The same entries where they really are (links, moved folders).
    for p in protected {
        let at = normalized(p);
        if is_at_or_under(&norm, &at) {
            return Some(inside.into());
        }
        if is_at_or_under(&at, &norm) {
            return Some(holds.into());
        }
    }
    None
}


/// What a webview-supplied local path is about to be used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalAccess {
    /// Listing, reading an upload source, opening or revealing. Must exist.
    Read,
    /// Creating or replacing: download targets, new folders, rename targets,
    /// session logs. Missing folders on the way are allowed (checked before
    /// anything is created).
    Write,
    /// Deleting, or moving away (a rename source). Must exist. The last component
    /// is never followed: a symlink is removed or moved itself.
    Remove,
}

/// What the policy goes by on this computer. Made once for a command or a whole
/// transfer: it looks at each protected place.
#[derive(Debug)]
pub(crate) struct Rules {
    os: LocalOs,
    home: Option<PathBuf>,
    /// Where the entries protected in the home folder really are (`protected_names`),
    /// normalized: linked dotfiles, a Documents folder on another drive.
    protected: Vec<String>,
}

impl Rules {
    pub(crate) fn here() -> Self {
        let (os, home) = (LocalOs::current(), home_for_policy());
        let protected = protected_here(os, home.as_deref());
        Self::with(os, home, protected)
    }

    /// `here`, but for reading, which goes by the path alone: nothing to look up.
    fn for_access(access: LocalAccess) -> Self {
        match access {
            LocalAccess::Read => Self { os: LocalOs::current(), home: None, protected: Vec::new() },
            LocalAccess::Write | LocalAccess::Remove => Self::here(),
        }
    }

    /// `protected`: the entries by name (`protected_names`).
    fn with(os: LocalOs, home: Option<PathBuf>, protected: Vec<PathBuf>) -> Self {
        // On Windows what is not in the home folder is taken as the system names it, and
        // as what its drive letter stands for: it may be on a file server that is away,
        // and each look would wait for that.
        let in_home = |path: &Path| home.as_deref().is_some_and(|home| is_at_or_under(&normalized(path), &normalized(home)));
        let (named, to_find): (Vec<_>, Vec<_>) = protected.into_iter().partition(|path| os == LocalOs::Windows && !in_home(path));
        let named = named.into_iter().flat_map(|path| std::iter::successors(Some(path), |path| inside::behind_its_letter(path)).take(4));
        let protected = named.chain(where_they_are(to_find)).map(|path| normalized(&path)).collect();
        Self { os, home, protected }
    }

    fn is_home(&self, dir: &Path) -> bool {
        self.home.as_ref().is_some_and(|home| normalized(home) == normalized(dir))
    }

    /// Whether `norm` is, is in or holds one of the `protected`. The home folder
    /// and what that is in have a rule of their own (`policy_violation`).
    fn protects(&self, norm: &str, home: Option<&str>) -> bool {
        let holds_home = home.is_some_and(|home| is_at_or_under(home, norm));
        self.protected.iter().any(|at| is_at_or_under(norm, at) || !holds_home && is_at_or_under(at, norm))
    }
}

/// What a path the window sends for reading leads to, for programs and calls that take
/// a path. Refused: a relative one, the filesystem root, device and kernel files. What
/// changes something goes through a [`Place`].
pub(crate) fn guard_local_path(path: impl AsRef<Path>) -> Result<PathBuf, String> {
    let path = path.as_ref();
    check_form(path, LocalOs::current())?;
    check_way(path)?;
    let real = path.canonicalize().map_err(|e| format!("Invalid path: {}", e))?;
    check_policy(&real, LocalAccess::Read, &Rules::for_access(LocalAccess::Read))?;
    Ok(real)
}

/// Where what is at `path` really is, links followed, and whether that is a folder.
/// Every path the policy compares is this answer of the system's or an open folder's,
/// which is the same one (`inside::real_path`): on a Mac `canonicalize` can have another
/// for a disk of its own, and a place would be protected by a name nobody asks for.
fn really(path: &Path) -> std::io::Result<(PathBuf, bool)> {
    let is_dir = std::fs::metadata(path)?.is_dir();
    let mut why = None;
    if is_dir {
        match inside::real_path(path) {
            Ok(real) => return Ok((real, true)),
            Err(e) => why = Some(e),
        }
    }
    // A file, or a folder that does not open: through the one it is in.
    let real = path.canonicalize().map_err(|e| why.unwrap_or(e))?;
    match (real.parent(), real.file_name()) {
        (Some(dir), Some(name)) => Ok((inside::real_path(dir)?.join(name), is_dir)),
        _ => Ok((real, is_dir)),
    }
}

/// Where a path the user typed, picked or dropped really is, links followed, and
/// whether a folder is there. Links are followed here alone: every command that
/// acts takes its path literally (`inside::reach`). Of a path that is not there yet,
/// its folder's real path and the rest as it was given. The top of a disk is
/// answered too: things are moved there, and what acts on it refuses the disk itself.
pub(crate) fn resolve(path: &Path) -> Result<(PathBuf, bool), String> {
    // `E:` alone is the folder a program is in on that drive; a user means its top.
    let top;
    let path = match path.components().next() {
        Some(Component::Prefix(drive)) if path.as_os_str() == drive.as_os_str() => {
            top = path.join(std::path::MAIN_SEPARATOR_STR);
            top.as_path()
        }
        _ => path,
    };
    check_form(path, LocalOs::current())?;
    check_way(path)?;
    let real = || match really(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (folder, missing) = inside::find_new(path)?;
            Ok((missing.iter().fold(folder.path().to_path_buf(), |dir, name| dir.join(name)), false))
        }
        there => there,
    };
    real().map_err(|e| format!("Invalid path: {}: {}", path.display(), e))
}

/// Refused: a path that goes through a device or kernel folder, wherever it comes out.
/// A link in `/proc` leads to what a program has open, and where that is says something
/// too, be it in an error (`inside::reach`).
pub(crate) fn check_way(path: &Path) -> Result<(), String> {
    let os = LocalOs::current();
    let steps = path.ancestors().filter(|_| os == LocalOs::Unix).filter_map(|step| step.canonicalize().ok());
    let why = steps.map(|step| normalized(&step)).find_map(|step| policy_violation(&step, LocalAccess::Read, os, None));
    why.map_or(Ok(()), |why| Err(format!("{why}: {}", path.display())))
}

/// The user's home folder, where it really is, for the home-relative rules.
fn home_for_policy() -> Option<PathBuf> {
    let home = directories::UserDirs::new()?.home_dir().to_path_buf();
    Some(really(&home).map_or(home, |(real, _)| real))
}

/// Whether `path` can be one the user means at all.
fn check_form(path: &Path, os: LocalOs) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("Invalid path (not absolute): {}", path.display()));
    }
    // On Windows `name:stream` and `dir::$INDEX_ALLOCATION` name NTFS streams;
    // a file browser never needs them, and they are other names for files.
    if os == LocalOs::Windows
        && path.components().any(|c| matches!(c, Component::Normal(n) if n.to_string_lossy().contains(':')))
    {
        return Err(format!("Invalid path (':' after the drive): {}", path.display()));
    }
    Ok(())
}

/// The policy for `Write` or `Remove` on `own`: its folder's real path, and a name.
fn check_own(own: &Path, access: LocalAccess, rules: &Rules) -> Result<(), String> {
    match std::fs::symlink_metadata(own) {
        Ok(meta) if meta.file_type().is_symlink() && access == LocalAccess::Write => {
            // Writing to a symlink writes to its target: that is what has to pass.
            let (target, _) = really(own)
                .map_err(|_| format!("Refusing to write through a broken symbolic link: {}", own.display()))?;
            check_policy(&target, access, rules)?;
        }
        // An existing name can be another spelling of a protected
        // file (a Windows 8.3 short name like `GITCON~1`, a case
        // variant on macOS): check the name the system stored too.
        Ok(_) => match really(own) {
            Ok((real, _)) if real != own => check_policy(&real, access, rules)?,
            // Reading takes the names as they were listed.
            Err(_) if access != LocalAccess::Read && rules.os == LocalOs::Windows && own.file_name().is_some_and(inside::may_be_short) => {
                return Err(format!("Refusing a short name when Windows does not say what it stands for: {}", own.display()));
            }
            _ => {}
        },
        Err(e) if access == LocalAccess::Remove => return Err(format!("Invalid path: {}", e)),
        Err(_) => {}
    }
    check_policy(own, access, rules)
}

/// A name in an open folder, both checked by the policy: what is done there is done
/// in the folder that was checked, whatever its path leads to by then.
#[derive(Debug)]
pub(crate) struct Place {
    folder: Folder,
    /// Folders between the two that are not there yet.
    missing: Vec<OsString>,
    name: OsString,
}

impl Place {
    /// `path`, whose folder is what `open` gives for it.
    fn of(
        path: &Path,
        open: impl Fn(&Path) -> std::io::Result<(Folder, Vec<OsString>)>,
        access: LocalAccess,
        rules: &Rules,
    ) -> Result<Self, String> {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(format!("Refusing to operate on filesystem root: {}", path.display()));
        };
        check_way(dir)?;
        let (folder, missing) = open(dir).map_err(|e| inside::about(dir, &e))?;
        let place = Self { folder, missing, name: name.to_os_string() };
        check_own(&place.path(), access, rules)?;
        Ok(place)
    }

    /// For the policy, and for messages.
    pub(crate) fn path(&self) -> PathBuf {
        let dir = self.missing.iter().fold(self.folder.path().to_path_buf(), |dir, name| dir.join(name));
        dir.join(&self.name)
    }

    pub(crate) fn is_taken(&self) -> bool {
        self.missing.is_empty() && self.folder.look(&self.name).is_ok()
    }

    /// An error if a folder has the name under another spelling, which a download does
    /// not come into: to say so before anything is asked.
    pub(crate) fn check_spelling(&self) -> Result<(), String> {
        // Nothing there, or no folder: that is for whoever makes it.
        let Some(there) = self.folder.enter(&self.name).ok().filter(|_| self.missing.is_empty()) else { return Ok(()) };
        there.is_the_one_named(&self.folder, &[&self.name.to_string_lossy()]).map_err(|e| inside::about(&self.path(), &e))
    }

    /// The folder, made as far as it was missing, and the name in it.
    pub(crate) fn made(self, mode: u32) -> std::io::Result<(Folder, OsString)> {
        let folder = self.missing.iter().try_fold(self.folder, |at, name| at.make(name, mode))?;
        Ok((folder, self.name))
    }
}

/// Where the longest existing ancestor of `path` really is, and the missing rest. That
/// may only hold plain names, and a broken symlink on the way is refused.
fn resolve_with_new_tail(path: &Path) -> Result<PathBuf, String> {
    let mut existing = path;
    let mut tail: Vec<&OsStr> = Vec::new();
    loop {
        match std::fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(Component::Normal(name)) = existing.components().next_back() else {
                    return Err(format!("Invalid path: {}", path.display()));
                };
                tail.push(name);
                existing = existing.parent().ok_or_else(|| format!("Invalid path: {}", path.display()))?;
            }
            Err(e) => return Err(format!("Invalid path: {}", e)),
        }
    }
    let (mut out, _) = really(existing).map_err(|e| format!("Invalid path: {}", e))?;
    for name in tail.iter().rev() {
        out.push(name);
    }
    Ok(out)
}

fn check_policy(path: &Path, access: LocalAccess, rules: &Rules) -> Result<(), String> {
    if path.parent().is_none() {
        return Err(format!("Refusing to operate on filesystem root: {}", path.display()));
    }
    let (norm, home) = (normalized(path), rules.home.as_deref().map(normalized));
    let why = policy_violation(&norm, access, rules.os, home.as_deref()).or_else(|| {
        let protected = access != LocalAccess::Read && rules.protects(&norm, home.as_deref());
        protected.then(|| "Refusing to change a place that is linked or moved here from your home folder and holds SSH keys, start-up files or similar".into())
    });
    why.map_or(Ok(()), |why| Err(format!("{}: {}", why, path.display())))
}

fn normalized(path: &Path) -> String {
    normalize_for_policy(&path.components().collect::<PathBuf>().to_string_lossy())
}

/// The form the lists below use: `/`-separated, without Windows' verbatim (`\\?\`,
/// `\\?\UNC\`) or device (`\\.\`) prefixes, without steps that say nothing (`.`, a
/// second separator, one at the end), and with what disks that ignore case take for
/// the same letters, or programs for the same name: `ß` is `ss` on a Mac's, an `é` is
/// one character or two, HFS+ and Linux folders that ignore case pass over characters
/// that show nothing, and Windows' programs over a dot or a space at the end.
fn normalize_for_policy(path: &str) -> String {
    let mut norm = String::with_capacity(path.len());
    for c in path.chars().flat_map(char::to_lowercase) {
        match c {
            '\\' => norm.push('/'),
            'ſ' => norm.push('s'),
            'ß' => norm.push_str("ss"),
            'ﬀ' => norm.push_str("ff"),
            'ﬁ' => norm.push_str("fi"),
            'ﬂ' => norm.push_str("fl"),
            'ﬃ' => norm.push_str("ffi"),
            'ﬄ' => norm.push_str("ffl"),
            'ﬅ' | 'ﬆ' => norm.push_str("st"),
            c if shows_nothing(c) => {}
            c => norm.push(c),
        }
    }
    if !norm.is_ascii() {
        norm = icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(&norm).into_owned();
    }
    // canonicalize() on Windows returns verbatim paths (`\\?\C:\Windows`), which
    // would never match `c:/windows`.
    if let Some(rest) = norm.strip_prefix("//?/unc/") {
        norm = format!("//{}", rest);
    } else if let Some(rest) = norm.strip_prefix("//?/") {
        norm = rest.to_string();
    } else if let Some(rest) = norm.strip_prefix("//./") {
        norm = rest.to_string();
    }
    // Two at the start are a file server's name on Windows.
    let start = if norm.starts_with("//") { "//" } else if norm.starts_with('/') { "/" } else { "" };
    let name = |step| Some(str::trim_end_matches(step, ['.', ' '])).filter(|name| !name.is_empty()).unwrap_or(step);
    let steps: Vec<&str> = norm.split('/').filter(|step| !matches!(*step, "" | ".")).map(name).collect();
    format!("{start}{}", steps.join("/"))
}

/// Unicode's `Default_Ignorable_Code_Point`: all that Linux passes over in a folder that
/// ignores case, and more than HFS+ does.
fn shows_nothing(c: char) -> bool {
    matches!(c, '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}'
        | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFF8}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

/// System folders nothing in the file browser should change. Linux, plus where
/// macOS resolves its `/etc`, `/var` and `/tmp` symlinks (`/private/...`, which a
/// canonical path always shows) and its own system folders. `/var/run` resolves
/// to `/run` on current Linux systems.
const SYSTEM_UNIX: &[&str] = &[
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot",
    "/sys", "/proc", "/dev", "/var/log", "/var/run", "/run", "/root",
    "/system", "/library", "/applications", "/var/root", "/var/db",
    "/private/etc", "/private/var/log", "/private/var/run", "/private/var/root", "/private/var/db",
];
/// Inside `SYSTEM_UNIX` but ordinary user storage: udisks mounts removable
/// drives under `/run/media`; `/run/user/<uid>` is the user's own runtime folder
/// (GVFS shares, MTP phones, the document portal), except its `systemd` folder
/// (see [`is_user_runtime_systemd`]).
const SYSTEM_UNIX_EXCEPTIONS: &[&str] = &["/run/media", "/run/user"];
const SYSTEM_WINDOWS: &[&str] = &[
    "c:/windows", "c:/program files", "c:/program files (x86)",
    "c:/programdata", "c:/system volume information", "c:/$recycle.bin",
];
/// Device and kernel trees: not files anyone uploads or browses (reading
/// `/dev/zero` never ends, a FIFO blocks).
const READ_REFUSED_UNIX: &[&str] = &["/proc", "/sys", "/dev"];

/// Windows auto-run and login locations, matched as whole path components
/// anywhere in the path because they sit inside per-user profiles (or a
/// redirected, e.g. OneDrive, Documents folder) that no fixed prefix catches.
/// They never match on other systems' paths except in a folder copied from
/// Windows, which is refused too. (macOS and Linux equivalents are in the
/// home and system lists.)
const AUTORUN_MARKERS: &[&str] = &[
    "start menu/programs/startup",           // Windows Startup (per-user and all-users)
    "appdata/roaming/microsoft/windows",     // Windows autorun / machine-managed
    "appdata/local/microsoft/windows",
    "appdata/local/microsoft/windowsapps",   // on PATH
    "documents/powershell",                  // PowerShell 7 profile
    "documents/windowspowershell",           // Windows PowerShell 5 profile
];

/// True when `marker` (components separated by `/`) appears in `norm` as whole components.
fn has_components(norm: &str, marker: &str) -> bool {
    format!("{}/", norm).contains(&format!("/{}/", marker))
}

/// `/run/user/<uid>/systemd`: the user's service manager loads units from there.
fn is_user_runtime_systemd(norm: &str) -> bool {
    let mut parts = norm.trim_start_matches('/').split('/');
    parts.next() == Some("run") && parts.next() == Some("user") && parts.next().is_some()
        && parts.next() == Some("systemd")
}

/// Files and folders in the home folder that run code or hold credentials:
/// SSH keys and `authorized_keys`/`config`, GnuPG, shell start-up files, git's
/// config (`core.fsmonitor`, `core.pager` run commands), and the user-level
/// service, environment, autostart and application-launcher folders.
const HOME_SENSITIVE: &[&str] = &[
    ".ssh", ".gnupg",
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
    ".bash_aliases", ".bashrc.d",
    ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout",
    ".kshrc", ".mkshrc", ".cshrc", ".tcshrc", ".login", ".logout",
    ".xprofile", ".xinitrc", ".xsession", ".xsessionrc", ".pam_environment",
    ".gitconfig", ".config/git",
    ".config/fish", ".config/powershell",
    ".config/systemd", ".config/environment.d", ".config/autostart", ".config/autostart-scripts",
    ".config/plasma-workspace",
    ".local/share/systemd", ".local/share/applications",
    "library/launchagents",
];
/// The same for Windows profiles: the PowerShell profiles and the folders that
/// run at login or sit on PATH. Listed here as well as in the markers so that
/// their parents (`Documents`, `AppData`) cannot be moved away and replaced.
const HOME_SENSITIVE_WINDOWS: &[&str] = &[
    "documents/powershell", "documents/windowspowershell",
    "appdata/roaming/microsoft/windows", "appdata/local/microsoft/windows",
    "appdata/local/microsoft/windowsapps",
];

fn is_at_or_under(path: &str, prefix: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && path[prefix.len()..].starts_with('/'))
        || (prefix == "/" && path.starts_with('/'))
}

/// Why `norm` (see [`normalize_for_policy`]) may not be used for `access`, or `None`.
/// `home` is the normalised home folder, if known.
fn policy_violation(norm: &str, access: LocalAccess, os: LocalOs, home: Option<&str>) -> Option<String> {
    if access == LocalAccess::Read {
        if os == LocalOs::Unix && READ_REFUSED_UNIX.iter().any(|p| is_at_or_under(norm, p)) {
            return Some("Refusing to read device or kernel files".into());
        }
        return None;
    }

    let system: &[&str] = match os {
        LocalOs::Unix => SYSTEM_UNIX,
        LocalOs::Windows => SYSTEM_WINDOWS,
    };
    let excepted = os == LocalOs::Unix
        && SYSTEM_UNIX_EXCEPTIONS.iter().any(|p| is_at_or_under(norm, p))
        && !is_user_runtime_systemd(norm);
    if !excepted && system.iter().any(|p| is_at_or_under(norm, p)) {
        return Some("Refusing operation on system path".into());
    }
    if AUTORUN_MARKERS.iter().any(|m| has_components(norm, m)) {
        return Some("Refusing operation on auto-run / persistence path".into());
    }
    if let Some(home) = home {
        if access == LocalAccess::Remove && is_at_or_under(home, norm) {
            return Some("Refusing to delete or move your home folder or a folder that contains it".into());
        }
        if let Some(rel) = norm.strip_prefix(home).and_then(|r| r.strip_prefix('/')) {
            let windows: &[&str] = if os == LocalOs::Windows { HOME_SENSITIVE_WINDOWS } else { &[] };
            let sensitive = || HOME_SENSITIVE.iter().chain(windows);
            if sensitive().any(|s| is_at_or_under(rel, s)) {
                return Some("Refusing to change SSH keys, shell start-up files or similar in your home folder".into());
            }
            // Replacing or removing a folder that holds one of them (`~/.config`,
            // `~/.local/share`, `~/Documents` on Windows) would swap it for
            // something else just the same.
            if sensitive().any(|s| is_at_or_under(s, rel)) {
                return Some("Refusing to replace or remove a folder that holds SSH keys, start-up files or similar".into());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;
    use std::fs;

    fn rules(os: LocalOs, home: Option<&Path>) -> Rules {
        Rules { os, home: home.map(Path::to_path_buf), protected: Vec::new() }
    }

    fn scratch_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("solanum-path-test-{:016x}", rand::thread_rng().gen::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        inside::real_path(&dir).unwrap()
    }

    /// What the policy says of `path`, the links on the way followed, as those to a
    /// session log are.
    fn judged(path: &Path, access: LocalAccess, rules: &Rules) -> Result<PathBuf, String> {
        check_form(path, rules.os)?;
        let place = match access {
            LocalAccess::Remove => Place::of(path, only_there, access, rules),
            _ => Place::of(path, inside::find_new, access, rules),
        };
        place.map(|place| place.path())
    }

    /// `base` joined with a `/`-separated relative path, one component at a time
    /// (Windows verbatim paths do not split on `/`).
    fn under(base: &Path, rel: &str) -> PathBuf {
        rel.split('/').fold(base.to_path_buf(), |p, c| p.join(c))
    }

    /// The hostile-name corpus: refused on every OS.
    const BAD_EVERYWHERE: &[&str] = &[
        "", ".", "..", "../x", "a/../../b", "/etc/passwd", "a/b", "with\0nul",
        "line\nbreak", "bell\u{7}", "del\u{7f}", "c1\u{85}",
        "invoice\u{202E}fdp.exe", "isolate\u{2067}x", "mark\u{200F}x", "alm\u{061C}x",
        "zero\u{200B}width", "joiner\u{2060}x", "bom\u{FEFF}x",
        "report\u{2063}.pdf", "soft\u{00AD}hyphen", "line\u{2028}sep", "tag\u{E0041}x", "cgj\u{034F}x",
        "filler\u{3164}x", "anno\u{FFF9}x",
    ];
    /// Refused on Windows only: legal, ordinary names on Linux and macOS.
    const BAD_ON_WINDOWS_ONLY: &[&str] = &[
        "..\\x", "a\\b", "C:x", "x:stream", "C:", "a*b", "a?b", "a\"b", "a<b", "a>b", "a|b",
        "trailing.", "trailing ", "CON", "con", "Con.txt", "NUL", "nul .tar.gz", "PRN", "AUX",
        "COM1", "com9.log", "LPT1", "lpt0", "COM\u{B9}", "LPT\u{B3}.txt", "CONIN$", "conout$",
    ];
    const GOOD_EVERYWHERE: &[&str] = &[
        "file.txt", "notes 2024.md", ".bashrc", "..foo", "release-v0.2.37",
        "Ω_unicode_名前", "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}", // Persian with ZWNJ
        "family\u{1F468}\u{200D}\u{1F469}", "heart\u{2764}\u{FE0F}.txt", "CONSOLE", "COM10", "LPT",
        "NULL.txt", "aux_files",
    ];

    #[test]
    fn hostile_names_are_refused_on_every_os() {
        for os in [LocalOs::Unix, LocalOs::Windows] {
            for bad in BAD_EVERYWHERE {
                assert!(local_name_problem(bad, os).is_some(), "{os:?} should refuse {bad:?}");
            }
        }
        for os in [LocalOs::Unix, LocalOs::Windows] {
            for ok in GOOD_EVERYWHERE {
                assert_eq!(local_name_problem(ok, os), None, "{os:?} should accept {ok:?}");
            }
        }
    }

    #[test]
    fn windows_rules_apply_only_to_windows() {
        for name in BAD_ON_WINDOWS_ONLY {
            assert!(local_name_problem(name, LocalOs::Windows).is_some(), "Windows should refuse {name:?}");
            assert_eq!(local_name_problem(name, LocalOs::Unix), None, "Unix should accept {name:?}");
        }
    }

    #[test]
    fn overlong_names_are_refused() {
        let ascii_255 = "a".repeat(255);
        let ascii_256 = "a".repeat(256);
        let cjk_200 = "名".repeat(200); // 600 bytes, 200 UTF-16 units
        assert_eq!(local_name_problem(&ascii_255, LocalOs::Unix), None);
        assert!(local_name_problem(&ascii_256, LocalOs::Unix).is_some());
        assert!(local_name_problem(&ascii_256, LocalOs::Windows).is_some());
        assert!(local_name_problem(&cjk_200, LocalOs::Unix).is_some(), "Unix limits bytes");
        assert_eq!(local_name_problem(&cjk_200, LocalOs::Windows), None, "Windows limits UTF-16 units");
    }

    #[test]
    fn the_local_name_comes_from_the_last_step_of_a_clean_remote_path() {
        assert_eq!(remote_leaf("/home/u/file.txt").unwrap(), "file.txt");
        assert_eq!(remote_leaf("/home/u/data/").unwrap(), "data");
        assert_eq!(remote_leaf("relative/x").unwrap(), "x");
        // A listed name "x/.." or "../../.bashrc" shows up as steps in the path.
        for bad in ["/home/u/x/..", "/home/u/../../.bashrc", "/home/u/./x", "/", "", "/a/b\0c"] {
            assert!(remote_leaf(bad).is_err(), "should refuse {bad:?}");
        }
    }

    #[test]
    fn a_download_lands_directly_in_the_chosen_folder_or_nowhere() {
        let dir = scratch_dir();
        let d = dir.to_str().unwrap();
        let path = |dir: &str| download_target_for(dir, "report.pdf", &rules(LocalOs::Unix, None)).unwrap().path();
        assert_eq!(path(d), dir.join("report.pdf"));
        // A trailing separator on the folder is fine.
        let with_sep = format!("{d}{}", std::path::MAIN_SEPARATOR);
        assert_eq!(path(&with_sep), dir.join("report.pdf"));
        for bad in ["../outside.txt", "..", "a/b", "invoice\u{202E}fdp.exe", ""] {
            let err = download_target_for(d, bad, &rules(LocalOs::Unix, None)).unwrap_err();
            assert!(err.contains("UNSAFE_NAME"), "{bad:?}: {err}");
        }
        assert!(download_target_for(d, "CON", &rules(LocalOs::Windows, None)).unwrap_err().contains("UNSAFE_NAME"));
        assert!(download_target_for(d, "C:evil", &rules(LocalOs::Windows, None)).unwrap_err().contains("UNSAFE_NAME"));
        // The folder has to exist and be a folder; relative folders are refused.
        assert!(download_target_for(dir.join("missing").to_str().unwrap(), "x", &rules(LocalOs::Unix, None)).is_err());
        fs::write(dir.join("plain"), b"").unwrap();
        assert!(download_target_for(dir.join("plain").to_str().unwrap(), "x", &rules(LocalOs::Unix, None)).is_err());
        assert!(download_target_for("relative/dir", "x", &rules(LocalOs::Unix, None)).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    /// Links are followed when the folder is listed, not when something is done in it.
    #[cfg(unix)]
    #[test]
    fn a_download_goes_to_the_folder_that_was_shown_and_not_through_a_link() {
        let dir = scratch_dir();
        fs::create_dir(dir.join("real")).unwrap();
        std::os::unix::fs::symlink("real", dir.join("link")).unwrap();
        let link = dir.join("link");
        let refused = download_target_for(link.to_str().unwrap(), "x", &rules(LocalOs::Unix, None)).unwrap_err();
        assert!(refused.contains(dir.join("real").to_str().unwrap()), "it says where the link leads: {refused}");
        let (shown, true) = resolve(&link).unwrap() else { panic!("a folder is there") };
        assert_eq!(download_target_for(shown.to_str().unwrap(), "x", &rules(LocalOs::Unix, None)).unwrap().path(), dir.join("real").join("x"));
        let _ = fs::remove_dir_all(dir);
    }

    /// New folder, Rename, Move and Delete, on what the pane shows.
    #[test]
    fn the_panes_commands_act_on_what_was_shown() {
        let dir = inside::real_path(&scratch_dir()).unwrap();
        let at = |rel: &str| rel.split('/').fold(dir.clone(), |path, name| path.join(name));
        let text = |rel: &str| at(rel).to_str().unwrap().to_string();
        make_folder(&text("new/deeper")).unwrap();
        make_folder(&text("new/deeper")).unwrap();
        fs::write(at("f"), b"mine").unwrap();
        assert!(make_folder(&text("f")).is_err() && make_folder(&text("f/x")).is_err());

        rename(&text("f"), &text("made/on the way/g")).unwrap();
        fs::write(at("f"), b"another").unwrap();
        let refused = rename(&text("f"), &text("made/on the way/g")).unwrap_err();
        assert!(refused.contains("is there already"), "{refused}");
        assert_eq!((fs::read(at("f")).unwrap(), fs::read(at("made/on the way/g")).unwrap()), (b"another".to_vec(), b"mine".to_vec()));

        assert!(delete(&text("made"), false).is_err(), "the user was asked about a file");
        delete(&text("made"), true).unwrap();
        delete(&text("f"), false).unwrap();
        assert!(delete(&text("f"), false).is_err(), "not there");

        // By a link on the way nothing is done; the link itself can go.
        #[cfg(unix)]
        {
            fs::write(at("new/f"), b"kept").unwrap();
            std::os::unix::fs::symlink("new", at("link")).unwrap();
            for refused in [make_folder(&text("link/x")), delete(&text("link/f"), false), rename(&text("link/f"), &text("f")), rename(&text("new/f"), &text("link/g"))] {
                assert!(refused.unwrap_err().contains(&text("new")), "it says where the link leads");
            }
            delete(&text("link"), true).unwrap();
            assert_eq!(fs::read(at("new/f")).unwrap(), b"kept");
        }
        let _ = fs::remove_dir_all(dir);
    }

    /// "Save to…" of files copied on a remote desktop.
    #[test]
    fn what_a_server_names_meets_the_rules_of_a_download() {
        let way = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        let home = home_for_policy().unwrap();
        let rules = Rules::here();
        for refused in [&[".bash_aliases"][..], &[".config", "x"], &[".ssh", "authorized_keys"]] {
            assert!(!may_land(&home, &way(refused), &rules), "{refused:?}");
        }
        assert!(may_land(&home, &way(&["solanum-report.txt"]), &rules));
        let dir = inside::real_path(&scratch_dir()).unwrap();
        assert!(may_land(&dir, &way(&[".hidden", "x"]), &rules), "only the home folder's own dot names start anything");
        #[cfg(target_os = "linux")]
        assert!(!may_land(&home.join(".config"), &way(&["autostart", "x.desktop"]), &rules));
        let _ = fs::remove_dir_all(dir);
    }

    /// The rules look at the text of a path; what is done goes by its steps. Every way to
    /// spell a protected place, by every way in, whether something is there or not
    /// (BACKLOG 45, the review of its last steps: `/home/me/./.ssh` was another place than
    /// `/home/me/.ssh` to the rules, and so was `/home/José/.ssh` with the other `é`).
    #[test]
    fn no_spelling_of_a_protected_place_gets_by() {
        let base = scratch_dir();
        let folders = [".ssh", ".config/autostart", "Library/LaunchAgents", "dotfiles/keys"];
        let files = [".ssh/authorized_keys", ".gitconfig", ".config/autostart/x.desktop", "Library/LaunchAgents/x.plist", "dotfiles/keys/x"];
        let protected = || folders.iter().chain(&files).chain(&[".ssh/new/x"]).copied();
        for there in [true, false] {
            let home = base.join(if there { "Jos\u{e9} is there" } else { "Jos\u{e9} is not" });
            fs::create_dir_all(home.join("plain").join("x")).unwrap();
            if there {
                folders.iter().for_each(|rel| fs::create_dir_all(under(&home, rel)).unwrap());
                files.iter().for_each(|rel| fs::write(under(&home, rel), b"mine").unwrap());
            }
            let rules = Rules::with(LocalOs::current(), Some(home.clone()), vec![under(&home, "dotfiles/keys")]);
            let shown = PathBuf::from(crate::open_guard::shown_path(&home));

            // The home folder by its real path, and by every other the system may take for it.
            let text = shown.to_str().unwrap();
            let mut homes = vec![shown.clone(), home.clone(), PathBuf::from(text.to_uppercase()), PathBuf::from(text.replace('\u{e9}', "e\u{301}"))];
            if cfg!(target_os = "macos") {
                homes.push(PathBuf::from(format!("/System/Volumes/Data{text}")));
            }
            #[cfg(windows)]
            homes.push(crate::inside::tests::short(&shown));
            // A name, and what some disks, or Windows' programs, read as it.
            let names: [fn(&str) -> String; 7] = [
                str::to_string,
                str::to_uppercase,
                |name| name.replacen('s', "\u{17f}", 1),
                |name| format!("{name}\u{fe0f}"),
                |name| format!("{}\u{200c}{}", &name[..1], &name[1..]),
                |name| format!("{name}."),
                |name| format!("{name} "),
            ];
            let sep = std::path::MAIN_SEPARATOR_STR;
            let between = [sep.to_string(), format!("{sep}.{sep}"), format!("{sep}{sep}"), format!("{sep}{sep}.{sep}.{sep}")];

            // Whether it goes, by each way in.
            let ways = |home: &Path, between: &str, names: &[String]| {
                let spelled = |names: &[String]| {
                    let steps = home.components().filter(|step| !matches!(step, Component::Prefix(_) | Component::RootDir));
                    let top: PathBuf = home.components().take_while(|step| matches!(step, Component::Prefix(_) | Component::RootDir)).collect();
                    let steps = steps.map(|step| step.as_os_str().to_str().unwrap()).chain(names.iter().map(String::as_str));
                    PathBuf::from(format!("{}{}", top.display(), steps.collect::<Vec<_>>().join(between)))
                };
                let (path, dir) = (spelled(names), spelled(&names[..names.len() - 1]));
                let (leaf, real) = (names.last().unwrap(), inside::reach(home).ok());
                let place = |open: fn(&Path) -> _, access| pane_place_for(&path, open, access, &rules).map(|place| place.path());
                let mut ways = vec![
                    ("New folder, Rename and Move to", place(inside::reach_new, LocalAccess::Write)),
                    ("Delete, Rename and Move from", place(only_there, LocalAccess::Remove)),
                    ("a session log", create_session_log_for(&path.join("x.log"), &rules).map(|_| path.clone())),
                    ("a download", download_target_for(dir.to_str().unwrap(), leaf, &rules).map(|place| place.path())),
                ];
                // What a server names, below the folder that is open.
                if let Some(home) = real {
                    ways.push(("Save to…", may_land(home.path(), names, &rules).then(|| path.clone()).ok_or_else(String::new)));
                    let below = place_below(&home, home.path(), &names.join("/"), &rules);
                    ways.push(("a folder's download, a mirror", below.map(|_| path.clone()).map_err(|e| format!("{e:?}"))));
                }
                ways
            };
            let on_the_way = homes.iter().flat_map(|home| between.iter().map(move |between| (home, between, names[0])));
            for (home, between, spell) in on_the_way.chain(names.map(|spell| (&shown, &between[0], spell))) {
                for rel in protected() {
                    let names: Vec<_> = rel.split('/').map(spell).collect();
                    for (way, went) in ways(home, between, &names) {
                        assert!(went.is_err(), "{way}: {names:?} in {home:?} by {between:?}, there: {there}: {went:?}");
                    }
                }
            }
            // It is the place that is refused: another one goes by the same ways, and is
            // named without the steps that say nothing. (After `\\?\` those are names.)
            for (home, between) in between.iter().map(|between| (&shown, between)).chain([(&home, &between[0])]) {
                for (way, went) in ways(home, between, &["plain".to_string(), "x".to_string()]) {
                    let path = went.unwrap_or_else(|why| panic!("{way}, by {between:?}: {why}"));
                    let as_it_is = way == "Delete, Rename and Move from" || way.starts_with("New folder") || way == "a download";
                    assert!(!as_it_is || crate::open_guard::shown_path(&path) == [text, "plain", "x"].join(sep), "{way}, as a text: {path:?}");
                }
            }
            // A folder as a whole: a mirror's, a shared one, and one to save files in.
            let as_a_whole = |rel: &str| {
                let real = under(&home, rel);
                let shared = share_root_problem_for(&real, LocalOs::current(), Some(&home), &[under(&home, "dotfiles/keys")]);
                let saved = inside::reach(&real).map_err(|e| e.to_string()).and_then(|folder| may_save_in(&folder, &rules));
                [mirror_root_problem_for(&real, &rules).is_none(), shared.is_none(), saved.is_ok()]
            };
            assert_eq!(as_a_whole("plain"), [true; 3]);
            for rel in folders {
                assert_eq!(as_a_whole(rel), [false; 3], "{rel}, there: {there}");
            }
            assert!(mirror_root_problem_for(&home, &rules).is_some());
        }
        let _ = fs::remove_dir_all(base);
    }

    /// The paths the rules hold are the system's own, as an open folder's is: by another
    /// spelling (macOS has two for a folder of another disk) they would protect nothing.
    #[test]
    fn what_the_rules_hold_is_where_a_folder_says_it_is() {
        let home = home_for_policy().unwrap();
        assert_eq!(inside::reach(&home).unwrap().path(), home);
        let home = scratch_dir();
        for dir in [".ssh", "elsewhere", ".config"] {
            fs::create_dir(home.join(dir)).unwrap();
        }
        inside::tests::link_folder(&home.join("elsewhere"), &home.join(".bashrc.d"));
        let mut met = Vec::new();
        for at in where_they_are(protected_names(LocalOs::current(), Some(&home), None, None, None, None)) {
            let dir = at.ancestors().find(|dir| dir.is_dir()).unwrap();
            assert_eq!(inside::reach(dir).unwrap().path(), dir, "{at:?}");
            met.push(dir.to_path_buf());
        }
        for dir in [".ssh", "elsewhere", ".config"] {
            assert!(met.contains(&home.join(dir)), "{dir}");
        }
        let _ = fs::remove_dir_all(home);
    }

    /// `GITCON~1` where Windows does not say what it stands for (here: nothing).
    #[cfg(unix)]
    #[test]
    fn a_short_name_nobody_explains_is_refused() {
        let dir = scratch_dir();
        for name in ["GITCON~1", "a long name~1"] {
            std::os::unix::fs::symlink("nothing", dir.join(name)).unwrap();
        }
        let judged = |name: &str, os| judged(&dir.join(name), LocalAccess::Remove, &rules(os, None));
        assert!(judged("GITCON~1", LocalOs::Windows).unwrap_err().contains("short name"));
        assert!(judged("a long name~1", LocalOs::Windows).is_ok() && judged("GITCON~1", LocalOs::Unix).is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    /// Dotfiles kept in another folder and linked from the home folder, and a Documents
    /// folder that Windows has elsewhere under another name.
    #[test]
    fn protected_places_are_known_where_they_really_are() {
        let base = scratch_dir();
        for dir in ["home", "dotfiles/ssh", "Dokumente"] {
            fs::create_dir_all(under(&base, dir)).unwrap();
        }
        let home = base.join("home");
        let here = |os| Rules::with(os, Some(home.clone()), protected_names(os, Some(&home), None, None, None, Some(&base.join("Dokumente"))));
        let refused = |rules: &Rules, rel: &str| {
            let path = under(&base, rel);
            let (dir, leaf) = (path.parent().unwrap(), path.file_name().unwrap().to_str().unwrap());
            let all = [
                judged(&path, LocalAccess::Write, rules).is_err(),
                download_target_for(dir.to_str().unwrap(), leaf, rules).is_err(),
                !may_land(dir, &[leaf.to_string()], rules),
                place_below(&inside::reach(dir).unwrap(), dir, leaf, rules).is_err(),
            ];
            assert!(all.iter().all(|one| one == &all[0]), "{rel}: {all:?}");
            all[0]
        };
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("dotfiles").join("ssh"), home.join(".ssh")).unwrap();
            let rules = here(LocalOs::Unix);
            assert!(refused(&rules, "dotfiles/ssh/authorized_keys") && refused(&rules, "dotfiles/ssh"));
            assert!(!refused(&rules, "dotfiles/notes") && !refused(&rules, "Dokumente/WindowsPowerShell"));
            assert!(judged(&base.join("dotfiles"), LocalAccess::Remove, &rules).is_err(), "it holds one");
            assert!(judged(&base.join("dotfiles"), LocalAccess::Read, &rules).is_ok());
            // What the home folder is in holds it too, and has its own rule: a folder of the
            // same name may be merged with it, each file judged by itself.
            assert!(judged(&home, LocalAccess::Write, &rules).is_ok());
        }
        let rules = here(LocalOs::Windows);
        assert!(refused(&rules, "Dokumente/WindowsPowerShell") && refused(&rules, "Dokumente"));
        assert!(!refused(&rules, "Dokumente/letter.docx"));
        let _ = fs::remove_dir_all(base);
    }

    /// `~/.bashrc.d` linked to a dotfiles folder that is not there yet: whoever makes it
    /// makes what the shell runs. A link that leads round in circles ends.
    #[cfg(unix)]
    #[test]
    fn a_protected_place_that_is_a_link_to_nothing_is_known_where_it_leads() {
        use std::os::unix::fs::symlink;
        let base = scratch_dir();
        fs::create_dir_all(base.join("home").join("dotfiles")).unwrap();
        fs::create_dir(base.join("elsewhere")).unwrap();
        let home = base.join("home");
        symlink("dotfiles/bashrc.d", home.join(".bashrc.d")).unwrap();
        // By a second link, out of the home folder and by a full path.
        symlink("one", home.join(".ssh")).unwrap();
        symlink(base.join("elsewhere").join("ssh"), home.join("one")).unwrap();
        symlink(".zshenv", home.join(".zshenv")).unwrap();
        let rules = Rules::with(LocalOs::Unix, Some(home.clone()), protected_names(LocalOs::Unix, Some(&home), None, None, None, None));
        for refused in ["home/dotfiles/bashrc.d/x", "home/dotfiles/bashrc.d", "elsewhere/ssh/authorized_keys"] {
            assert!(judged(&under(&base, refused), LocalAccess::Write, &rules).is_err(), "{refused}");
        }
        for fine in ["home/dotfiles/notes", "elsewhere/x"] {
            assert!(judged(&under(&base, fine), LocalAccess::Write, &rules).is_ok(), "{fine}");
        }
        let _ = fs::remove_dir_all(base);
    }

    /// An `é` in one character and in two are the same letter to a Mac, which then goes
    /// by the one that is stored.
    #[test]
    fn a_letter_of_two_forms_hides_no_protected_place() {
        let base = scratch_dir();
        let (one, two) = ("jos\u{e9}", "jose\u{301}");
        assert_eq!(normalize_for_policy(&format!("/Users/{two}/.ssh")), normalize_for_policy(&format!("/Users/{}/.ssh", one.to_uppercase())));
        for (stored, given) in [(one, two), (two, one)] {
            let home = base.join(stored);
            fs::create_dir_all(home.join("dotfiles")).unwrap();
            let elsewhere = home.join("dotfiles").join("ssh");
            let rules = Rules::with(LocalOs::Unix, Some(home.clone()), vec![elsewhere]);
            for rel in [".zshenv", ".ssh/authorized_keys", "Library/LaunchAgents/x.plist", "dotfiles/ssh/authorized_keys"] {
                let path = under(&base.join(given), rel);
                assert!(judged(&path, LocalAccess::Write, &rules).is_err(), "{path:?}");
                #[cfg(target_os = "macos")]
                assert!(pane_place_for(&path, inside::reach_new, LocalAccess::Write, &rules).is_err(), "{path:?}");
            }
            #[cfg(target_os = "macos")]
            {
                assert_eq!(inside::reach(&base.join(given)).unwrap().path(), inside::real_path(&home).unwrap());
                assert!(download_target_for(base.join(given).to_str().unwrap(), ".vimrc", &rules).unwrap_err().contains("Refusing"));
            }
            fs::remove_dir_all(home).unwrap();
        }
        let _ = fs::remove_dir_all(base);
    }

    /// Documents on a drive whose letter stands for another folder or for a file
    /// server's; and one in the home folder that leads out of it, whatever the spelling
    /// Windows gives of it.
    #[cfg(windows)]
    #[test]
    fn documents_behind_a_drive_letter_or_a_junction_are_protected() {
        use crate::inside::tests::{link_folder, unlink_folder};
        let base = scratch_dir();
        let (home, docs) = (base.join("home"), base.join("elsewhere"));
        fs::create_dir(&home).unwrap();
        fs::create_dir(&docs).unwrap();
        let refused = |documents: &Path, dir: &Path| {
            let rules = Rules::with(LocalOs::Windows, Some(home.clone()), protected_names(LocalOs::Windows, None, None, None, None, Some(documents)));
            let real = inside::real_path(dir).unwrap();
            assert!(judged(&real.join("letter.docx"), LocalAccess::Write, &rules).is_ok(), "{real:?}, {rules:?}");
            judged(&real.join("WindowsPowerShell").join("profile.ps1"), LocalAccess::Write, &rules).is_err()
        };
        assert!(!refused(&home, &docs));
        link_folder(&docs, &home.join("Docs"));
        // As the system names it: without the `\\?\` that `home` has.
        assert!(refused(Path::new(&crate::open_guard::shown_path(&home.join("Docs"))), &docs));
        unlink_folder(&home.join("Docs"));
        inside::tests::with_a_letter_for(&docs, |top| assert!(refused(top, top), "{top:?}"));
        let _ = fs::remove_dir_all(base);
    }

    /// `.vimrc` by the short name Windows made for it, over which a download would go.
    #[cfg(windows)]
    #[test]
    fn no_short_name_of_a_dot_file_comes_into_the_home_folder() {
        use std::io::Write;
        let base = scratch_dir();
        let home = base.join("me");
        fs::create_dir_all(home.join(".things of a program")).unwrap();
        fs::write(home.join(".vimrc"), b"mine").unwrap();
        fs::write(home.join("a long name.txt"), b"mine").unwrap();
        let rules = rules(LocalOs::Windows, Some(&home));
        let top = inside::reach(&base).unwrap();
        for (name, fine) in [(".vimrc", false), (".things of a program", false), ("a long name.txt", true)] {
            let short = inside::tests::short(&home.join(name));
            let short = short.file_name().unwrap().to_str().unwrap();
            if short == name {
                writeln!(std::io::stderr(), "\nskipped, no short names here: {name}").unwrap();
                continue;
            }
            assert_eq!(download_target_for(home.to_str().unwrap(), short, &rules).is_ok(), fine, "{short}");
            assert_eq!(place_below(&top, top.path(), &format!("me/{short}"), &rules).is_ok(), fine, "{short}");
        }
        drop(top);
        let _ = fs::remove_dir_all(base);
    }

    /// A server's folder that is called as the home folder is, merged with it.
    #[test]
    fn no_dot_name_comes_into_the_home_folder_from_above() {
        let base = scratch_dir();
        fs::create_dir_all(base.join("me").join("sub")).unwrap();
        let rules = rules(LocalOs::current(), Some(&base.join("me")));
        let top = inside::reach(&inside::real_path(&base).unwrap()).unwrap();
        let names = |rel: &str| rel.split('/').map(String::from).collect::<Vec<_>>();
        for refused in ["me/.vimrc", "me/.cargo/env", "me/\u{200c}.vimrc", "me/.\\x"] {
            assert!(!may_land(top.path(), &names(refused), &rules), "{refused}");
            assert!(matches!(place_below(&top, top.path(), refused, &rules), Err(NoPlace::Refused(_))), "{refused}");
        }
        for fine in ["me/notes", "me/sub/.hidden", ".hidden"] {
            assert!(may_land(top.path(), &names(fine), &rules), "{fine}");
            assert!(place_below(&top, top.path(), fine, &rules).is_ok(), "{fine}");
        }
        assert!(!base.join("me").join(".cargo").exists());
        drop(top);
        let _ = fs::remove_dir_all(base);
    }

    /// What a program has open is its own affair: no command says where a link in /proc
    /// leads, not even in an error.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_command_says_where_a_link_in_proc_leads() {
        let program = std::env::current_exe().unwrap().canonicalize().unwrap();
        let dir = scratch_dir();
        fs::write(dir.join("f"), b"mine").unwrap();
        let file = dir.join("f").to_str().unwrap().to_string();
        for way in ["/proc/self/exe", "/proc/self/exe/x", "/proc/self/exe/x/y", "/usr/../proc/self/exe/x"] {
            let answers = [
                resolve(Path::new(way)).map(drop),
                make_folder(way),
                delete(way, false),
                rename(way, &format!("{file}2")),
                rename(&file, way),
                file_to_send(way).map(drop),
                folder_to_send(way).map(drop),
                download_target(way, "x").map(drop),
                create_session_log(Path::new(&format!("{way}/x.log"))).map(drop),
                guard_local_path(way).map(drop),
            ];
            for (n, answer) in answers.into_iter().enumerate() {
                let why = answer.expect_err(way);
                assert!(!why.contains(program.parent().unwrap().to_str().unwrap()), "{way}, {n}: {why}");
            }
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_path_is_resolved_as_far_as_it_is_there() {
        // Not even where a link in /proc leads: what a program has open is its own affair.
        #[cfg(target_os = "linux")]
        for refused in ["environ", "exe", "cwd", "cwd/x", "root/etc", "fd/0"] {
            for proc in ["/proc", "//proc", "/./proc", "/usr/../proc", "/var/run/../proc"] {
                assert!(resolve(&Path::new(proc).join("self").join(refused)).is_err(), "{proc}, {refused}");
            }
        }
        assert!(resolve(Path::new("relative")).is_err());
        // The top of a disk, to move something there.
        let disk = Path::new(if cfg!(windows) { "C:" } else { "/" });
        let (top, there) = resolve(disk).unwrap();
        assert_eq!((crate::open_guard::shown_path(&top).as_str(), there), (if cfg!(windows) { r"C:\" } else { "/" }, true));
        assert!(inside::reach(&top).is_ok());
        let dir = inside::real_path(&scratch_dir()).unwrap();
        fs::create_dir(dir.join("real")).unwrap();
        fs::write(dir.join("real").join("f"), b"x").unwrap();
        assert_eq!(resolve(&dir.join("real")), Ok((dir.join("real"), true)));
        assert_eq!(resolve(&dir.join("real").join("f")), Ok((dir.join("real").join("f"), false)));
        assert_eq!(resolve(&dir.join("real").join("new").join("x")), Ok((dir.join("real").join("new").join("x"), false)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("real", dir.join("one")).unwrap();
            symlink("one", dir.join("two")).unwrap();
            symlink("real/f", dir.join("file")).unwrap();
            symlink("nothing", dir.join("broken")).unwrap();
            assert_eq!(resolve(&dir.join("two")), Ok((dir.join("real"), true)));
            assert_eq!(resolve(&dir.join("two").join("f")), Ok((dir.join("real").join("f"), false)));
            assert_eq!(resolve(&dir.join("file")), Ok((dir.join("real").join("f"), false)));
            assert_eq!(resolve(&dir.join("two").join("new").join("x")), Ok((dir.join("real").join("new").join("x"), false)));
            // Not followed: what is done there finds the link.
            assert_eq!(resolve(&dir.join("broken")), Ok((dir.join("broken"), false)));
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_download_into_the_home_folder_cannot_replace_start_up_or_ssh_files() {
        let home = scratch_dir();
        let h = home.to_str().unwrap();
        for leaf in [".bashrc", ".profile", ".ssh", ".gitconfig"] {
            let err = download_target_for(h, leaf, &rules(LocalOs::Unix, Some(&home))).unwrap_err();
            assert!(err.contains("Refusing"), "{leaf}: {err}");
        }
        assert!(download_target_for(h, "notes.txt", &rules(LocalOs::Unix, Some(&home))).is_ok());
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn writes_are_checked_where_they_land_even_several_new_folders_deep() {
        let home = scratch_dir();
        let unit = under(&home, ".config/systemd/user/default.target.wants/x.service");
        assert!(judged(&unit, LocalAccess::Write, &rules(LocalOs::Unix, Some(&home))).is_err());
        let fine = under(&home, "Documents/new/deeper/file.txt");
        assert_eq!(judged(&fine, LocalAccess::Write, &rules(LocalOs::Unix, Some(&home))).unwrap(), fine);
        // `..` in the part that does not exist yet cannot be resolved, so it is refused.
        #[cfg(unix)]
        assert!(judged(&home.join("missing/../.bashrc"), LocalAccess::Write, &rules(LocalOs::Unix, Some(&home))).is_err());
        assert!(judged(Path::new("relative/x"), LocalAccess::Write, &rules(LocalOs::Unix, Some(&home))).is_err());
        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_cannot_carry_a_write_into_a_protected_place() {
        use std::os::unix::fs::symlink;
        let home = scratch_dir();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join("Downloads")).unwrap();
        // A link at the target pointing into ~/.ssh.
        fs::write(home.join(".ssh/authorized_keys"), b"").unwrap();
        symlink(home.join(".ssh/authorized_keys"), home.join("Downloads/keys.txt")).unwrap();
        let err = judged(&home.join("Downloads/keys.txt"), LocalAccess::Write, &rules(LocalOs::Unix, Some(&home))).unwrap_err();
        assert!(err.contains("SSH keys"), "{err}");
        // A linked folder on the way.
        symlink(home.join(".ssh"), home.join("Downloads/sshdir")).unwrap();
        assert!(judged(&home.join("Downloads/sshdir/new/x"), LocalAccess::Write, &rules(LocalOs::Unix, Some(&home))).is_err());
        // A dangling link at the target: where it would write is unknown.
        symlink(home.join("nowhere"), home.join("Downloads/dangling")).unwrap();
        let err = judged(&home.join("Downloads/dangling"), LocalAccess::Write, &rules(LocalOs::Unix, Some(&home))).unwrap_err();
        assert!(err.contains("broken symbolic link"), "{err}");
        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[test]
    fn removing_a_symlink_removes_the_link_not_what_it_points_to() {
        // N-006: delete/rename used to act on the canonical path, i.e. the target.
        let home = scratch_dir();
        fs::create_dir_all(home.join("Documents")).unwrap();
        fs::create_dir_all(home.join("Desktop")).unwrap();
        fs::write(home.join("Documents/notes.txt"), b"keep me").unwrap();
        let link = home.join("Desktop/notes-link");
        std::os::unix::fs::symlink(home.join("Documents/notes.txt"), &link).unwrap();
        let to_remove = judged(&link, LocalAccess::Remove, &rules(LocalOs::Unix, Some(&home))).unwrap();
        assert_eq!(to_remove, link);
        fs::remove_file(&to_remove).unwrap();
        assert_eq!(fs::read(home.join("Documents/notes.txt")).unwrap(), b"keep me");
        // Removing needs something there.
        assert!(judged(&home.join("Desktop/missing"), LocalAccess::Remove, &rules(LocalOs::Unix, Some(&home))).is_err());
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn the_home_folder_and_its_parents_cannot_be_deleted() {
        let base = scratch_dir();
        let home = under(&base, "users/me");
        fs::create_dir_all(home.join("old")).unwrap();
        for p in [home.clone(), base.join("users"), base.clone()] {
            let err = judged(&p, LocalAccess::Remove, &rules(LocalOs::Unix, Some(&home))).unwrap_err();
            assert!(err.contains("home folder"), "{p:?}: {err}");
        }
        assert!(judged(&home.join("old"), LocalAccess::Remove, &rules(LocalOs::Unix, Some(&home))).is_ok());
        // Listing them is fine.
        assert!(judged(&base.join("users"), LocalAccess::Read, &rules(LocalOs::Unix, Some(&home))).is_ok());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn reading_system_files_is_allowed_but_changing_them_is_not() {
        let w = LocalAccess::Write;
        let r = LocalAccess::Read;
        let x = LocalAccess::Remove;
        let unix = LocalOs::Unix;
        for p in ["/etc/hosts", "/usr/share/doc/x", "/run/systemd/x", "/var/run/x", "/run/user/1000/systemd/user/x.service",
                  "/private/etc/hosts", "/private/var/log/system.log", "/system/library/x",
                  "/library/preferences/x", "/applications/x.app", "/proc/self/environ"] {
            assert!(policy_violation(p, w, unix, None).is_some(), "write {p}");
            assert!(policy_violation(p, x, unix, None).is_some(), "remove {p}");
        }
        for p in ["/etc/hosts", "/usr/share/doc/x", "/private/etc/hosts", "/applications/x.app"] {
            assert_eq!(policy_violation(p, r, unix, None), None, "read {p}");
        }
        for p in ["/proc/self/environ", "/sys/kernel/x", "/dev/zero"] {
            assert!(policy_violation(p, r, unix, None).is_some(), "read {p}");
        }
        // Ordinary places, including temp folders, removable drives and the
        // user's own runtime folder (GVFS shares, the document portal).
        for p in ["/home/me/downloads/x", "/tmp/x", "/private/tmp/x", "/private/var/folders/ab/t/x",
                  "/run/media/me/usb/x", "/media/usb/x", "/mnt/data/x", "/volumes/usb/x",
                  "/run/user/1000/gvfs/smb-share:server=nas,share=data/x", "/run/user/1000/doc/ab12/x",
                  "/run/user/1000/systemd-notes.txt"] {
            assert_eq!(policy_violation(p, w, unix, None), None, "write {p}");
        }
        // Prefixes match whole components only.
        assert_eq!(policy_violation("/etcetera/x", w, unix, None), None);
        assert_eq!(policy_violation("/runner/x", w, unix, None), None);
    }

    #[test]
    fn the_home_relative_rules_cover_credentials_and_start_up_files() {
        let home = Some("/home/me");
        let w = LocalAccess::Write;
        for p in ["/home/me/.ssh", "/home/me/.ssh/authorized_keys", "/home/me/.bashrc", "/home/me/.zshenv",
                  "/home/me/.gnupg/x", "/home/me/.gitconfig", "/home/me/.config/git/config",
                  "/home/me/.config/systemd/user/x.service", "/home/me/.config/autostart/x.desktop",
                  "/home/me/.config/autostart-scripts/x.sh", "/home/me/.config/environment.d/x.conf",
                  "/home/me/.config/fish/config.fish", "/home/me/.local/share/applications/x.desktop",
                  "/home/me/library/launchagents/x.plist"] {
            assert!(policy_violation(p, w, LocalOs::Unix, home).is_some(), "{p}");
        }
        for p in ["/home/me/.bashrc.bak", "/home/me/.sshkeys-backup/x", "/home/me/documents/.ssh-notes",
                  "/home/me/projects/.profile-ideas", "/home/me/downloads/.bashrc"] {
            assert_eq!(policy_violation(p, w, LocalOs::Unix, home), None, "{p}");
        }
        // Only relative to the home folder: another folder's ".ssh" or a copied
        // ".config/autostart" is not special.
        assert_eq!(policy_violation("/srv/backup/.ssh/x", w, LocalOs::Unix, home), None);
        assert_eq!(policy_violation("/home/me/downloads/dotfiles/.config/autostart/x", w, LocalOs::Unix, home), None);
        // Shell files that a default .bashrc loads.
        assert!(policy_violation("/home/me/.bash_aliases", w, LocalOs::Unix, home).is_some());
        assert!(policy_violation("/home/me/.bashrc.d/x.log", w, LocalOs::Unix, home).is_some());
    }

    #[test]
    fn a_folder_holding_protected_files_cannot_be_replaced_or_removed() {
        let home = Some("/home/me");
        for access in [LocalAccess::Write, LocalAccess::Remove] {
            for p in ["/home/me/.config", "/home/me/.local", "/home/me/.local/share", "/home/me/library"] {
                assert!(policy_violation(p, access, LocalOs::Unix, home).is_some(), "{access:?} {p}");
            }
            for p in ["/home/me/.config/foo.conf", "/home/me/.local/share/fonts/x.ttf", "/home/me/documents"] {
                assert_eq!(policy_violation(p, access, LocalOs::Unix, home), None, "{access:?} {p}");
            }
            let wh = Some("c:/users/me");
            for p in ["c:/users/me/documents", "c:/users/me/appdata", "c:/users/me/appdata/roaming",
                      "c:/users/me/.config"] {
                assert!(policy_violation(p, access, LocalOs::Windows, wh).is_some(), "{access:?} {p}");
            }
            assert_eq!(policy_violation("c:/users/me/documents/x.docx", access, LocalOs::Windows, wh), None);
        }
        // Reading them is fine.
        assert_eq!(policy_violation("/home/me/.config", LocalAccess::Read, LocalOs::Unix, home), None);
    }

    #[test]
    fn auto_start_markers_match_whole_folder_names_only() {
        let w = LocalAccess::Write;
        let home = Some("c:/users/me");
        for p in ["c:/users/me/documents/powershell_cheatsheet.pdf", "c:/users/me/documents/powershell-notes/x",
                  "c:/users/me/appdata/local/microsoft/windowsterminal/x"] {
            assert_eq!(policy_violation(p, w, LocalOs::Windows, home), None, "{p}");
        }
        for p in ["c:/users/me/documents/powershell", "c:/users/me/documents/powershell/profile.ps1",
                  "d:/backup/users/me/appdata/roaming/microsoft/windows/start menu/programs/startup/x.bat"] {
            assert!(policy_violation(p, w, LocalOs::Windows, home).is_some(), "{p}");
        }
    }

    #[test]
    fn a_server_cannot_place_a_dot_file_directly_in_the_home_folder() {
        let home = scratch_dir();
        let h = home.to_str().unwrap();
        for leaf in [".bash_aliases", ".bashrc.d", ".vimrc", ".config", ".hidden"] {
            let err = download_target_for(h, leaf, &rules(LocalOs::Unix, Some(&home))).unwrap_err();
            assert!(err.contains("home folder") || err.contains("start-up files"), "{leaf}: {err}");
        }
        fs::create_dir_all(home.join("Downloads")).unwrap();
        let downloads = home.join("Downloads");
        assert!(download_target_for(downloads.to_str().unwrap(), ".hidden", &rules(LocalOs::Unix, Some(&home))).is_ok());
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn ntfs_stream_names_are_refused_on_windows() {
        let dir = scratch_dir();
        for p in [dir.join("a:b"), dir.join(".ssh::$INDEX_ALLOCATION")] {
            assert!(judged(&p, LocalAccess::Write, &rules(LocalOs::Windows, None)).is_err(), "{p:?}");
        }
        #[cfg(unix)]
        assert!(judged(&dir.join("a:b"), LocalAccess::Write, &rules(LocalOs::Unix, None)).is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn windows_paths_are_compared_without_their_verbatim_prefix() {
        assert_eq!(normalize_for_policy(r"\\?\C:\Windows\System32\"), "c:/windows/system32");
        assert_eq!(normalize_for_policy(r"\\?\UNC\server\share\x"), "//server/share/x");
        assert_eq!(normalize_for_policy(r"\\.\C:\x"), "c:/x");
        for (path, norm) in [
            (r"C:\Users\.\me\\Documents\.\", "c:/users/me/documents"),
            (r"\\?\C:\\Windows", "c:/windows"),
            (r"\\server\\share\.\x", "//server/share/x"),
            ("/./Users//me/.", "/users/me"),
            ("/", "/"),
            ("/home/me/...", "/home/me/..."),
        ] {
            assert_eq!(normalize_for_policy(path), norm, "{path}");
        }
        // As a Mac's disks read them.
        let mac = Some("/users/me");
        for path in ["/Users/me/.zſhenv", "/Users/me/.baſhrc", "/Users/me/.PROﬁLE", "/Users/me/.\u{200C}ssh/x", "/Users/me/.ßh/x", "/Users/me/.s\u{FE0F}sh/x"] {
            assert!(policy_violation(&normalize_for_policy(path), LocalAccess::Write, LocalOs::Unix, mac).is_some(), "{path}");
        }
        let home = Some("c:/users/me");
        let w = LocalAccess::Write;
        let win = LocalOs::Windows;
        for p in ["c:/windows/system32/x.dll", "c:/program files/x", "c:/programdata/x",
                  "c:/users/me/appdata/roaming/microsoft/windows/start menu/programs/startup/x.bat",
                  "c:/users/me/appdata/local/microsoft/windowsapps/python.exe",
                  "c:/users/me/documents/powershell/profile.ps1",
                  "c:/users/me/onedrive/documents/windowspowershell/profile.ps1",
                  "c:/users/me/.ssh/authorized_keys", "c:/users/me/.gitconfig"] {
            assert!(policy_violation(p, w, win, home).is_some(), "{p}");
        }
        assert_eq!(policy_violation("c:/users/me/downloads/x.zip", w, win, home), None);
        assert_eq!(policy_violation("d:/data/x", w, win, home), None);
        assert!(policy_violation("c:/users", LocalAccess::Remove, win, home).is_some());
        assert!(policy_violation("c:/users/me", LocalAccess::Remove, win, home).is_some());
        assert_eq!(policy_violation("c:/windows/system32/x.dll", LocalAccess::Read, win, home), None);
    }

    #[test]
    fn a_session_log_is_always_a_new_file_and_never_touches_an_existing_one() {
        let home = scratch_dir();
        let logs = under(&home, "Solanum Logs");
        let first = logs.join("web_2026-10-07_10-00-00.log");
        fs::create_dir_all(&logs).unwrap();
        fs::write(&first, b"an older transcript").unwrap();
        // The name is taken: the next free one is used and the old file is untouched.
        drop(create_session_log_for(&first, &rules(LocalOs::Unix, Some(&home))).unwrap());
        assert_eq!(fs::read(&first).unwrap(), b"an older transcript");
        assert!(logs.join("web_2026-10-07_10-00-00-2.log").exists());
        drop(create_session_log_for(&first, &rules(LocalOs::Unix, Some(&home))).unwrap());
        assert!(logs.join("web_2026-10-07_10-00-00-3.log").exists());
        // Only new .log files, never a file the webview names.
        for bad in [home.join("notes.txt"), home.join(".log"), home.join("x.log.txt")] {
            fs::write(&bad, b"keep me").unwrap_or(());
            assert!(create_session_log_for(&bad, &rules(LocalOs::Unix, Some(&home))).is_err(), "{bad:?}");
        }
        assert_eq!(fs::read(home.join("notes.txt")).unwrap(), b"keep me");
        // Not inside protected places.
        let err = create_session_log_for(&under(&home, ".ssh/x.log"), &rules(LocalOs::Unix, Some(&home))).unwrap_err();
        assert!(err.contains("SSH keys"), "{err}");
        assert!(!home.join(".ssh").exists(), "nothing is created before the check");
        assert!(create_session_log_for(&home.join("bad\u{202E}gol.log"), &rules(LocalOs::Unix, Some(&home))).is_err());
        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[test]
    fn session_logs_and_the_folders_made_for_them_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let home = scratch_dir();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        let log = under(&home, "Solanum Logs/sub/s.log");
        drop(create_session_log_for(&log, &rules(LocalOs::Unix, Some(&home))).unwrap());
        assert_eq!(mode(&log), 0o600);
        assert_eq!(mode(&home.join("Solanum Logs")), 0o700);
        assert_eq!(mode(&under(&home, "Solanum Logs/sub")), 0o700);
        assert_eq!(mode(&home), 0o755, "an existing folder keeps its mode");
        // A symlink planted at the log's name is not followed.
        let victim = home.join("victim.txt");
        fs::write(&victim, b"keep me").unwrap();
        let planted = under(&home, "Solanum Logs/planted.log");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        drop(create_session_log_for(&planted, &rules(LocalOs::Unix, Some(&home))).unwrap());
        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        assert!(under(&home, "Solanum Logs/planted-2.log").exists());
        let _ = fs::remove_dir_all(home);
    }

    /// F-008: a mirror's local folder must be a plain folder files may be
    /// written into, and not the home folder or one that holds it.
    #[test]
    fn mirror_roots_are_folders_files_may_be_written_into() {
        let base = scratch_dir();
        let home = base.join("home");
        for d in ["projects/site", ".ssh", ".config/autostart", ".config/app"] {
            fs::create_dir_all(under(&home, d)).unwrap();
        }
        fs::write(home.join("file.txt"), b"x").unwrap();
        let ok = |p: &Path| mirror_root_problem_for(p, &rules(LocalOs::Unix, Some(&home)));
        assert_eq!(ok(&under(&home, "projects/site")), None);
        assert_eq!(ok(&under(&home, ".config")), None, "a folder holding protected entries; each file is checked later");
        assert_eq!(ok(&under(&home, ".config/app")), None);
        for refused in [home.clone(), base.clone(), under(&home, ".ssh"), under(&home, ".config/autostart")] {
            assert!(ok(&refused).is_some(), "{refused:?} must be refused");
        }
        #[cfg(unix)]
        {
            assert!(ok(Path::new("/")).is_some());
            assert!(ok(Path::new("/etc")).is_some());
        }
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_linux_paths_resolve_before_they_are_checked() {
        // /var/run is a symlink to /run on current systems; the old list missed it.
        if Path::new("/var/run").exists() {
            assert!(judged(Path::new("/var/run/solanum-test-x"), LocalAccess::Write, &Rules::here()).is_err());
        }
        assert!(guard_local_path("/").is_err(), "root");
        assert!(guard_local_path("/proc/self/status").is_err());
        assert!(guard_local_path("/etc").is_ok(), "listing /etc is fine");
        assert!(judged(Path::new("/etc/solanum-test-x"), LocalAccess::Write, &Rules::here()).is_err());
    }
}
