//! What only Windows does.

use super::*;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use ::windows::Wdk::Storage::FileSystem::{FileDispositionInformation, FileRenameInformation, FILE_INFORMATION_CLASS};
use ::windows::Win32::Foundation::HANDLE;
use ::windows::Win32::Storage::FileSystem::{FILE_NAME_NORMALIZED, FILE_NAME_OPENED};
use ::windows::Win32::System::IO::DeviceIoControl;

/// The short name of what is at `path`; the long one where those are off.
pub(crate) fn short(path: &Path) -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetShortPathNameW(path: *const u16, short: *mut u16, length: u32) -> u32;
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut short = vec![0u16; 1024];
    // SAFETY: both buffers live through the call, the second with its length.
    let length = unsafe { GetShortPathNameW(wide.as_ptr(), short.as_mut_ptr(), 1024) } as usize;
    assert!((1..1024).contains(&length));
    PathBuf::from(OsString::from_wide(&short[..length]))
}

/// Windows says where an open file is, whatever its path was: behind a junction,
/// by a short name, in another case. The form of the name for a file system that
/// has no other keeps the spelling it was opened by.
#[test]
fn the_system_says_where_an_open_file_is() {
    let (root, outside) = (scratch("where"), scratch("where-outside"));
    let long = root.join("a folder with a long name");
    std::fs::create_dir_all(long.join("sub")).unwrap();
    std::fs::write(outside.join("f"), b"a secret").unwrap();
    link_folder(&outside, &root.join("link"));
    let path = long.join("a file with a long name.txt");
    for path in [&path, &long.join("sub").join("f")] {
        std::fs::write(path, b"mine").unwrap();
    }
    let is_in = |folder: &Path, file: &Path, form| system::is_in(&Folder::followed(folder).unwrap().open, &File::open(file).unwrap(), form).unwrap();
    let shouted = PathBuf::from(path.to_string_lossy().to_uppercase());
    for file in [&path, &short(&path), &shouted] {
        assert_eq!(is_in(&long, file, FILE_NAME_NORMALIZED), true, "{file:?}");
    }
    assert_eq!(is_in(&long, &path, FILE_NAME_OPENED), true);
    for form in [FILE_NAME_NORMALIZED, FILE_NAME_OPENED] {
        assert_eq!(is_in(&root, &root.join("link").join("f"), form), false, "elsewhere, {form:?}");
        assert_eq!(is_in(&long, &long.join("sub").join("f"), form), false, "further down, {form:?}");
        assert_eq!(is_in(&long.join("sub"), &path, form), false, "above, {form:?}");
    }
    assert_eq!(content(open(&root, &path).unwrap()), "mine");
    unlink_folder(&root.join("link"));
    for dir in [root, outside] {
        std::fs::remove_dir_all(&*dir).unwrap();
    }
}

/// Where the system gives a path only as it was opened, a short name in it says nothing.
#[test]
fn a_path_that_may_have_a_short_name_in_it_is_no_answer() {
    for fine in [r"\\?\UNC\server\share\a folder", r"\\?\C:\a long name~1\x.text", r"\\?\C:\x"] {
        assert_eq!(system::without_short_names(fine.into()).unwrap(), PathBuf::from(fine));
    }
    for short in [r"\\?\UNC\server\share\GITCON~1", r"\\?\C:\STARTM~1\Programs"] {
        assert!(system::without_short_names(short.into()).unwrap_err().to_string().contains("~1"));
    }
}

#[test]
fn a_short_name_is_another_way() {
    let dir = real_scratch("short");
    let long = dir.join("a folder with a long name");
    std::fs::create_dir(&long).unwrap();
    let way = short(&long);
    assert_eq!(real_path(&way).unwrap(), long);
    assert_eq!(reach(&way).is_ok(), way == long, "{way:?}");
    let stored = |name: &OsStr| reach(&dir).unwrap().stored(name);
    assert_eq!(stored(way.file_name().unwrap()).unwrap(), "a folder with a long name");
    assert_eq!(stored(OsStr::new("A Folder with a LONG name")).unwrap(), "a folder with a long name");
    assert_eq!(stored(OsStr::new("another")).unwrap_err().kind(), io::ErrorKind::NotFound);
    // The system's answers start with `\\?\`; what a user sees does not.
    let shown = PathBuf::from(crate::open_guard::shown_path(&long));
    assert_ne!(shown.as_os_str(), long.as_os_str());
    assert_eq!(reach(&shown).unwrap().id().unwrap(), reach(&long).unwrap().id().unwrap());
    std::fs::remove_dir_all(dir).unwrap();
}

/// The same on a network share, through this computer's own file server, which
/// serves its drives to administrators only.
#[test]
fn a_network_share_does_the_same() {
    let dir = real_scratch("share");
    let shown = crate::open_guard::shown_path(&dir);
    let share = PathBuf::from(format!(r"\\localhost\{}${}", &shown[..1], &shown[2..]));
    match real_path(&share) {
        Ok(real) => {
            assert_ne!(real, dir, "over the network");
            everything_goes_by_one_name(&real, true);
            by_path_nothing_is_replaced_unasked(&real);
        }
        // Not `eprintln!`, which is shown for tests that fail alone.
        Err(e) => writeln!(std::io::stderr(), "\nskipped, no network share here: {}: {e}", share.display()).unwrap(),
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// What is done on a file server that takes no rename through a handle.
fn by_path_nothing_is_replaced_unasked(dir: &Path) {
    let unknown = || Err(system::os_error(::windows::Win32::Foundation::ERROR_NOT_SUPPORTED));
    let at = reach(dir).unwrap();
    let sub = at.make(named("by path"), 0o777).unwrap();
    let renamed = |from: &str, to: (&Folder, &str), over| {
        put(&at, from, "new");
        let done = system::or_by_path(unknown(), at.open_file(named(from)).unwrap(), (&at, named(from)), (to.0, named(to.1)), over);
        let _ = at.remove(named(from));
        done
    };
    renamed("a", (&at, "b"), false).unwrap();
    renamed("a", (&sub, "b"), false).unwrap();
    assert_eq!((read(&at, "b"), read(&sub, "b")), ("new".into(), "new".into()));
    for folder in [&at, &sub] {
        folder.remove(named("b")).unwrap();
        put(folder, "b", "theirs");
        assert_eq!(renamed("a", (folder, "b"), false).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(read(folder, "b"), "theirs");
        renamed("a", (folder, "b"), true).unwrap();
        assert_eq!(read(folder, "b"), "new");
        folder.remove(named("b")).unwrap();
    }
    // On a disk of this computer never.
    let here = real_scratch("by-path");
    std::fs::write(here.join("a"), b"mine").unwrap();
    let local = reach(&here).unwrap();
    system::or_by_path(unknown(), local.open_file(named("a")).unwrap(), (&local, named("a")), (&local, named("b")), false).unwrap_err();
    assert_eq!(all_names(&local), ["a"]);
    std::fs::remove_dir_all(here).unwrap();
    drop(sub);
    at.remove(named("by path")).unwrap();
}

/// Runs `test` with a drive letter that stands for `dir` (`subst`), and again with one
/// that stands for a share that leads there (`net use`), where this account has one.
pub(crate) fn with_a_letter_for(dir: &Path, test: impl Fn(&Path)) {
    // One at a time: two would take the same letter.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|failed| failed.into_inner());
    let run = |program: &str, args: &[&str]| std::process::Command::new(program).args(args).output().unwrap();
    let free = || ('F'..='W').rev().map(|letter| format!("{letter}:")).find(|letter| system::device_behind(letter).is_none()).unwrap();
    let shown = crate::open_guard::shown_path(dir);
    let share = format!(r"\\localhost\{}${}", &shown[..1], &shown[2..]);
    for (program, first, target, end) in [("subst", &[][..], &shown, &["/D"][..]), ("net", &["use"], &share, &["/delete", "/y"])] {
        let letter = free();
        let made = run(program, &[first, &[&letter, target]].concat());
        if !made.status.success() {
            assert_eq!(program, "net", "{made:?}");
            writeln!(std::io::stderr(), "\nskipped, no network drive here: {}", String::from_utf8_lossy(&made.stderr)).unwrap();
            continue;
        }
        let top = PathBuf::from(format!(r"{letter}\"));
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (says, real) = (behind_its_letter(&top).unwrap(), real_path(&top).unwrap());
            let shown = |path: &Path| crate::open_guard::shown_path(path).trim_end_matches('\\').to_lowercase();
            assert_eq!(shown(&says), shown(&real), "{program}");
            test(&top);
        }));
        let ended = run(program, &[first, &[&letter], end].concat());
        done.unwrap_or_else(|why| std::panic::resume_unwind(why));
        assert!(ended.status.success(), "{ended:?}");
    }
}

/// What the system says of a letter, and of one that is a disk's own.
#[test]
fn a_drive_letter_may_stand_for_something_else() {
    for (device, behind) in [
        (r"\??\C:\Users\me\Docs", Some(r"C:\Users\me\Docs")),
        (r"\??\UNC\nas\home\me", Some(r"\\nas\home\me")),
        (r"\Device\LanmanRedirector\;H:0000000000012345\nas\home", Some(r"\\nas\home")),
        (r"\Device\Mup\;LanmanRedirector\;H:0000000000012345\nas\home\me", Some(r"\\nas\home\me")),
        (r"\Device\HarddiskVolume3", None),
        ("", None),
    ] {
        assert_eq!(system::stands_for(device).as_deref(), behind, "{device}");
    }
    assert_eq!(behind_its_letter(Path::new(r"C:\Users")), None);
    assert_eq!(behind_its_letter(Path::new(r"\\nas\home")), None);
    let dir = real_scratch("letter");
    std::fs::create_dir(dir.join("sub")).unwrap();
    with_a_letter_for(&dir, |top| assert!(behind_its_letter(&top.join("sub")).unwrap().ends_with("sub")));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A file with a name in each of two folders is in both of them, by whichever it is
/// opened.
#[test]
fn a_file_with_two_names_is_in_both_folders() {
    let dir = real_scratch("two-names");
    let folders = ["one", "two"].map(|name| {
        std::fs::create_dir(dir.join(name)).unwrap();
        reach(&dir.join(name)).unwrap()
    });
    put(&folders[0], "f", "mine");
    std::fs::hard_link(dir.join("one").join("f"), dir.join("two").join("g")).unwrap();
    for _ in 0..2 {
        for (folder, name) in folders.iter().zip(["f", "g"]) {
            assert_eq!((folder.look(named(name)).unwrap().kind, read(folder, name)), (Kind::File, "mine".into()), "{name}");
        }
    }
    folders[1].remove(named("g")).unwrap();
    assert_eq!((read(&folders[0], "f"), all_names(&folders[1]).len()), ("mine".into(), 0));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A file server, a share or a drive that is not there says nothing about a file.
#[test]
fn a_drive_that_went_away_is_not_a_missing_file() {
    use ::windows::Win32::Foundation::{STATUS_NO_SUCH_DEVICE, STATUS_OBJECT_NAME_NOT_FOUND, WIN32_ERROR};
    let kind = |result: io::Result<()>| result.unwrap_err().kind();
    for code in [53, 67, 15] {
        assert_ne!(system::os_error(WIN32_ERROR(code)).kind(), io::ErrorKind::NotFound, "{code}");
    }
    assert_ne!(kind(system::done(STATUS_NO_SUCH_DEVICE)), io::ErrorKind::NotFound);
    assert_eq!(kind(system::done(STATUS_OBJECT_NAME_NOT_FOUND)), io::ErrorKind::NotFound);
}

/// Names Windows reads in another way when they are part of a path.
#[test]
fn a_name_is_taken_as_it_is() {
    let dir = real_scratch("as-it-is");
    let folder = reach(&dir).unwrap();
    for name in ["dot.", "space ", "NUL", "con.txt"] {
        put(&folder, name, "mine");
        assert_eq!(read(&folder, name), "mine", "{name:?}");
    }
    assert_eq!(all_names(&folder), ["NUL", "con.txt", "dot.", "space "]);
    for name in all_names(&folder) {
        folder.remove(named(&name)).unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// A read-only file is not replaced, as ever; deleted it is, as by `std`. A file
/// a program has open without sharing its deletion is left alone by both.
#[test]
fn a_read_only_file_and_one_in_use_are_not_replaced() {
    let dir = real_scratch("held");
    let folder = reach(&dir).unwrap();
    let place = |over| folder.place(folder.create_part(named("part"), 0o600).unwrap(), named("part"), named("f"), over);
    put(&folder, "f", "before");
    let read_only = |yes: bool| {
        let mut permissions = std::fs::metadata(dir.join("f")).unwrap().permissions();
        permissions.set_readonly(yes);
        std::fs::set_permissions(dir.join("f"), permissions).unwrap();
    };
    read_only(true);
    assert_eq!(place(true).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    folder.remove(named("part")).unwrap();
    folder.remove(named("f")).unwrap();
    put(&folder, "f", "before");
    // Read and write are shared: 1 and 2.
    let in_use = std::fs::OpenOptions::new().read(true).share_mode(3).open(dir.join("f")).unwrap();
    assert!(place(true).is_err());
    folder.remove(named("part")).unwrap();
    assert!(folder.remove(named("f")).is_err());
    drop(in_use);
    assert_eq!((read(&folder, "f"), all_names(&folder)), ("before".into(), vec!["f".into()]));
    std::fs::remove_dir_all(dir).unwrap();
}

/// What is asked where the newer ways are not known (FAT, an older file server),
/// and that not knowing one is told from every other error.
#[test]
fn the_older_ways_do_the_same() {
    let dir = real_scratch("older");
    let folder = reach(&dir).unwrap();
    let part = |name: &str| folder.create_part(named(name), 0o600).unwrap();
    let rename = |part: &File, class, over| system::rename_as(part, None, named("f"), class, u32::from(over));
    rename(&part("a"), FileRenameInformation, false).unwrap();
    let b = part("b");
    let taken = rename(&b, FileRenameInformation, false).unwrap_err();
    assert_eq!((taken.kind(), system::unknown_here(&taken)), (io::ErrorKind::AlreadyExists, false));
    let unknown = rename(&b, FILE_INFORMATION_CLASS(9999), true).unwrap_err();
    assert!(system::unknown_here(&unknown), "{unknown}");
    rename(&b, FileRenameInformation, true).unwrap();
    system::delete_as(&b, FileDispositionInformation, &1u8).unwrap();
    drop(b);
    assert_eq!(all_names(&folder), [""; 0]);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Whoever turned a folder into a junction can move or delete it before the
/// system is asked where it is. Whatever the answer, or none, a file elsewhere is
/// never said to be in it.
#[test]
fn a_folder_that_was_moved_or_deleted_holds_nothing_from_elsewhere() {
    let dir = real_scratch("silent");
    std::fs::write(dir.join("f"), b"theirs").unwrap();
    let elsewhere = File::open(dir.join("f")).unwrap();
    let is_in = |held: &File| [FILE_NAME_NORMALIZED, FILE_NAME_OPENED].map(|form| system::is_in(held, &elsewhere, form));
    std::fs::create_dir(dir.join("held")).unwrap();
    let held = Folder::followed(&dir.join("held")).unwrap().open;
    // Longer than the first buffer has room for.
    let far = (0..6).fold(dir.clone(), |at, _| at.join("d".repeat(200)));
    std::fs::create_dir_all(&far).unwrap();
    std::fs::rename(dir.join("held"), far.join("held")).unwrap();
    let moved = is_in(&held);
    std::fs::remove_dir(far.join("held")).unwrap();
    let deleted = is_in(&held);
    eprintln!("moved: {moved:?}; deleted: {deleted:?}");
    assert!(moved.into_iter().chain(deleted).all(|there| !there.unwrap_or(false)));
    drop((held, elsewhere));
    std::fs::remove_dir_all(dir).unwrap();
}

/// The folder at `dir`, which must be empty, becomes a junction to `to` in place,
/// as anybody who may write its attributes can make it: a handle that is open on
/// it stays open on it.
fn turn_into_junction(dir: &Path, to: &Path) -> io::Result<()> {
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    let shown = crate::open_guard::shown_path(to);
    let there: Vec<u16> = format!(r"\??\{shown}").encode_utf16().collect();
    let shown: Vec<u16> = shown.encode_utf16().collect();
    let bytes = |text: &[u16]| (text.len() * 2) as u16;
    // Where each of the two names starts and how long it is; the names.
    let mut mount_point: Vec<u16> = vec![0, bytes(&there), bytes(&there) + 2, bytes(&shown)];
    for name in [there, shown] {
        mount_point.extend(name);
        mount_point.push(0);
    }
    let mut buffer = MOUNT_POINT.to_le_bytes().to_vec();
    buffer.extend(bytes(&mount_point).to_le_bytes());
    buffer.extend([0; 2]);
    buffer.extend(mount_point.into_iter().flat_map(u16::to_le_bytes));
    control(dir, FSCTL_SET_REPARSE_POINT, &buffer)
}

/// `IO_REPARSE_TAG_MOUNT_POINT`.
const MOUNT_POINT: u32 = 0xA000_0003;

fn turn_back(dir: &Path) {
    const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
    let mut buffer = MOUNT_POINT.to_le_bytes().to_vec();
    buffer.extend([0; 4]);
    control(dir, FSCTL_DELETE_REPARSE_POINT, &buffer).unwrap();
}

fn control(dir: &Path, what: u32, buffer: &[u8]) -> io::Result<()> {
    // Write the attributes; a folder; a junction itself.
    let dir = std::fs::OpenOptions::new().access_mode(0x100).custom_flags(0x0200_0000 | 0x0020_0000).open(dir)?;
    let mut returned = 0;
    // SAFETY: the buffer has the length given with it, `returned` outlives the call,
    // and the handle stays open.
    let done = unsafe {
        DeviceIoControl(HANDLE(dir.as_raw_handle()), what, Some(buffer.as_ptr().cast()), buffer.len() as u32, None, 0, Some(&mut returned), None)
    };
    done.map_err(|_| io::Error::last_os_error())
}

/// A folder that is open becomes a junction to another one before each call.
/// Nothing is made, read or deleted there. What the system makes of a new name is
/// not written down anywhere: refused, or made in the folder itself.
#[test]
fn an_open_folder_turned_into_a_junction_leads_nowhere() {
    let (dir, outside) = (real_scratch("turned"), real_scratch("turned-outside"));
    std::fs::create_dir(dir.join("empty")).unwrap();
    std::fs::create_dir_all(outside.join("sub").join("deeper")).unwrap();
    std::fs::create_dir(outside.join("nothing in it")).unwrap();
    std::fs::write(outside.join("f"), b"theirs").unwrap();
    let there = |dir: &Path| all_names(&Folder::followed(dir).unwrap());
    let before = there(&outside);
    let turned = |what: &str, call: &dyn Fn(&Folder) -> io::Result<()>| {
        let folder = reach(&dir).unwrap().enter(named("empty")).unwrap();
        turn_into_junction(&dir.join("empty"), &outside).unwrap();
        assert_eq!(there(&dir.join("empty")), before, "it is one");
        let done = call(&folder);
        turn_back(&dir.join("empty"));
        eprintln!("{what}: {done:?}");
        for made in all_names(&folder) {
            folder.remove(named(&made)).unwrap();
        }
        assert_eq!((there(&outside), there(&outside.join("sub"))), (before.clone(), vec!["deeper".to_owned()]), "{what}");
        assert_eq!(std::fs::read(outside.join("f")).unwrap(), b"theirs", "{what}");
        done
    };
    turned("enter", &|folder| folder.enter(named("sub")).map(drop)).unwrap_err();
    turned("look", &|folder| folder.look(named("f")).map(drop)).unwrap_err();
    turned("open", &|folder| folder.open_file(named("f")).map(drop)).unwrap_err();
    for name in ["f", "sub", "nothing in it"] {
        turned("remove", &|folder| folder.remove(named(name))).unwrap_err();
    }
    turned("make_new", &|folder| folder.make_new(named("new"), 0o700).map(drop)).ok();
    turned("make", &|folder| folder.make(named("nothing in it"), 0o700).map(drop)).ok();
    turned("create", &|folder| folder.create(named("new"), 0o600).map(drop)).ok();
    turned("create_part", &|folder| folder.create_part(named("new"), 0o600).map(drop)).ok();
    turned("names", &|folder| {
        let names = folder.names()?.collect::<io::Result<Vec<_>>>()?;
        assert!(names.is_empty(), "{names:?}");
        Ok(())
    })
    .ok();

    // The part that is open in it keeps it a folder.
    let folder = reach(&dir.join("empty")).unwrap();
    let mut part = folder.create_part(named("part"), 0o600).unwrap();
    part.write_all(b"mine").unwrap();
    assert!(std::fs::rename(dir.join("empty").join("part"), dir.join("moved")).is_err());
    assert!(std::fs::remove_file(dir.join("empty").join("part")).is_err());
    assert!(turn_into_junction(&dir.join("empty"), &outside).is_err());
    folder.place(part, named("part"), named("f"), false).unwrap();
    assert_eq!((read(&folder, "f"), there(&outside)), ("mine".into(), before));
    drop(folder);
    for dir in [dir, outside] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}
