use super::*;
use std::io::{Read, Write};

fn scratch(name: &str) -> Root {
    let dir = std::env::temp_dir().join(format!("solanum-inside-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Root::at(dir).unwrap()
}

/// A folder link: a symbolic link, or on Windows a junction, which needs no
/// privilege.
pub(crate) fn link_folder(to: &Path, at: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(to, at).unwrap();
    #[cfg(windows)]
    assert!(std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).args([at, to].map(for_programs)).status().unwrap().success());
}

/// Without `\\?\`, and with no forward slash, the start of a switch for `cmd`.
#[cfg(windows)]
fn for_programs(path: &Path) -> String {
    crate::open_guard::shown_path(&path.components().collect::<PathBuf>())
}

pub(crate) fn unlink_folder(at: &Path) {
    #[cfg(unix)]
    std::fs::remove_file(at).unwrap();
    #[cfg(windows)]
    std::fs::remove_dir(at).unwrap();
}

/// Whether `file`, open, is the one at `path`.
fn holds(root: &Root, path: &Path, file: &File) -> bool {
    look(root, path).is_ok_and(|there| there.is_some_and(|there| there.id == file_id::of(file).ok()))
}

fn content(mut file: File) -> String {
    let mut read = String::new();
    file.read_to_string(&mut read).unwrap();
    read
}

#[test]
fn a_name_windows_may_have_made_up_is_known() {
    for short in ["GITCON~1", "AFILE~12.TXT", "SSH~1", "FSFOA0~Z.HTM", "a~b"] {
        assert!(may_be_short(OsStr::new(short)), "{short}");
    }
    for own in [".gitconfig", "a long name~1", "GITCON~1.json", "notes.txt", "x.a~1", ""] {
        assert!(!may_be_short(OsStr::new(own)), "{own}");
    }
}

/// What is read is a regular file reached through folders alone, and that
/// very file whatever becomes of its path.
#[test]
fn a_file_is_opened_only_by_a_way_without_links() {
    let (root, outside) = (scratch("open"), scratch("open-outside"));
    std::fs::create_dir_all(root.join("a/b")).unwrap();
    std::fs::write(root.join("a/b/f"), b"mine").unwrap();
    std::fs::write(outside.join("f"), b"a secret").unwrap();
    let opened = open(&root, &root.join("a/b/f")).unwrap();
    assert!(open(&root, &root.join("a/b")).unwrap_err().contains(NOT_A_FILE), "a folder");
    assert!(open(&root, &root.join("a/b/none")).is_err());
    assert!(open(&root, &root).is_err() && open(&root, &outside.join("f")).is_err(), "not below it");
    // Windows moves no folder while a file in it is open.
    let opened = cfg!(unix).then_some(opened);
    std::fs::rename(root.join("a/b"), root.join("a/moved")).unwrap();
    link_folder(&outside, &root.join("a/b"));
    let refused = open(&root, &root.join("a/b/f")).unwrap_err();
    assert!(refused.contains(BEHIND_A_LINK), "{refused}");
    assert!(opened.is_none_or(|file| content(file) == "mine"));
    unlink_folder(&root.join("a/b"));
    for dir in [root, outside] {
        std::fs::remove_dir_all(&*dir).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn neither_a_link_nor_a_pipe_nor_a_way_up_is_opened() {
    let (root, outside) = (scratch("odd"), scratch("odd-outside"));
    std::fs::write(outside.join("f"), b"a secret").unwrap();
    std::fs::create_dir(root.join("a")).unwrap();
    std::os::unix::fs::symlink(outside.join("f"), root.join("link")).unwrap();
    assert!(open(&root, &root.join("link")).unwrap_err().contains(NOT_A_FILE));
    // Nobody writes to it: an open that waits would never come back.
    nix::unistd::mkfifo(&root.join("pipe"), nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    assert!(open(&root, &root.join("pipe")).unwrap_err().contains(NOT_A_FILE));
    let up = root.join("a").join("..").join("..").join(outside.file_name().unwrap());
    assert!(std::fs::metadata(up.join("f")).is_ok(), "the system finds it");
    assert!(open(&root, &up.join("f")).is_err() && folder(&root, &up).is_err());
    for dir in [root, outside] {
        std::fs::remove_dir_all(&*dir).unwrap();
    }
}

/// Another user of a shared folder swaps a folder and a link to another one
/// in a loop: nothing of that other one is ever read. (Looking at the path
/// before and after opening it was beaten about once in a million tries,
/// which is too rare for this test; it finds a look before alone.)
#[cfg(unix)]
#[test]
fn a_folder_swapped_in_a_loop_never_leads_outside() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (root, outside) = (scratch("race"), scratch("race-outside"));
    std::fs::create_dir(root.join("dir")).unwrap();
    std::fs::write(root.join("dir/f"), b"mine").unwrap();
    std::fs::write(outside.join("f"), b"a secret").unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                std::fs::rename(root.join("dir"), root.join("aside")).unwrap();
                link_folder(&outside, &root.join("dir"));
                unlink_folder(&root.join("dir"));
                std::fs::rename(root.join("aside"), root.join("dir")).unwrap();
            }
        });
        let looked = std::panic::catch_unwind(|| {
            for _ in 0..20_000 {
                if let Ok(file) = open(&root, &root.join("dir/f")) {
                    assert_eq!(content(file), "mine");
                }
            }
        });
        done.store(true, Ordering::Relaxed);
        looked.unwrap();
    });
    assert_eq!(content(open(&root, &root.join("dir/f")).unwrap()), "mine");
    for dir in [root, outside] {
        std::fs::remove_dir_all(&*dir).unwrap();
    }
}

/// The folder itself may be a link, and counts as the folder it leads to.
/// Another one in its place since, or a link to one, is refused, whatever is
/// asked of it.
#[test]
fn the_folder_itself_is_the_one_it_was() {
    let place = scratch("root");
    for name in ["one", "two"] {
        std::fs::create_dir_all(place.join(name).join("a")).unwrap();
        std::fs::write(place.join(name).join("a").join("f"), name).unwrap();
    }
    let at = place.join("root");
    let file = at.join("a").join("f");
    let refused = |root: &Root| {
        let why = open(root, &file).unwrap_err();
        assert!(why.contains(ANOTHER_ROOT), "{why}");
        assert!(folder(root, root).is_err() && folder(root, &at.join("a")).is_err() && root.hold().is_err());
        assert!(!holds(root, &file, &File::open(&file).unwrap()));
    };
    link_folder(&place.join("one"), &at);
    let linked = Root::at(at.clone()).unwrap();
    assert_eq!(content(open(&linked, &file).unwrap()), "one");
    assert!(holds(&linked, &file, &File::open(&file).unwrap()));
    let direct = Root::at(place.join("one")).unwrap();
    assert_eq!(folder(&linked, &linked).unwrap().id().unwrap(), folder(&direct, &direct).unwrap().id().unwrap());

    // The link leads elsewhere.
    unlink_folder(&at);
    link_folder(&place.join("two"), &at);
    refused(&linked);
    assert_eq!(content(open(&Root::at(at.clone()).unwrap(), &file).unwrap()), "two");
    unlink_folder(&at);
    assert!(open(&linked, &file).is_err());

    // A real folder, with another one or a link in its place, and back.
    std::fs::rename(place.join("one"), &at).unwrap();
    assert_eq!(content(open(&linked, &file).unwrap()), "one", "the same folder, by another way");
    let real = Root::at(at.clone()).unwrap();
    std::fs::rename(&at, place.join("aside")).unwrap();
    link_folder(&place.join("two"), &at);
    refused(&real);
    unlink_folder(&at);
    std::fs::rename(place.join("two"), &at).unwrap();
    refused(&real);
    std::fs::rename(&at, place.join("two")).unwrap();
    std::fs::rename(place.join("aside"), &at).unwrap();
    assert_eq!(content(open(&real, &file).unwrap()), "one");
    std::fs::remove_dir_all(&*place).unwrap();
}

#[test]
fn a_folder_behind_a_link_is_none_of_this_one() {
    let root = scratch("folders");
    std::fs::create_dir_all(root.join("a/b")).unwrap();
    std::fs::write(root.join("a/file"), b"x").unwrap();
    link_folder(&root.join("a"), &root.join("link"));
    for dir in ["", "a", "a/b"] {
        assert!(folder(&root, &root.join(dir)).is_ok(), "{dir}");
    }
    for dir in ["a/file", "a/none", "link", "link/b"] {
        assert!(folder(&root, &root.join(dir)).is_err(), "{dir}");
    }
    assert!(folder(&root, root.parent().unwrap()).is_err(), "above");
    unlink_folder(&root.join("link"));
    std::fs::remove_dir_all(&*root).unwrap();
}

/// A file made through a link, though its path is one of this folder.
#[test]
fn a_file_made_through_a_link_is_not_held() {
    let (root, outside) = (scratch("holds"), scratch("holds-outside"));
    std::fs::create_dir(root.join("dir")).unwrap();
    let here = File::create(root.join("dir/f")).unwrap();
    assert!(holds(&root, &root.join("dir/f"), &here));
    assert!(!holds(&root, &root.join("dir/other"), &here));
    let path = root.join("link/f");
    link_folder(&outside, &root.join("link"));
    let there = File::create(&path).unwrap();
    assert!(!holds(&root, &path, &there));
    // Also once a folder is there again, and another file in it.
    unlink_folder(&root.join("link"));
    std::fs::create_dir(root.join("link")).unwrap();
    assert!(!holds(&root, &path, &there));
    std::fs::write(&path, b"another").unwrap();
    assert!(!holds(&root, &path, &there));
    drop((here, there));
    for dir in [root, outside] {
        std::fs::remove_dir_all(&*dir).unwrap();
    }
}

/// The same, and where it really is: the temporary folder may be reached through
/// a link (macOS) or by a short name (Windows).
fn real_scratch(name: &str) -> PathBuf {
    real_path(&scratch(name)).unwrap()
}

fn named(name: &str) -> &OsStr {
    OsStr::new(name)
}

fn put(folder: &Folder, name: &str, content: &str) {
    folder.create(named(name), 0o600).unwrap().write_all(content.as_bytes()).unwrap();
}

fn read(folder: &Folder, name: &str) -> String {
    content(folder.open_file(named(name)).unwrap())
}

fn all_names(folder: &Folder) -> Vec<String> {
    let mut names: Vec<_> = folder.names().unwrap().map(|name| name.unwrap().into_string().unwrap()).collect();
    names.sort();
    names
}

/// Every call goes by one name in the open folder. A path, or a name that means
/// another folder, would lead out of it.
#[test]
fn only_one_plain_name_is_taken() {
    let dir = real_scratch("names");
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/f"), b"mine").unwrap();
    std::fs::write(dir.join("f"), b"mine").unwrap();
    let folder = reach(&dir.join("sub")).unwrap();
    let ways: &[&str] = if cfg!(windows) { &["..\\f", "a\\b", "f:stream", "C:"] } else { &[] };
    for name in ["", ".", "..", "../f", "./f", "f/", "/", "a/b", "a\0b"].iter().chain(ways) {
        let name = named(name);
        let part = || folder.create_part(named("part"), 0o600).unwrap();
        let refusals = [
            folder.enter(name).err(),
            folder.make(name, 0o700).err(),
            folder.make_new(name, 0o700).err(),
            folder.create(name, 0o600).err(),
            folder.create_part(name, 0o600).err(),
            folder.look(name).err(),
            folder.open_file(name).err(),
            folder.remove(name).err(),
            folder.place(part(), named("part"), name, true).err(),
        ];
        folder.remove(named("part")).unwrap();
        for (call, refusal) in refusals.into_iter().enumerate() {
            assert_eq!(refusal.expect("refused").kind(), io::ErrorKind::InvalidInput, "{name:?} in call {call}");
        }
    }
    assert_eq!(all_names(&folder), ["f"]);
    drop(folder);
    std::fs::remove_dir_all(dir).unwrap();
}

/// A folder's real path leads to it. Any other way to it is refused, with the
/// real one in the message: a link was put there since, or somebody else's.
#[test]
fn a_folder_is_reached_by_its_real_path_alone() {
    let dir = real_scratch("reach");
    let deep = dir.join("one").join("two").join("three");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(dir.join("one").join("file"), b"x").unwrap();
    link_folder(&dir.join("one"), &dir.join("link"));
    link_folder(&deep, &dir.join("one").join("last"));
    let reached = reach(&deep).unwrap();
    assert_eq!((reached.path(), reached.id().unwrap()), (deep.as_path(), Folder::followed(&deep).unwrap().id().unwrap()));
    assert_eq!(real_path(&deep).unwrap(), deep);
    // Steps that say nothing are gone from it: the write policy reads it as a text.
    let shown = PathBuf::from(crate::open_guard::shown_path(&deep));
    let empty = shown.to_str().unwrap().replace(std::path::MAIN_SEPARATOR, &std::path::MAIN_SEPARATOR_STR.repeat(2));
    let same = shown.parent().unwrap().join(".").join("three");
    for way in [PathBuf::from(empty), same] {
        assert_eq!(reach(&way).unwrap().path().as_os_str(), shown.as_os_str(), "{way:?}");
    }

    let mut others = vec![
        (dir.join("link"), dir.join("one")),
        (dir.join("link").join("two").join("three"), deep.clone()),
        (dir.join("one").join("last"), deep.clone()),
        (dir.join("link").join("last"), deep.clone()),
    ];
    // The system finds it by another spelling too, and says the one it has.
    if cfg!(any(windows, target_os = "macos")) {
        others.push((dir.join("ONE").join("two").join("three"), deep.clone()));
    }
    for (way, real) in others {
        assert_eq!(real_path(&way).unwrap(), real, "{way:?}");
        let refused = reach(&way).expect_err("another way").to_string();
        assert!(refused.contains(&crate::open_guard::shown_path(&real)), "{refused}");
        assert!(reach(&real).is_ok());
    }
    assert_eq!(reach(&dir.join("one").join("none")).unwrap_err().kind(), io::ErrorKind::NotFound);
    // `join` itself resolves the `..` in a path that starts with `\\?\`.
    let up = PathBuf::from(crate::open_guard::shown_path(&dir)).join("one").join("..").join("one");
    assert!(up.components().any(|part| part == Component::ParentDir));
    for none in [dir.join("one").join("file"), dir.join("one").join("file").join("x"), up, PathBuf::from("one"), PathBuf::new()] {
        assert!(reach(&none).is_err(), "{none:?}");
    }
    // A link to nowhere.
    unlink_folder(&dir.join("link"));
    link_folder(&dir.join("one").join("two"), &dir.join("link"));
    std::fs::remove_dir_all(dir.join("one").join("two")).unwrap();
    assert!(reach(&dir.join("link")).is_err() && real_path(&dir.join("link")).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

/// What the system says where a folder is, `reach` takes, whatever that folder
/// was asked for by.
#[cfg(target_os = "macos")]
#[test]
fn a_real_path_of_macos_is_reached() {
    let dir = real_scratch("firm");
    for way in [dir.clone(), Path::new("/System/Volumes/Data").join(dir.strip_prefix("/").unwrap())] {
        let real = real_path(&way).unwrap();
        assert_eq!(reach(&real).unwrap().id(), Folder::followed(&dir).unwrap().id(), "{way:?}, {real:?}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn folders_still_to_be_made_are_told_from_those_there() {
    let dir = real_scratch("reach-new");
    std::fs::create_dir(dir.join("one")).unwrap();
    link_folder(&dir.join("one"), &dir.join("link"));
    let (there, missing) = reach_new(&dir.join("one").join("two").join("three")).unwrap();
    assert_eq!((there.path(), missing), (dir.join("one").as_path(), vec!["two".into(), "three".into()]));
    let made = there.make(named("two"), 0o700).unwrap().make(named("three"), 0o700).unwrap();
    assert_eq!(made.path(), dir.join("one").join("two").join("three"));
    let (there, missing) = reach_new(made.path()).unwrap();
    assert_eq!((there.id(), missing), (made.id(), vec![]));
    let refused = reach_new(&dir.join("link").join("new")).expect_err("behind a link").to_string();
    assert!(refused.contains(&crate::open_guard::shown_path(&dir.join("one"))), "{refused}");
    // What the user just picked: the link leads where it leads, once.
    for (way, left) in [("link", vec![]), ("link/new/newer", vec!["new".into(), "newer".into()])] {
        let (there, missing) = find_new(&dir.join(way)).unwrap();
        assert_eq!((there.path(), missing), (dir.join("one").as_path(), left), "{way}");
    }
    unlink_folder(&dir.join("link"));
    // A link to nowhere is a name that is taken.
    #[cfg(unix)]
    {
        link_folder(&dir.join("nowhere"), &dir.join("link"));
        let (there, missing) = find_new(&dir.join("link").join("new")).unwrap();
        assert!(there.make(&missing[0], 0o700).is_err() && !dir.join("nowhere").exists());
        unlink_folder(&dir.join("link"));
    }
    drop((there, made));
    std::fs::remove_dir_all(dir).unwrap();
}

/// What the callers need, in the folder at `dir`, which is empty. `share`: it is on
/// a file server.
fn everything_goes_by_one_name(dir: &Path, share: bool) {
    let folder = reach(dir).unwrap();
    let missing = |e: io::Error| assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
    let taken = |e: io::Error| assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
    assert_eq!(all_names(&folder), [""; 0]);
    missing(folder.enter(named("none")).unwrap_err());
    missing(folder.look(named("none")).unwrap_err());
    missing(folder.open_file(named("none")).unwrap_err());
    missing(folder.remove(named("none")).unwrap_err());

    let sub = folder.make_new(named("sub"), 0o700).unwrap();
    taken(folder.make_new(named("sub"), 0o700).unwrap_err());
    assert_eq!(folder.make(named("sub"), 0o700).unwrap().id().unwrap(), sub.id().unwrap());
    assert_eq!((sub.path(), folder.look(named("sub")).unwrap().kind), (dir.join("sub").as_path(), Kind::Folder));
    assert!(folder.open_file(named("sub")).is_err());

    put(&sub, "f", "mine");
    for made in [sub.create(named("f"), 0o600), sub.create_part(named("f"), 0o600)] {
        taken(made.unwrap_err());
    }
    taken(sub.make_new(named("f"), 0o700).unwrap_err());
    assert!(sub.make(named("f"), 0o700).is_err() && sub.enter(named("f")).is_err());
    let there = sub.look(named("f")).unwrap();
    let meta = std::fs::metadata(dir.join("sub").join("f")).unwrap();
    assert_eq!((there.kind, there.len, there.modified), (Kind::File, 4, meta.modified().ok()));
    assert_eq!(there.id, file_id::of(&sub.open_file(named("f")).unwrap()).ok());
    assert_eq!(read(&sub, "f"), "mine");

    // Put in place, or not: then the part and what is there stay as they are.
    let part = |content: &str| {
        let mut part = sub.create_part(named("part"), 0o600).unwrap();
        part.write_all(content.as_bytes()).unwrap();
        part
    };
    taken(sub.place(part("other"), named("part"), named("f"), false).unwrap_err());
    assert_eq!((read(&sub, "f"), read(&sub, "part")), ("mine".into(), "other".into()));
    sub.remove(named("part")).unwrap();
    sub.place(part("new"), named("part"), named("g"), false).unwrap();
    sub.place(part("newer"), named("part"), named("f"), true).unwrap();
    // While a program reads it, as programs do that share what they read. A file
    // server may know only the older way, which refuses that: both files stay.
    let reader = sub.open_file(named("f")).unwrap();
    let placed = sub.place(part("newest"), named("part"), named("f"), true);
    assert_eq!(content(reader), "newer");
    if placed.is_err() {
        assert!(share, "{placed:?}");
        assert_eq!((read(&sub, "f"), read(&sub, "part")), ("newer".into(), "newest".into()));
        sub.remove(named("part")).unwrap();
        sub.place(part("newest"), named("part"), named("f"), true).unwrap();
    }
    assert_eq!((read(&sub, "f"), read(&sub, "g")), ("newest".into(), "new".into()));
    sub.make_new(named("dir"), 0o700).unwrap();
    assert!(sub.place(part("x"), named("part"), named("dir"), true).is_err(), "over a folder");
    assert_eq!(all_names(&sub), ["dir", "f", "g", "part"]);

    // To another name, here or in another folder, a folder with what is in it. Never
    // over something else; another capitalisation is no other name.
    sub.remove(named("part")).unwrap();
    let dir_in = sub.enter(named("dir")).unwrap();
    put(&dir_in, "in", "deep");
    for (to, new) in [(&sub, "f"), (&sub, "dir"), (&dir_in, "in")] {
        taken(sub.move_to(named("g"), to, named(new)).unwrap_err());
    }
    missing(sub.move_to(named("none"), &dir_in, named("h")).unwrap_err());
    sub.move_to(named("g"), &dir_in, named("h")).unwrap();
    sub.move_to(named("f"), &sub, named("F")).unwrap();
    assert_eq!((all_names(&sub), all_names(&dir_in)), (vec!["F".to_string(), "dir".into()], vec!["h".to_string(), "in".into()]));
    assert_eq!((read(&dir_in, "h"), read(&sub, "F")), ("new".into(), "newest".into()));
    drop(dir_in);
    sub.move_to(named("dir"), &folder, named("moved")).unwrap();
    assert_eq!(all_names(&folder.enter(named("moved")).unwrap()), ["h", "in"]);
    delete_all(&folder, named("moved")).unwrap();
    missing(delete_all(&folder, named("moved")).unwrap_err());
    assert_eq!(all_names(&folder), ["sub"]);

    // A folder goes only when it is empty.
    assert_eq!(folder.remove(named("sub")).unwrap_err().kind(), io::ErrorKind::DirectoryNotEmpty);
    for name in all_names(&sub) {
        sub.remove(named(&name)).unwrap();
    }
    drop(sub);
    folder.remove(named("sub")).unwrap();
    assert_eq!(all_names(&folder), [""; 0]);

    // More than one answer of the system's.
    let many: Vec<_> = (0..1500).map(|n| format!("a file with quite a long name, one of many, number {n:04}")).collect();
    for name in &many {
        folder.create(named(name), 0o600).unwrap();
    }
    assert_eq!(all_names(&folder), many);
    for name in &many {
        folder.remove(named(name)).unwrap();
    }
}

#[test]
fn files_and_folders_are_made_read_placed_and_deleted_by_name() {
    let dir = real_scratch("by-name");
    everything_goes_by_one_name(&dir, false);
    std::fs::remove_dir_all(dir).unwrap();
}

/// What lists a folder may go on after an error; a disk that fails fails again.
#[test]
fn a_listing_ends_at_its_first_error() {
    let mut asked = 0;
    let failing = std::iter::from_fn(|| {
        asked += 1;
        assert!(asked < 10, "for ever");
        Some(if asked < 3 { Ok(asked) } else { Err(io::Error::other("the disk fails")) })
    });
    assert_eq!(to_the_first_error(failing).map(|item| item.is_ok()).collect::<Vec<_>>(), [true, true, false]);
}

/// A link in the last place is what the name stands for, not what it leads to.
#[test]
fn nothing_is_done_through_a_link_in_the_last_place() {
    let (dir, outside) = (real_scratch("last"), real_scratch("last-outside"));
    std::fs::write(outside.join("f"), b"theirs").unwrap();
    link_folder(&outside, &dir.join("link"));
    let folder = reach(&dir).unwrap();
    let link = named("link");
    assert_eq!(folder.look(link).unwrap().kind, Kind::Link);
    for refused in [folder.enter(link).unwrap_err(), folder.make(link, 0o700).unwrap_err()] {
        assert!(refused.to_string().contains(BEHIND_A_LINK), "{refused}");
    }
    for taken in [folder.make_new(link, 0o700).err(), folder.create(link, 0o600).err(), folder.create_part(link, 0o600).err()] {
        assert_eq!(taken.expect("taken").kind(), io::ErrorKind::AlreadyExists);
    }
    assert!(folder.open_file(link).unwrap_err().to_string().contains(NOT_A_FILE));
    let part = folder.create_part(named("part"), 0o600).unwrap();
    assert_eq!(folder.place(part, named("part"), link, false).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    folder.remove(link).unwrap();
    assert_eq!(all_names(&folder), ["part"]);

    // A link to a file, and one to nowhere, which a file made through it would
    // fill. On Windows they take a privilege.
    #[cfg(unix)]
    for (to, over) in [("f", b"theirs".to_vec()), ("none", vec![])] {
        std::os::unix::fs::symlink(outside.join(to), dir.join("link")).unwrap();
        assert_eq!(folder.create(link, 0o600).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(folder.open_file(link).unwrap_err().to_string().contains(NOT_A_FILE));
        let mut part = folder.create_part(named("new"), 0o600).unwrap();
        part.write_all(b"mine").unwrap();
        folder.place(part, named("new"), link, true).unwrap();
        assert_eq!((read(&folder, "link"), std::fs::read(outside.join(to)).unwrap_or_default()), ("mine".into(), over));
        folder.remove(link).unwrap();
    }
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    drop(folder);
    for dir in [dir, outside] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Everything in the folder, and nothing of what its links lead to. Also deeper than
/// a call within a call could go.
#[test]
fn a_folder_is_deleted_with_what_is_in_it_and_never_through_a_link() {
    let (dir, outside) = (real_scratch("all"), real_scratch("all-outside"));
    std::fs::write(outside.join("f"), b"theirs").unwrap();
    let folder = reach(&dir).unwrap();
    let top = folder.make_new(named("top"), 0o700).unwrap();
    let mut at = top.again().unwrap();
    for _ in 0..if cfg!(unix) { 300 } else { 60 } {
        put(&at, "f", "mine");
        at.make_new(named("b"), 0o700).unwrap();
        at = at.make_new(named("a"), 0o700).unwrap();
    }
    link_folder(&outside, &dir.join("top").join("link"));
    link_folder(&outside, &dir.join("top").join("a").join("link"));
    link_folder(&outside, &dir.join("link"));
    drop((top, at));
    for name in ["top", "link"] {
        delete_all(&folder, named(name)).unwrap();
    }
    assert_eq!((all_names(&folder), std::fs::read(outside.join("f")).unwrap()), (vec![], b"theirs".to_vec()));
    drop(folder);
    for dir in [dir, outside] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A link is moved itself, and what it leads to stays where it is.
#[test]
fn a_link_is_moved_and_not_what_it_leads_to() {
    let (dir, outside) = (real_scratch("move-link"), real_scratch("move-link-outside"));
    std::fs::write(outside.join("f"), b"theirs").unwrap();
    link_folder(&outside, &dir.join("link"));
    let folder = reach(&dir).unwrap();
    let sub = folder.make_new(named("sub"), 0o700).unwrap();
    folder.move_to(named("link"), &sub, named("moved")).unwrap();
    assert_eq!((all_names(&folder), sub.look(named("moved")).unwrap().kind), (vec!["sub".to_string()], Kind::Link));
    // Nothing is put where a link leads.
    put(&folder, "g", "mine");
    assert_eq!(folder.move_to(named("g"), &sub, named("moved")).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    sub.remove(named("moved")).unwrap();
    drop((folder, sub));
    for dir in [dir, outside] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Such as a colleague's inbox on a file server.
#[test]
fn a_folder_one_may_not_list_still_takes_files() {
    let dir = real_scratch("inbox");
    std::fs::create_dir(dir.join("in")).unwrap();
    let may_list = |may: bool| {
        #[cfg(unix)]
        std::fs::set_permissions(dir.join("in"), std::os::unix::fs::PermissionsExt::from_mode(if may { 0o700 } else { 0o300 })).unwrap();
        // Everybody, whatever that is called in the system's language.
        #[cfg(windows)]
        let rule: &[&str] = if may { &["/remove:d", "*S-1-1-0"] } else { &["/deny", "*S-1-1-0:(RD)"] };
        #[cfg(windows)]
        assert!(std::process::Command::new("icacls").arg(for_programs(&dir.join("in"))).args(rule).status().unwrap().success());
    };
    may_list(false);
    let folder = reach(&dir.join("in")).unwrap();
    // Windows refuses it to every account. Only an open "for backup" passes over that, which a
    // plain listing is (GitHub's CI runs with that right switched on) and this one is not. On
    // Unix root may list it.
    let listed = folder.names().and_then(|names| names.collect::<io::Result<Vec<_>>>()).is_ok();
    assert_eq!(listed, cfg!(unix) && std::fs::read_dir(dir.join("in")).is_ok());
    let mut part = folder.create_part(named("part"), 0o600).unwrap();
    part.write_all(b"mine").unwrap();
    folder.place(part, named("part"), named("f"), false).unwrap();
    folder.make_new(named("sub"), 0o700).unwrap().create(named("g"), 0o600).unwrap();
    assert_eq!(read(&folder, "f"), "mine");
    may_list(true);
    assert_eq!(all_names(&folder), ["f", "sub"]);
    drop(folder);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Whoever can write in the folder can put a file of their own in the part's
/// place. It is never given the name the user chose.
#[cfg(unix)]
#[test]
fn another_file_in_the_place_of_the_part_is_not_put_in_place() {
    let dir = real_scratch("part");
    let folder = reach(&dir).unwrap();
    put(&folder, "f", "before");
    for over in [true, false] {
        let part = folder.create_part(named("part"), 0o600).unwrap();
        folder.remove(named("part")).unwrap();
        assert!(folder.place(part.try_clone().unwrap(), named("part"), named("f"), over).unwrap_err().to_string().contains(system::ANOTHER_PART), "gone");
        put(&folder, "part", "theirs");
        assert!(folder.place(part, named("part"), named("f"), over).unwrap_err().to_string().contains(system::ANOTHER_PART), "another one");
        assert_eq!((read(&folder, "f"), read(&folder, "part")), ("before".into(), "theirs".into()));
        folder.remove(named("part")).unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// The folder is swapped for a link to another one, in one step and in a loop.
/// Files are made and put in place all the while, and none of them there.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn nothing_is_made_through_a_folder_swapped_in_a_loop() {
    use nix::fcntl::{renameat2, RenameFlags, AT_FDCWD};
    use std::sync::atomic::{AtomicBool, Ordering};
    let (base, outside) = (real_scratch("made"), real_scratch("made-outside"));
    let (dir, other) = (base.join("dir"), base.join("other"));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(outside.join("f"), b"theirs").unwrap();
    link_folder(&outside, &other);
    let root = Root::at(base.clone()).unwrap();
    let done = AtomicBool::new(false);
    let mut placed = [0; 2];
    std::thread::scope(|threads| {
        threads.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                renameat2(AT_FDCWD, &dir, AT_FDCWD, &other, RenameFlags::RENAME_EXCHANGE).unwrap();
            }
        });
        let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for n in 0..20_000 {
                // By its real path, or down from a folder the user chose.
                let way = n % 2;
                let Ok(folder) = (if way == 0 { reach(&dir) } else { super::folder(&root, &dir) }) else { continue };
                let part = folder.create_part(named("part"), 0o600).unwrap();
                folder.place(part, named("part"), named("f"), true).unwrap();
                folder.make(named("sub"), 0o700).unwrap();
                folder.remove(named("sub")).unwrap();
                placed[way] += 1;
            }
        }));
        done.store(true, Ordering::Relaxed);
        made.unwrap();
    });
    assert!(placed.iter().all(|n| *n > 100), "{placed:?}");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    assert_eq!(std::fs::read(outside.join("f")).unwrap(), b"theirs");
    for dir in [base, outside] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{short, with_a_letter_for};
