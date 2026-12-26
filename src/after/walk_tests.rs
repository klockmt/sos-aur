use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::private_dir::PrivateDir;

fn tree() -> PrivateDir {
    PrivateDir::create(&std::env::temp_dir()).expect("dir")
}

fn walked(path: &Path, depth: Depth) -> Walk {
    let mut walk = Walk::default();
    walk.place(path, depth, Reading::Hashed);
    walk
}

fn kind<'a>(walk: &'a Walk, path: &Path) -> &'a Kind {
    &walk.items.get(path).expect("item").kind
}

#[test]
fn records_files_by_hash_and_links_by_target_and_content() {
    let dir = tree();
    let root = dir.path();
    fs::write(root.join("file"), "x").expect("write");
    symlink("file", root.join("link")).expect("link");
    symlink("gone", root.join("dangling")).expect("link");
    let walk = walked(root, Depth::Tree);
    let hashed = Content::Hash(Sha256::digest(b"x").into());
    assert_eq!(kind(&walk, &root.join("file")), &Kind::File(hashed.clone()));
    let to_file = Kind::Link {
        to: "file".into(),
        file: Some(hashed),
    };
    assert_eq!(kind(&walk, &root.join("link")), &to_file);
    let dangling = Kind::Link {
        to: "gone".into(),
        file: None,
    };
    assert_eq!(kind(&walk, &root.join("dangling")), &dangling);
    assert_eq!(walk.unchecked, BTreeSet::new());
}

#[test]
fn reads_below_as_deep_as_asked_and_through_linked_directories() {
    let dir = tree();
    let root = dir.path().join("place");
    let outside = dir.path().join("dotfiles");
    fs::create_dir_all(root.join("sub")).expect("mkdir");
    fs::create_dir_all(&outside).expect("mkdir");
    fs::write(root.join("sub/deep"), "x").expect("write");
    fs::write(outside.join("conf"), "x").expect("write");
    symlink(&outside, root.join("linked")).expect("link");
    let whole = walked(&root, Depth::Tree);
    assert!(whole.items.contains_key(&root.join("sub/deep")));
    assert!(whole.items.contains_key(&root.join("linked/conf")));
    let flat = walked(&root, Depth::Flat);
    assert!(flat.items.contains_key(&root.join("sub")));
    assert!(!flat.items.contains_key(&root.join("sub/deep")));
    assert!(!flat.items.contains_key(&root.join("linked/conf")));
    assert_eq!(walked(&root, Depth::Entry).items.len(), 1);
    // The place itself may be a link to where the files are.
    symlink(&root, dir.path().join("alias")).expect("link");
    let aliased = walked(&dir.path().join("alias"), Depth::Flat);
    assert!(aliased.items.contains_key(&dir.path().join("alias/sub")));
}

#[test]
fn a_link_loop_and_one_directory_under_two_names_are_read_once() {
    let dir = tree();
    let root = dir.path().join("place");
    fs::create_dir(&root).expect("mkdir");
    fs::write(root.join("file"), "x").expect("write");
    symlink(&root, root.join("again")).expect("link");
    symlink(&root, dir.path().join("second")).expect("link");
    let mut walk = walked(&root, Depth::Tree);
    assert_eq!(walk.items.len(), 3, "{:?}", walk.items.keys());
    walk.place(&dir.path().join("second"), Depth::Tree, Reading::Hashed);
    assert_eq!(walk.items.len(), 4, "only the link itself is new");
}

#[test]
fn a_fifo_is_not_opened_and_odd_names_are_kept() {
    let dir = tree();
    let fifo = dir.path().join("fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.expect("mkfifo").success());
    let name = dir.path().join(OsStr::from_bytes(b"odd\xff\n\x1b"));
    fs::write(&name, "x").expect("write");
    let walk = walked(dir.path(), Depth::Tree);
    assert_eq!(kind(&walk, &fifo), &Kind::Special);
    assert!(walk.items.contains_key(&name));
    assert_eq!(hash(&fifo, 10).expect("no block"), None);
}

#[test]
fn what_cannot_be_read_is_told_apart_by_its_metadata() {
    let dir = tree();
    let secret = dir.path().join("secret");
    let closed = dir.path().join("closed");
    fs::write(&secret, "x").expect("write");
    fs::set_permissions(&secret, Permissions::from_mode(0o000)).expect("chmod");
    fs::create_dir(&closed).expect("mkdir");
    fs::set_permissions(&closed, Permissions::from_mode(0o000)).expect("chmod");
    let walk = walked(dir.path(), Depth::Tree);
    // Root reads everything, so this only holds for another user.
    if fs::read(&secret).is_err() {
        assert!(matches!(
            kind(&walk, &secret),
            Kind::File(Content::Sealed(_))
        ));
        assert!(matches!(kind(&walk, &closed), Kind::Closed(_)));
        let alone = walked(&closed, Depth::Entry);
        assert!(matches!(kind(&alone, &closed), Kind::Closed(_)));
        let under = walked(&closed.join("x"), Depth::Entry);
        assert!(under.items.is_empty());
        assert_eq!(under.unchecked.len(), 1, "{:?}", under.unchecked);
    }
}

#[test]
fn programs_and_large_files_are_compared_by_metadata() {
    let dir = tree();
    let large = dir.path().join("large");
    fs::write(&large, vec![0; MAX_HASHED as usize + 1]).expect("write");
    fs::write(dir.path().join("small"), "x").expect("write");
    let walk = walked(dir.path(), Depth::Tree);
    assert!(matches!(kind(&walk, &large), Kind::File(Content::Stamp(_))));
    let mut programs = Walk::default();
    programs.place(dir.path(), Depth::Flat, Reading::Stamped);
    let small = dir.path().join("small");
    assert!(matches!(
        kind(&programs, &small),
        Kind::File(Content::Stamp(_))
    ));
}

#[test]
fn an_overfull_place_is_said_not_silently_cut() {
    let dir = tree();
    for number in 0..=MAX_ENTRIES {
        fs::write(dir.path().join(format!("{number}")), "").expect("write");
    }
    let walk = walked(dir.path(), Depth::Flat);
    assert_eq!(walk.items.len(), MAX_ENTRIES + 1);
    let note = walk.unchecked.first().expect("note");
    assert!(note.contains("the rest was not looked at"), "{note}");
}

#[test]
fn an_absent_place_is_nothing() {
    let walk = walked(Path::new("/nonexistent/sos-aur"), Depth::Tree);
    assert!(walk.items.is_empty() && walk.unchecked.is_empty());
}
