use super::*;
use crate::built::fixture::{entry, file, link};

fn faults_of(mut entries: Vec<Entry>) -> Vec<String> {
    entries.push(file(".PKGINFO", "pkgname = a\n"));
    faults(&entries)
}

fn usr() -> Entry {
    entry("usr", Kind::Directory)
}

fn one(entries: Vec<Entry>, expected: &str) {
    let found = faults_of(entries);
    assert!(
        found.len() == 1 && found[0].contains(expected),
        "{expected}: {found:?}"
    );
}

#[test]
fn what_makepkg_writes_has_no_fault() {
    let entries = vec![
        file(".BUILDINFO", ""),
        file(".MTREE", ""),
        file(".INSTALL", ""),
        file(".CHANGELOG", ""),
        entry("usr", Kind::Directory),
        file("usr/a", "a"),
        link("usr/b", Kind::Hardlink, "usr/a"),
        link("usr/c", Kind::Symlink, "/etc"),
        file("usr/.hidden", ""),
    ];
    assert_eq!(faults_of(entries), Vec::<String>::new());
}

#[test]
fn names_that_could_land_elsewhere() {
    for name in [
        "/etc/a",
        "usr/../../etc/a",
        "usr//a",
        "usr/./a",
        "./.INSTALL",
        "..",
    ] {
        let found = faults_of(vec![file(name, "")]);
        assert!(!found.is_empty(), "{name}");
    }
    one(vec![file(".config", "")], "pacman would skip");
    one(
        vec![link(".INSTALL", Kind::Symlink, "/tmp/x")],
        "not a plain file",
    );
}

#[test]
fn a_name_stored_twice_and_anything_under_a_link_or_file() {
    let twice = vec![usr(), file("usr/a", "1"), file("usr/a", "2")];
    one(twice, "stored twice");
    let under_link = vec![
        usr(),
        link("usr/x", Kind::Symlink, "/etc"),
        file("usr/x/passwd", ""),
    ];
    one(under_link, "stored under usr/x");
    let link_after = vec![usr(), file("usr/y/z", ""), file("usr/y", "")];
    one(link_after, "stored under usr/y");
}

#[test]
fn a_hard_link_to_a_file_outside_or_later() {
    let outside = vec![usr(), link("usr/s", Kind::Hardlink, "/etc/shadow")];
    one(outside, "hard link");
    let later = vec![
        usr(),
        link("usr/b", Kind::Hardlink, "usr/a"),
        file("usr/a", ""),
    ];
    one(later, "hard link");
    let to_link = vec![
        usr(),
        link("usr/l", Kind::Symlink, "x"),
        link("usr/h", Kind::Hardlink, "usr/l"),
    ];
    one(to_link, "hard link");
}

#[test]
fn an_archive_without_metadata() {
    let found = faults(&[usr(), file("usr/a", "")]);
    assert_eq!(found, ["there is no .PKGINFO"]);
}

#[test]
fn a_control_character_in_a_name_is_a_fault() {
    // pacman's database holds one name per line: this one would claim usr/b.
    one(
        vec![usr(), file("usr/a\nusr/b", "x")],
        "a control character",
    );
    one(vec![usr(), file("usr/a\r", "x")], "a control character");
}

#[test]
fn a_member_without_its_directories_would_replace_a_link_with_one() {
    let entries = vec![entry("usr", Kind::Directory), file("usr/share/x", "x")];
    one(entries, "no directory entry for usr/share: usr/share/x");
    one(vec![file("lib64/x", "x")], "no directory entry for lib64");
}
