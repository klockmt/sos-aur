use std::os::unix::fs::symlink;

use super::*;
use crate::private_dir::PrivateDir;

fn clone_with(files: &[&str]) -> PrivateDir {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    for file in files {
        let path = dir.path().join(file);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(path, "x").expect("write");
    }
    dir
}

#[test]
fn a_created_git_directory_is_removed_again() {
    let dir = clone_with(&["PKGBUILD"]);
    let guard = Guard::before(dir.path(), &[]).expect("before");
    assert_eq!(guard.git(), GitEntry::Directory);
    fs::create_dir(dir.path().join(".git")).expect("as bwrap does");
    guard.after().expect("after");
    assert!(!dir.path().join(".git").exists());
}

#[test]
fn an_existing_git_stays_and_a_linked_one_is_refused() {
    let dir = clone_with(&["PKGBUILD", ".git/HEAD"]);
    let guard = Guard::before(dir.path(), &[]).expect("before");
    guard.after().expect("after");
    assert!(dir.path().join(".git/HEAD").exists());
    let linked = clone_with(&[]);
    symlink("/tmp", linked.path().join(".git")).expect("link");
    assert!(Guard::before(linked.path(), &[]).is_err());
}

#[test]
fn a_recipe_file_turned_into_something_else_is_removed_and_reported() {
    let dir = clone_with(&["PKGBUILD", ".SRCINFO", "keys/pgp/a.asc"]);
    let recipe = ["keys/pgp/a.asc".to_string()];
    let guard = Guard::before(dir.path(), &recipe).expect("before");
    let pkgbuild = dir.path().join("PKGBUILD");
    fs::remove_file(&pkgbuild).expect("remove");
    symlink("/etc/passwd", &pkgbuild).expect("link");
    fs::remove_dir_all(dir.path().join("keys")).expect("remove");
    symlink("/etc", dir.path().join("keys")).expect("link");
    let why = guard.after().expect_err("changed").to_string();
    assert!(
        why.contains("PKGBUILD") && why.contains("keys/pgp/a.asc"),
        "{why}"
    );
    assert!(fs::symlink_metadata(&pkgbuild).is_err());
    assert!(fs::symlink_metadata(dir.path().join("keys")).is_err());
}

#[test]
fn edits_removals_and_new_files_are_fine() {
    let dir = clone_with(&["PKGBUILD", "patch"]);
    let guard = Guard::before(dir.path(), &[]).expect("before");
    fs::write(dir.path().join("PKGBUILD"), "pkgver=2").expect("write");
    fs::remove_file(dir.path().join("patch")).expect("remove");
    fs::create_dir(dir.path().join("src")).expect("src");
    symlink("/tmp", dir.path().join("new-link")).expect("link");
    guard.after().expect("after");
}

#[test]
fn a_link_the_recipe_ships_is_left_alone() {
    let dir = clone_with(&["PKGBUILD"]);
    symlink("PKGBUILD", dir.path().join(".SRCINFO")).expect("link");
    let guard = Guard::before(dir.path(), &[]).expect("before");
    guard.after().expect("after");
    assert!(fs::symlink_metadata(dir.path().join(".SRCINFO")).is_ok());
}
