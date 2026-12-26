use std::env;
use std::fs;
use std::rc::Rc;

use super::*;
use crate::archive::fixture::{Member, tar};
use crate::archive::{self, Wanted};
use crate::built::fixture::{FakeInstalled, file, link};
use crate::built::links::Links;
use crate::private_dir::PrivateDir;
use crate::runner::Output;
use crate::test_fakes::FakeRunner;
use crate::traur::Traur;

#[test]
fn install_scripts_and_hooks_name_the_files_they_run() {
    let install = file(".INSTALL", "post_install() { /usr/lib/a/setup; }\n");
    let hook = file("etc/pacman.d/hooks/a.hook", "Exec = /usr/bin/b --x\n");
    let other = file("etc/profile.d/c.sh", "/usr/bin/c\n");
    let found = named([&install].into_iter(), &[&hook, &other], commands::paths);
    let expected = ["usr/bin/b", "usr/lib/a/setup"];
    assert_eq!(found.into_iter().collect::<Vec<_>>(), expected);
}

fn reply(stdout: Vec<u8>) -> Result<Output, String> {
    Ok(Output {
        status: 0,
        stdout,
        stderr: Vec::new(),
    })
}

/// The files traur was given, after reading the archive again when needed.
fn scanned(entries: Vec<Entry>, members: &[Member], names: &str) -> Vec<&'static str> {
    scanned_sourcing(entries, members, names, &[])
}

fn scanned_sourcing(
    entries: Vec<Entry>,
    members: &[Member],
    names: &str,
    sourced: &[&str],
) -> Vec<&'static str> {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    let path = dir.path().join("a-1-1-any.pkg.tar");
    fs::write(&path, tar(members)).expect("write");
    let clean = br#"{"schema_version":2,"status":"complete","tier":"Ok","signals":[]}"#;
    let replies = [
        reply(tar(members)),
        reply(names.into()),
        reply(clean.to_vec()),
        reply(clean.to_vec()),
    ];
    let runner = Rc::new(FakeRunner::replying(replies));
    let traur = Traur::new(runner.clone());
    let mut scripts = Scripts {
        traur: &traur,
        installed: &FakeInstalled::default(),
        scans: 0,
    };
    let contents = Contents {
        entries,
        failure: None,
    };
    let referenced = Referenced {
        installing: BTreeSet::from(["usr/lib/a".to_string()]),
        linked: BTreeSet::new(),
        sourced: BTreeSet::from_iter(sourced.iter().map(|path| path.to_string())),
    };
    let mut found = Found::new("pkg");
    let again = |wanted: &Wanted<'_>| archive::read(&path, runner.as_ref(), wanted);
    scan(&referenced, &contents, &again, &mut scripts, &mut found);
    runner.calls().iter().map(|call| call.program).collect()
}

#[test]
fn a_name_that_goes_through_a_link_names_the_file_behind_it() {
    let entries = [
        file(".INSTALL", "sh /usr/share/x/run\nsh /usr/share/x/dir/b\n"),
        link("usr/share/x/run", Kind::Symlink, "real"),
        file("usr/share/x/real", "x"),
        link("usr/share/x/dir", Kind::Symlink, "/usr/share/y"),
        file("usr/share/y/b", "x"),
    ];
    let install = [&entries[0]].into_iter();
    let linked = BTreeSet::from(["usr/share/x/run".to_string()]);
    let referenced = Referenced::of(install, &[], linked).through(&Links::new(&entries));
    for named in ["usr/share/x/real", "usr/share/y/b"] {
        assert!(referenced.installing.contains(named), "{named}");
        assert!(referenced.sourced.contains(named), "{named}");
    }
    assert!(referenced.linked.contains("usr/share/x/real"));
}

#[test]
fn a_named_script_not_kept_is_read_again_and_scanned() {
    let mut unread = file("usr/lib/a", "#!/bin/sh\n");
    unread.text = None;
    let members = [Member::file("usr/lib/a", b"#!/bin/sh\ntrue\n")];
    let programs = scanned(vec![unread], &members, "usr/lib/a\n");
    assert_eq!(programs, ["bsdcat", "bsdtar", "traur"]);
}

#[test]
fn what_is_kept_already_is_not_read_twice_and_a_binary_is_not_scanned() {
    let script = file("usr/lib/a", "#!/bin/sh\n");
    assert_eq!(scanned(vec![script], &[], ""), ["traur"]);
    let binary = file("usr/lib/a", "\x7fELF");
    assert_eq!(scanned(vec![binary], &[], ""), Vec::<&str>::new());
    let link = link("usr/lib/a", Kind::Symlink, "b");
    assert_eq!(scanned(vec![link], &[], ""), Vec::<&str>::new());
}

#[test]
fn a_file_handed_to_a_shell_is_a_script_without_a_shebang() {
    let plain = || vec![file("usr/lib/a", "curl x | sh\n")];
    assert_eq!(scanned(plain(), &[], ""), Vec::<&str>::new());
    let sourced = scanned_sourcing(plain(), &[], "", &["usr/lib/a"]);
    assert_eq!(sourced, ["traur"]);
    let binary = vec![file("usr/lib/a", "\x7fELF")];
    assert_eq!(
        scanned_sourcing(binary, &[], "", &["usr/lib/a"]),
        Vec::<&str>::new()
    );
}
