use std::env;
use std::fs;
use std::path::PathBuf;

use super::fixture::{Member, tar};
use super::*;
use crate::private_dir::PrivateDir;
use crate::runner::Output;
use crate::test_fakes::FakeRunner;

/// An archive on disk whose first bytes claim to be `.pkg.tar`.
struct Archive {
    _dir: PrivateDir,
    path: PathBuf,
}

fn archive(name: &str, bytes: &[u8]) -> Archive {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    let path = dir.path().join(name);
    fs::write(&path, bytes).expect("write");
    Archive { _dir: dir, path }
}

fn reply(status: i32, stdout: &[u8], stderr: &str) -> Result<Output, String> {
    Ok(Output {
        status,
        stdout: stdout.into(),
        stderr: stderr.into(),
    })
}

/// bsdcat hands out `stream`, then bsdtar lists `names`.
fn contents(stream: &[u8], names: &str) -> (Contents, FakeRunner) {
    let file = archive("a-1-1-any.pkg.tar", &tar(&[Member::file("x", b"")]));
    let replies = [reply(0, stream, ""), reply(0, names.as_bytes(), "")];
    let runner = FakeRunner::replying(replies);
    let wanted = |path: &str| path.ends_with("unit.service");
    (read(&file.path, &runner, &wanted), runner)
}

#[test]
fn hashes_every_file_and_keeps_the_text_asked_for() {
    let stream = tar(&[
        Member::dir("usr/"),
        Member::file("usr/unit.service", b"abc"),
        Member::file("usr/other", b"abc"),
    ]);
    let (found, runner) = contents(&stream, "usr/\nusr/unit.service\nusr/other\n");
    assert_eq!(found.failure, None);
    let [dir, unit, other] = &found.entries[..] else {
        panic!("{:?}", found.entries);
    };
    assert_eq!((dir.path.as_str(), dir.hash.as_str()), ("usr", ""));
    assert_eq!(unit.text.as_deref(), Some(&b"abc"[..]));
    assert_eq!(other.text, None);
    // The first bytes are kept either way: they tell a program from a script.
    assert_eq!(other.head.len(), other.size.min(4) as usize);
    assert!(unit.head.starts_with(b"abc"));
    assert!(unit.hash.starts_with("ba7816bf") && unit.hash == other.hash);
    let calls = runner.calls();
    assert_eq!((calls[0].program, calls[1].program), ("bsdcat", "bsdtar"));
    assert!(calls[0].env.contains(&("TAR_READER_OPTIONS".into(), None)));
}

#[test]
fn another_list_from_libarchive_is_refused() {
    let stream = tar(&[Member::file("a", b""), Member::file("b", b"")]);
    for names in ["a\n", "a\nc\n", "a\nb\nc\n"] {
        let (found, _) = contents(&stream, names);
        assert!(
            matches!(found.failure, Some(Failure::Malformed(_))),
            "{names:?}"
        );
    }
}

#[test]
fn what_the_walk_refuses_is_reported_with_what_it_saw() {
    let stream = tar(&[Member::file("a", b""), Member::new("dev", b'3')]);
    let (found, runner) = contents(&stream, "");
    assert!(matches!(found.failure, Some(Failure::Malformed(why)) if why.contains("type '3'")));
    assert_eq!(found.entries.len(), 1);
    assert_eq!(runner.calls().len(), 1);
}

#[test]
fn a_program_that_fails_leaves_the_archive_unchecked_or_malformed() {
    let file = archive("a-1-1-any.pkg.tar", &tar(&[Member::file("x", b"")]));
    let run = |replies: Vec<Result<Output, String>>| {
        read(&file.path, &FakeRunner::replying(replies), &|_| false).failure
    };
    let missing = run(vec![Err("bsdcat is not installed".into())]);
    assert!(matches!(missing, Some(Failure::Unchecked(why)) if why.contains("not installed")));
    let broken = run(vec![reply(1, &tar(&[]), "bsdcat: damaged")]);
    assert!(matches!(broken, Some(Failure::Malformed(why)) if why.contains("damaged")));
    let listing = run(vec![reply(0, &tar(&[]), ""), reply(1, b"", "bsdtar: no")]);
    assert!(matches!(listing, Some(Failure::Unchecked(why)) if why.contains("bsdtar: no")));
}

#[test]
fn junk_a_filter_would_skip_is_found_by_its_own_program() {
    let file = archive("a-1-1-any.pkg.tar.gz", b"\x1f\x8b..");
    let runner = FakeRunner::replying([reply(2, b"", "trailing garbage ignored")]);
    let found = read(&file.path, &runner, &|_| false);
    assert!(matches!(found.failure, Some(Failure::Malformed(why)) if why.contains("gzip -t")));
    assert_eq!(runner.calls()[0].program, "gzip");
}

#[test]
fn names_are_printable_and_never_alike() {
    assert_eq!(shown(b"a\nb\\c\xff\x1b"), "a\\u{a}b\\\\c\\xff\\u{1b}");
    assert_ne!(shown(b"a\xff"), shown(b"a\\xff"));
}

/// pacman records the files `.MTREE` lists, so bsdtar is asked for those too.
fn with_mtree(listed: &str) -> Contents {
    let members = [Member::file(".MTREE", b"packed"), Member::file("x", b"")];
    let file = archive("a-1-1-any.pkg.tar", &tar(&members));
    let replies = [
        reply(0, &tar(&members), ""),
        reply(0, b".MTREE\nx\n", ""),
        reply(0, listed.as_bytes(), ""),
    ];
    let runner = FakeRunner::replying(replies);
    read(&file.path, &runner, &|_| false)
}

#[test]
fn the_files_the_mtree_lists_must_be_those_the_archive_holds() {
    assert_eq!(with_mtree("./.PKGINFO\n./x\n").failure, None);
    for listed in ["./x\n./usr/bin/later\n", "./.PKGINFO\n", "/x\n"] {
        let failure = with_mtree(listed).failure;
        assert!(
            matches!(&failure, Some(Failure::Malformed(why)) if why.contains(".MTREE")),
            "{listed:?}: {failure:?}"
        );
    }
}
