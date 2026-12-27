use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::private_dir::PrivateDir;
use crate::verdict::Severity;

fn started(no_confirm: bool) -> (PrivateDir, Session) {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("session dir");
    let session = Session::start(dir.path(), no_confirm).expect("start");
    (dir, session)
}

#[test]
fn reopening_keeps_the_noconfirm_answer() {
    for no_confirm in [true, false] {
        let (dir, _) = started(no_confirm);
        let reopened = Session::open(dir.path()).expect("open");
        assert_eq!(reopened.no_confirm(), no_confirm);
    }
}

#[test]
fn a_missing_or_unprepared_directory_does_not_open() {
    assert!(Session::open(Path::new("/nonexistent/session")).is_err());
    let empty = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    assert!(Session::open(empty.path()).is_err());
}

#[test]
fn a_directory_others_can_enter_does_not_open() {
    let (dir, _) = started(false);
    fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).expect("chmod");
    assert!(Session::open(dir.path()).is_err());
}

#[test]
fn a_tampered_state_file_does_not_open() {
    let (dir, _) = started(false);
    fs::write(dir.path().join("noconfirm"), "maybe").expect("write");
    assert!(Session::open(dir.path()).is_err());
}

#[test]
fn remembers_decisions_per_clone_directory() {
    let (_dir, session) = started(false);
    let good = Path::new("/clone/good");
    let bad = Path::new("/clone/bad");
    assert_eq!(session.decision(good).expect("read"), None);
    session
        .record_decision(good, Decision::Approved)
        .expect("write");
    session
        .record_decision(bad, Decision::Rejected)
        .expect("write");
    assert_eq!(
        session.decision(good).expect("read"),
        Some(Decision::Approved)
    );
    assert_eq!(
        session.decision(bad).expect("read"),
        Some(Decision::Rejected)
    );
}

#[test]
fn a_decision_for_another_directory_or_garbled_is_an_error() {
    let (dir, session) = started(false);
    session
        .record_decision(Path::new("/clone/good"), Decision::Approved)
        .expect("write");
    assert!(session.decision(Path::new("/other/good")).is_err());
    fs::write(dir.path().join("decisions/good"), "yes\n/clone/good").expect("write");
    assert!(session.decision(Path::new("/clone/good")).is_err());
    assert!(session.decision(Path::new("/")).is_err());
}

#[test]
fn remembers_the_listing() {
    let (_dir, session) = started(false);
    let base = Path::new("/clone/good");
    assert_eq!(session.listing(base).expect("read"), None);
    session
        .record_listing(base, b"/a-1-1-any.pkg\n/a-debug-1-1-any.pkg\n")
        .expect("write");
    let listed = session.listing(base).expect("read").expect("present");
    assert_eq!(
        listed,
        [
            Path::new("/a-1-1-any.pkg"),
            Path::new("/a-debug-1-1-any.pkg"),
        ]
    );
}

#[test]
fn skips_accumulate_and_cannot_forge_lines() {
    let (_dir, session) = started(false);
    assert!(session.skips().expect("none").is_empty());
    session
        .record_skip("bad", "one\nfake\tline")
        .expect("write");
    session.record_skip("worse", "two").expect("write");
    let skips = session.skips().expect("read");
    assert_eq!(skips.len(), 2);
    assert_eq!(skips[0].reason, "one\\u{a}fake\\u{9}line");
    assert_eq!(skips[1].package_base, "worse");
}

#[test]
fn keeps_the_aur_urls_and_pending_maintainers_and_origins() {
    let (dir, session) = started(false);
    assert!(session.aur().is_err(), "the shim did not say");
    let urls = AurUrls {
        git: "https://g".into(),
        rpc: "https://r?a=1".into(),
    };
    session.record_aur(&urls).expect("write");
    assert_eq!(session.aur().expect("read"), urls);
    fs::write(dir.path().join("aur"), "one line").expect("write");
    assert!(session.aur().is_err());
    let clone = Path::new("/clone/good");
    assert_eq!(session.maintainer(clone).expect("read"), None);
    session.record_maintainer(clone, "someone").expect("write");
    let found = session.maintainer(clone).expect("read");
    assert_eq!(found.as_deref(), Some("someone"));
    assert!(session.origins(clone).expect("read").is_empty());
    let origins = ["github.com/o/r".to_string(), "key:AB".to_string()];
    session.record_origins(clone, &origins).expect("write");
    assert_eq!(session.origins(clone).expect("read"), origins);
}

#[test]
fn keeps_the_recipe_files_and_what_the_recipe_stage_found() {
    let (_dir, session) = started(false);
    let clone = Path::new("/x/pkg");
    assert_eq!(session.said(clone).expect("said"), []);
    let digests = Digests {
        exact: "e".into(),
        answer: "a".into(),
        files: vec![("a\nb".into(), "f".into())],
    };
    session.record_digests(clone, &digests).expect("record");
    assert_eq!(session.digests(clone).expect("read"), Some(digests));
    let said = crate::test_fakes::report(Severity::Suspicious, "m").findings;
    session.record_said(clone, &said).expect("record");
    assert_eq!(session.said(clone).expect("read"), said);
}

#[test]
fn keeps_the_answers_given_to_this_run_as_one_chain() {
    let (dir, session) = started(false);
    let at = Path::new("/clones/pkg");
    let states = || session.answers().expect("answers")["pkg"].clone();
    session.record_answer(at, [1; 32], [2; 32]).expect("record");
    session.record_answer(at, [2; 32], [3; 32]).expect("record");
    assert_eq!(states(), [[1; 32], [2; 32], [3; 32]]);
    // Written by someone else in between: what came before is not ours.
    session.record_answer(at, [7; 32], [8; 32]).expect("record");
    assert_eq!(states(), [[7; 32], [8; 32]]);
    fs::write(dir.path().join("answers/pkg"), [1; 40]).expect("cut");
    assert!(session.answers().is_err());
}
