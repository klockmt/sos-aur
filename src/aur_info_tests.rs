use std::fs;

use super::*;
use crate::private_dir::PrivateDir;
use crate::record::Record;
use crate::test_fakes::{FakeRecords, FakeRunner, rpc_reply};
use crate::verdict::Verdict;

const NOW: u64 = 2_000_000;

fn package(maintainer: Option<&str>, age: u64) -> AurPackage {
    AurPackage {
        name: "pkg".into(),
        base: "pkg".into(),
        maintainer: maintainer.map(String::from),
        last_modified: NOW - age,
        first_submitted: 1,
    }
}

fn messages(report: &Report) -> String {
    let findings = report.findings.iter().map(|finding| &finding.message);
    let notices = report.notices.iter().map(|notice| &notice.message);
    findings
        .chain(notices)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ")
}

fn assessed(maintainer: Option<&str>, recorded: Option<&str>) -> (Verdict, String) {
    let report = assess(&[package(maintainer, RECENT_SECONDS)], recorded, NOW);
    (report.verdict(), messages(&report))
}

#[test]
fn a_changed_or_missing_maintainer_is_suspicious() {
    let changed = assessed(Some("new"), Some("old"));
    assert_eq!(
        changed,
        (
            Verdict::Suspicious,
            "maintainer changed from old to new".into()
        )
    );
    assert_eq!(assessed(None, Some("old")).0, Verdict::Suspicious);
    assert_eq!(assessed(None, None).0, Verdict::Suspicious);
    assert_eq!(
        assessed(Some("same"), Some("same")),
        (Verdict::Clean, String::new())
    );
}

#[test]
fn the_first_time_and_a_recent_update_are_only_notices() {
    let first = assessed(Some("m"), None);
    assert_eq!(first.0, Verdict::Clean);
    assert!(first.1.contains("no maintainer recorded yet; it is m"));
    let fresh = assess(&[package(Some("m"), 3600)], Some("m"), NOW);
    assert_eq!(fresh.verdict(), Verdict::Clean);
    assert!(messages(&fresh).contains("less than 24 hours ago (1 h)"));
    assert_eq!(fresh.maintainer.as_deref(), Some("m"));
}

#[test]
fn a_package_the_rpc_does_not_know_is_suspicious() {
    let report = assess(&[], Some("m"), NOW);
    assert_eq!(report.verdict(), Verdict::Suspicious);
    assert_eq!(report.maintainer, None);
}

#[test]
fn split_package_names_come_from_srcinfo_without_the_hostile_ones() {
    let text = "pkgname = pkg\npkgname = pkg-doc\npkgname = --x\npkgname = a&b\n";
    assert_eq!(names("pkg", text), ["pkg", "pkg-doc"]);
}

fn check(runner: FakeRunner, records: FakeRecords, base: &str) -> Result<Report, CheckError> {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    fs::write(dir.path().join(".SRCINFO"), "pkgname = pkg\n").expect("write");
    let check = AurInfo {
        rpc: Rc::new(AurRpc::new(Rc::new(runner), "https://aur/rpc".into())),
        records: Rc::new(records),
        now: NOW,
    };
    check.check(&Recipe {
        clone_dir: dir.path(),
        package_base: base,
    })
}

#[test]
fn compares_with_the_recorded_maintainer() {
    let records = FakeRecords::default();
    let record = Record {
        maintainer: Some("old".into()),
        ..Record::default()
    };
    records.save("pkg", &record).expect("save");
    let runner = FakeRunner::answering(0, &rpc_reply("pkg", "pkg", Some("new"), 1));
    let report = check(runner, records, "pkg").expect("check");
    assert!(messages(&report).contains("from old to new"));
}

#[test]
fn an_unreadable_record_is_said_and_an_unreachable_aur_fails() {
    let records = FakeRecords::broken("corrupt");
    let runner = FakeRunner::answering(0, &rpc_reply("pkg", "pkg", Some("m"), 1));
    let report = check(runner, records, "pkg").expect("check");
    assert!(messages(&report).contains("nothing remembered counts: corrupt"));
    let down = FakeRunner::answering(7, "");
    assert!(check(down, FakeRecords::default(), "pkg").is_err());
    assert!(check(FakeRunner::default(), FakeRecords::default(), "-x").is_err());
}
