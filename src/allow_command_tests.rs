use std::rc::Rc;

use super::*;
use crate::approval::Memory;
use crate::test_fakes::{FakeRecords, FakeRunner, digests, report, rpc_reply};
use crate::verdict::Severity;

fn blocked(base: &str) -> FakeRecords {
    let records = FakeRecords::default();
    let memory = Memory {
        records: &records,
        base,
        digests: digests("0123456789abcdef"),
    };
    let mut found = report(Severity::Dangerous, "bad");
    let mut failed = report(Severity::Suspicious, "failed").findings.remove(0);
    failed.rememberable = false;
    found.findings.push(failed);
    memory.blocked(&found).expect("save");
    records
}

fn rpc(runner: FakeRunner) -> AurRpc {
    AurRpc::new(Rc::new(runner), "https://aur/rpc".into())
}

#[test]
fn allows_what_was_shown_once_and_says_what_it_was() {
    let records = blocked("pkg");
    let offline = rpc(FakeRunner::default());
    let lines = allow("pkg", &records, &offline).expect("allow").join("\n");
    assert!(lines.contains("bad"), "{lines}");
    assert!(lines.contains("detail of bad"), "{lines}");
    assert!(lines.contains("recipe 0123456789ab only"), "{lines}");
    assert!(lines.contains("`traur allow pkg`"), "{lines}");
    let record = records.stored("pkg").expect("record");
    let allowed = record.allowed.expect("allowed");
    assert_eq!(allowed.digest, "0123456789abcdef");
    assert_eq!(allowed.findings.len(), 1, "a failed check is not allowed");
    assert_eq!(record.blocked, None);
}

#[test]
fn refuses_when_nothing_was_blocked() {
    let records = FakeRecords::default();
    let known = rpc(FakeRunner::answering(0, &rpc_reply("pkg", "pkg", None, 1)));
    let error = allow("pkg", &records, &known).expect_err("nothing");
    assert!(error.contains("sos-aur check pkg"), "{error}");
    assert_eq!(records.stored("pkg"), None);
    let down = rpc(FakeRunner::answering(7, ""));
    assert!(allow("pkg", &records, &down).is_err());
}

#[test]
fn finds_the_block_of_a_split_package_through_its_base() {
    let records = blocked("base");
    let known = rpc(FakeRunner::answering(
        0,
        &rpc_reply("part", "base", None, 1),
    ));
    assert!(allow("part", &records, &known).is_ok());
    let record = records.stored("base").expect("record");
    assert!(record.allowed.is_some());
}

#[test]
fn a_hostile_name_or_a_broken_record_is_refused() {
    let offline = rpc(FakeRunner::default());
    let records = blocked("pkg");
    assert!(allow("../pkg", &records, &offline).is_err());
    assert!(allow("-h", &records, &offline).is_err());
    let broken = FakeRecords::broken("corrupt");
    assert_eq!(allow("pkg", &broken, &offline), Err("corrupt".into()));
}
