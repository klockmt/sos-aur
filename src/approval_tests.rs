use super::*;
use crate::test_fakes::{FakeRecords, report};

fn memory<'a>(records: &'a FakeRecords, digest: &'a str) -> Memory<'a> {
    Memory {
        records,
        base: "pkg",
        digest,
    }
}

fn left(records: &FakeRecords, digest: &str, report: Report) -> usize {
    let (report, accepted) = memory(records, digest).uncovered(report);
    assert!(accepted <= 1);
    report.findings.len()
}

#[test]
fn a_yes_holds_for_that_finding_and_that_recipe_only() {
    let records = FakeRecords::default();
    let odd = report(Severity::Suspicious, "odd");
    assert_eq!(left(&records, "d1", odd.clone()), 1);
    memory(&records, "d1").answered(&odd).expect("save");
    assert_eq!(left(&records, "d1", odd.clone()), 0);
    assert_eq!(left(&records, "d2", odd.clone()), 1);
    let mut moved = odd.clone();
    moved.findings[0].detail = Some("another line".into());
    assert_eq!(left(&records, "d1", moved), 1);
    let worse = report(Severity::Dangerous, "odd");
    assert_eq!(left(&records, "d1", worse), 1);
}

#[test]
fn dangerous_and_unrememberable_findings_are_not_kept_from_an_answer() {
    let records = FakeRecords::default();
    let mut answered = report(Severity::Dangerous, "bad");
    let mut failed = report(Severity::Suspicious, "failed").findings.remove(0);
    failed.rememberable = false;
    answered.findings.push(failed);
    memory(&records, "d").answered(&answered).expect("save");
    let kept = records.stored("pkg").and_then(|record| record.answered);
    assert_eq!(kept.map(|kept| kept.findings.len()), Some(0));
}

#[test]
fn yeses_for_one_recipe_add_up() {
    let records = FakeRecords::default();
    for message in ["one", "two"] {
        let found = report(Severity::Suspicious, message);
        memory(&records, "d").answered(&found).expect("save");
    }
    assert_eq!(left(&records, "d", report(Severity::Suspicious, "one")), 0);
    let found = report(Severity::Suspicious, "three");
    memory(&records, "other").answered(&found).expect("save");
    assert_eq!(left(&records, "d", report(Severity::Suspicious, "one")), 1);
}

#[test]
fn a_block_is_kept_as_shown() {
    let records = FakeRecords::default();
    let bad = report(Severity::Dangerous, "bad");
    memory(&records, "d").blocked(&bad).expect("save");
    let kept = records.stored("pkg").and_then(|record| record.blocked);
    let expected = Approval {
        digest: "d".into(),
        findings: bad.findings.clone(),
    };
    assert_eq!(kept, Some(expected));
    assert_eq!(left(&records, "d", bad), 1, "a block allows nothing");
}

#[test]
fn an_allowance_covers_the_block_for_its_digest_only() {
    let records = FakeRecords::default();
    assert_eq!(allow(&records, "pkg"), Ok(None));
    let bad = report(Severity::Dangerous, "bad");
    memory(&records, "d1").blocked(&bad).expect("save");
    assert!(allow(&records, "pkg").expect("allow").is_some());
    assert_eq!(left(&records, "d1", bad.clone()), 0);
    assert_eq!(left(&records, "d2", bad), 1);
    let another = report(Severity::Dangerous, "another");
    assert_eq!(left(&records, "d1", another), 1);
}

#[test]
fn admission_records_the_maintainer_and_ends_the_block() {
    for records in [FakeRecords::default(), FakeRecords::broken("corrupt")] {
        memory(&records, "d")
            .blocked(&report(Severity::Dangerous, "bad"))
            .expect("save");
        admitted(&records, "pkg", Some("m".into())).expect("save");
        admitted(&records, "pkg", None).expect("an orphan keeps the last one");
        let expected = Record {
            maintainer: Some("m".into()),
            ..Record::default()
        };
        assert_eq!(records.stored("pkg"), Some(expected));
    }
}
