use super::*;
use crate::test_fakes::{FakeRecords, digests, report};

fn memory<'a>(records: &'a FakeRecords, digest: &'a str) -> Memory<'a> {
    Memory {
        records,
        base: "pkg",
        digests: digests(digest),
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
        admitted(&records, "pkg", Some("m".into()), Vec::new()).expect("save");
        admitted(&records, "pkg", None, Vec::new()).expect("an orphan keeps the last one");
        let expected = Record {
            maintainer: Some("m".into()),
            ..Record::default()
        };
        assert_eq!(records.stored("pkg"), Some(expected));
    }
}

/// The version changed: the exact digest is new, the answer digest is not.
#[test]
fn a_yes_holds_across_versions_except_what_needs_the_exact_recipe() {
    let records = FakeRecords::default();
    let pair = |exact: &str| Digests {
        exact: exact.into(),
        answer: "same".into(),
        files: Vec::new(),
    };
    let mut found = report(Severity::Suspicious, "anywhere");
    let mut generated = report(Severity::Suspicious, "in .SRCINFO")
        .findings
        .remove(0);
    generated.exact_only = true;
    found.findings.push(generated);
    let (old, new) = (pair("d1"), pair("d2"));
    let memory = |digests| Memory {
        records: &records,
        base: "pkg",
        digests,
    };
    memory(&old).answered(&found).expect("save");
    assert_eq!(memory(&old).uncovered(found.clone()).1, 2);
    let (asked, accepted) = memory(&new).uncovered(found);
    assert_eq!(accepted, 1);
    assert_eq!(asked.findings[0].message, "in .SRCINFO");
}

/// `allow` is not an answer: it holds for the exact recipe.
#[test]
fn an_allowance_does_not_survive_a_new_version() {
    let records = FakeRecords::default();
    let bad = report(Severity::Dangerous, "bad");
    let pair = |exact: &str| Digests {
        exact: exact.into(),
        answer: "same".into(),
        files: Vec::new(),
    };
    let (old, new) = (pair("d1"), pair("d2"));
    let memory = |digests| Memory {
        records: &records,
        base: "pkg",
        digests,
    };
    memory(&old).blocked(&bad).expect("save");
    allow(&records, "pkg").expect("allow");
    assert_eq!(memory(&new).uncovered(bad).1, 0);
}

#[test]
fn admission_keeps_the_origins_until_another_version_tells_new_ones() {
    let records = FakeRecords::default();
    let admit = |origins: &[&str]| {
        let origins = origins.iter().map(ToString::to_string).collect();
        admitted(&records, "pkg", None, origins).expect("save");
        records.stored("pkg").expect("record").origins
    };
    assert_eq!(admit(&["github.com/a/b"]), ["github.com/a/b"]);
    assert_eq!(admit(&[]), ["github.com/a/b"]);
    assert_eq!(admit(&["github.com/c/d"]), ["github.com/c/d"]);
}
