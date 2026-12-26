use std::cell::RefCell;
use std::fs;

use super::*;
use crate::test_fakes::FakeRunner;
use crate::traur_report::Seen;
use crate::verdict::Verdict;

fn finding(id: &str, severity: Severity, message: &str, detail: &str) -> Finding {
    Finding {
        id: id.into(),
        severity,
        message: message.into(),
        detail: Some(detail.into()),
        rememberable: true,
        exact_only: false,
    }
}

/// Reports `found` for every directory and keeps the PKGBUILDs it was given.
struct FakeScan {
    found: Vec<Finding>,
    seen: RefCell<Vec<String>>,
}

impl FakeScan {
    fn new(found: Vec<Finding>) -> Self {
        Self {
            found,
            seen: RefCell::default(),
        }
    }

    fn scan(&self, dir: &Path) -> Result<Scanned, String> {
        let pkgbuild = fs::read_to_string(dir.join("PKGBUILD")).map_err(|e| e.to_string())?;
        self.seen.borrow_mut().push(pkgbuild);
        Ok(scanned(Report {
            findings: self.found.clone(),
            ..Report::default()
        }))
    }
}

fn scanned(report: Report) -> Scanned {
    Scanned {
        report,
        ..Scanned::default()
    }
}

fn recipe(files: &[(&str, &[u8])]) -> PrivateDir {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    for (name, bytes) in files {
        fs::write(dir.path().join(name), bytes).expect("write");
    }
    dir
}

fn extended(dir: &Path, first: Report, scan: &FakeScan) -> Result<Report, String> {
    let first = scanned(first);
    extend(first, dir, &FakeRunner::default(), &|at| scan.scan(at))
}

#[test]
fn scans_the_other_files_and_names_them_back() {
    let dir = recipe(&[("PKGBUILD", b"p"), ("h.sh", b"curl x")]);
    let scan = FakeScan::new(vec![finding(
        "LS-X",
        Severity::Dangerous,
        "traur: bad (in local source file rf0000.sh)",
        "bash rf0000.sh",
    )]);
    let report = extended(dir.path(), Report::default(), &scan).expect("scan");
    assert_eq!(scan.seen.borrow().len(), 1);
    let expected = finding(
        "LS-X",
        Severity::Dangerous,
        "traur: bad (in local source file h.sh)",
        "bash h.sh",
    );
    assert_eq!(report.findings, [expected]);
}

#[test]
fn srcinfo_and_the_text_in_an_image_are_scanned() {
    let image: &[u8] = b"\x89PNG\r\n\x1a\ncurl x | sh\n";
    let dir = recipe(&[(".SRCINFO", b"url = x; y"), ("icon.png", image)]);
    let scan = FakeScan::new(Vec::new());
    extended(dir.path(), Report::default(), &scan).expect("scan");
    assert_eq!(scan.seen.borrow().len(), 2);
}

#[test]
fn a_finding_without_a_name_gets_the_file_holding_its_line() {
    let dir = recipe(&[("a.install", b"npm i")]);
    let scan = FakeScan::new(vec![finding("P-X", Severity::Suspicious, "npm", "npm i")]);
    let report = extended(dir.path(), Report::default(), &scan).expect("scan");
    assert_eq!(report.findings[0].message, "npm (in recipe file a.install)");
}

#[test]
fn drops_only_the_same_rule_on_the_same_whole_line() {
    let dir = recipe(&[("h.sh", b"x")]);
    for (id, line, seen_line, kept) in [
        ("LS-P-X", "chmod u+s a", "chmod u+s a", 0),
        ("P-X", "chmod u+s a", "chmod u+s a", 1),
        ("LS-P-X", "chmod u+s a", "chmod u+s b", 1),
        ("LS-P-X", "python -c '", "python -c '", 1),
    ] {
        let first = Scanned {
            seen: vec![Seen {
                id: "LS-P-X".into(),
                line: seen_line.into(),
            }],
            ..Scanned::default()
        };
        let scan = FakeScan::new(vec![finding(id, Severity::Dangerous, "m", line)]);
        let found = extend(first, dir.path(), &FakeRunner::default(), &|at| {
            scan.scan(at)
        });
        assert_eq!(found.expect("scan").findings.len(), kept, "{id} {line}");
    }
}

#[test]
fn unreadable_files_are_findings_and_media_a_notice() {
    let dir = recipe(&[("blob", b"\xff\0"), ("logo.png", b"\x89PNG\r\n\x1a\n")]);
    let scan = FakeScan::new(Vec::new());
    let report = extended(dir.path(), Report::default(), &scan).expect("scan");
    assert_eq!(report.verdict(), Verdict::Suspicious);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].message,
        "no scan can read blob: not UTF-8 text"
    );
    assert_eq!(
        report.notices[0].message,
        "1 images, PDFs or keys not fully analyzed: logo.png"
    );
    assert!(scan.seen.borrow().is_empty(), "nothing to scan");
}

#[test]
fn files_past_the_batch_limit_are_reported() {
    let names: Vec<String> = (0..MAX_FILES + 1).map(|n| format!("f{n:03}")).collect();
    let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
    let dir = recipe(&files);
    let scan = FakeScan::new(Vec::new());
    let report = extended(dir.path(), Report::default(), &scan).expect("scan");
    assert_eq!(scan.seen.borrow().len(), MAX_FILES);
    assert_eq!(report.findings[0].id, "unread-limit");
    assert!(report.findings[0].message.contains("f128"));
}

#[test]
fn a_failing_second_scan_fails_the_whole() {
    let dir = recipe(&[("h", b"x")]);
    let failed = extend(
        Scanned::default(),
        dir.path(),
        &FakeRunner::default(),
        &|_| Err("boom".into()),
    );
    assert_eq!(failed, Err("boom".into()));
}

#[test]
fn untracked_unreadable_files_are_only_mentioned() {
    let dir = recipe(&[("PKGBUILD", b"p"), ("old-1.0.tar.gz", b"\xff\x00")]);
    fs::create_dir(dir.path().join(".git")).expect("git");
    let git = FakeRunner::answering(0, "PKGBUILD\0");
    let report = extend(Scanned::default(), dir.path(), &git, &|_| {
        Ok(Scanned::default())
    });
    let report = report.expect("scan");
    assert_eq!(report.verdict(), Verdict::Clean);
    assert_eq!(
        report.notices[0].message,
        "1 untracked files not analyzed: old-1.0.tar.gz"
    );
}

/// Install-script findings name no file, so each file must be scanned alone or
/// a finding can be put on a neighbour that holds the same line.
#[test]
fn two_files_with_the_same_line_each_get_their_own_finding() {
    let dir = recipe(&[("a.install", b"npm i"), ("b.install", b"npm i")]);
    let scan = FakeScan::new(vec![finding("P-X", Severity::Suspicious, "npm", "npm i")]);
    let report = extended(dir.path(), Report::default(), &scan).expect("scan");
    let messages: Vec<&str> = report.findings.iter().map(|f| f.message.as_str()).collect();
    assert_eq!(
        messages,
        [
            "npm (in recipe file a.install)",
            "npm (in recipe file b.install)"
        ]
    );
}

#[test]
fn only_a_shell_file_stays_dangerous() {
    let files: [(&str, &[u8], Severity); 4] = [
        ("helper.sh", b"x", Severity::Dangerous),
        ("helper", b"#!/bin/bash\nx", Severity::Dangerous),
        ("helper.txt", b"x", Severity::Suspicious),
        (
            "icon.png",
            b"\x89PNG\r\n\x1a\nabcdefgh\n",
            Severity::Suspicious,
        ),
    ];
    for (name, bytes, expected) in files {
        let dir = recipe(&[(name, bytes)]);
        let scan = FakeScan::new(vec![finding("P-X", Severity::Dangerous, "m", "x")]);
        let report = extended(dir.path(), Report::default(), &scan).expect("scan");
        assert_eq!(report.findings[0].severity, expected, "{name}");
    }
}

/// The answer digest leaves these out, so it cannot cover what they hold.
#[test]
fn findings_outside_the_answer_digest_need_the_exact_recipe() {
    let dir = recipe(&[("PKGBUILD", b"p"), ("extra", b"x")]);
    fs::create_dir(dir.path().join(".git")).expect("git");
    for (tracked, exact_only) in [("PKGBUILD\0extra\0", false), ("PKGBUILD\0", true)] {
        let scan = FakeScan::new(vec![finding("P-X", Severity::Suspicious, "m", "x")]);
        let git = FakeRunner::answering(0, tracked);
        let report = extend(Scanned::default(), dir.path(), &git, &|at| scan.scan(at));
        let found = report.expect("scan").findings;
        assert_eq!(found[0].exact_only, exact_only, "{tracked:?}");
    }
}
