use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;

use super::*;
use crate::after::fake_system::{FakeGzip, FakeSystem};
use crate::aur_rpc::AurRpc;
use crate::runner::{Call, Output, Runner};
use crate::test_fakes::FakeRecords;

/// A machine with `foreign` installed and no network.
struct Offline {
    foreign: &'static str,
    ran: RefCell<Vec<&'static str>>,
}

impl Runner for Offline {
    fn run(&self, call: &Call) -> Result<Output, String> {
        self.ran.borrow_mut().push(call.program);
        if call.program.ends_with("gzip") {
            return FakeGzip.run(call);
        }
        let first = call.args.first().and_then(|a| a.to_str());
        let (status, stdout) = match (call.program, first) {
            ("pacman", Some("-Qm")) if self.foreign.is_empty() => (1, ""),
            ("pacman", Some("-Qm")) => (0, self.foreign),
            ("curl", _) => (6, ""),
            ("traur", _) => (
                0,
                r#"{"schema_version":2,"status":"complete","tier":"Ok","signals":[]}"#,
            ),
            _ => (1, ""),
        };
        Ok(Output {
            status,
            stdout: stdout.into(),
            stderr: Vec::new(),
        })
    }
}

fn scan(system: &FakeSystem, runner: &Rc<Offline>, stop: bool) -> Result<Scanned, String> {
    let outside = Outside {
        runner: runner.clone(),
        rpc: Rc::new(AurRpc::new(runner.clone(), "https://aur/rpc".into())),
        records: Rc::new(FakeRecords::default()),
    };
    Scan {
        outside: &outside,
        sources: &system.sources(),
        git_url: "https://aur",
        list_url: listed::URL,
        traur_cache: &PathBuf::from("/nonexistent"),
        progress: &|_| (),
        stop: &AtomicBool::new(stop),
    }
    .run()
}

fn offline(foreign: &'static str) -> Rc<Offline> {
    Rc::new(Offline {
        foreign,
        ran: RefCell::default(),
    })
}

#[test]
fn without_foreign_packages_nothing_is_asked_of_the_network() {
    let system = FakeSystem::new();
    let runner = offline("");
    let scanned = scan(&system, &runner, false).expect("scan");
    assert!(scanned.packages.is_empty());
    assert_eq!(report::exit(&scanned), 0);
    assert!(!runner.ran.borrow().contains(&"curl"));
}

#[test]
fn offline_the_files_are_checked_and_the_rest_is_not() {
    let system = FakeSystem::new();
    system.write("usr/share/pkg/a", "a");
    system.install("pkg-1-1", &["usr/share/pkg/a"]);
    system.write("var/lib/pacman/local/pkg-1-1/desc", "%NAME%\npkg\n");
    let runner = offline("pkg 1-1\n");
    let scanned = scan(&system, &runner, false).expect("scan");
    let package = &scanned.packages[0];
    assert!(
        package
            .unchecked
            .iter()
            .any(|why| why.starts_with("the AUR could not be asked"))
    );
    assert!(
        scanned
            .unchecked
            .iter()
            .any(|why| why.contains("list of compromised"))
    );
    assert!(
        !runner.ran.borrow().contains(&"git"),
        "no clone while offline"
    );
}

#[test]
fn a_package_pacman_cannot_describe_is_listed_as_not_checked() {
    let system = FakeSystem::new();
    let scanned = scan(&system, &offline("gone 1-1\n"), false).expect("scan");
    assert_eq!(scanned.packages[0].standing(), report::Standing::NotChecked);
}

#[test]
fn a_signal_ends_the_scan() {
    let system = FakeSystem::new();
    let error = scan(&system, &offline(""), true).expect_err("stopped");
    assert_eq!(error, "interrupted");
}
