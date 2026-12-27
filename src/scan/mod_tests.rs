use std::cell::RefCell;
use std::fs;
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
    /// What curl brings, when anything.
    list: String,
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
            ("curl", _) if !self.list.is_empty() => (0, self.list.as_str()),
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
        list: String::new(),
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

/// Scans `pkg`, a listed package, last installed at `installed`, after `log`
/// had its way with pacman's log.
fn listed_package(installed: u64, log: fn(&FakeSystem)) -> Package {
    let system = FakeSystem::new();
    system.write("usr/share/pkg/a", "a");
    system.install("pkg-1-1", &["usr/share/pkg/a"]);
    let desc = format!("%NAME%\npkg\n\n%INSTALLDATE%\n{installed}\n");
    system.write("var/lib/pacman/local/pkg-1-1/desc", &desc);
    let names: String = (0..1000).map(|number| format!("n{number}\n")).collect();
    let runner = Rc::new(Offline {
        foreign: "pkg 1-1\n",
        ran: RefCell::default(),
        list: format!("```\npkg\n{names}```\n"),
    });
    log(&system);
    let mut scanned = scan(&system, &runner, false).expect("scan");
    scanned.packages.remove(0)
}

fn told_outside(package: &Package) -> bool {
    let mut headings = package.noted.iter().map(|(heading, _)| heading);
    headings.any(|heading| heading.contains("no install on record during"))
}

fn told_unknown(package: &Package) -> bool {
    let mut reasons = package.unchecked.iter();
    reasons.any(|why| why.contains("compromised packages") && why.contains("pacman's log"))
}

#[test]
fn without_pacmans_log_a_listed_package_is_not_said_to_be_outside_the_attack() {
    let after = 1_790_000_000;
    let missing = listed_package(after, |system| system.remove("var/log/pacman.log"));
    let huge = listed_package(after, |system| {
        let path = system.path("var/log/pacman.log");
        let log = fs::File::options().write(true).open(path).expect("log");
        log.set_len(MAX_LOG + 1).expect("size");
    });
    for package in [missing, huge] {
        assert!(!told_outside(&package), "{package:?}");
        assert!(told_unknown(&package), "{package:?}");
    }
}

#[test]
fn the_log_is_not_needed_for_what_the_database_already_shows() {
    let gone = |system: &FakeSystem| system.remove("var/log/pacman.log");
    let before = listed_package(1_780_000_000, gone);
    assert!(told_outside(&before), "{before:?}");
    let read = listed_package(1_790_000_000, |_| ());
    assert!(told_outside(&read), "{read:?}");
}
