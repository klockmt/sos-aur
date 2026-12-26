use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::after::diff::Change;
use crate::after::fake_system::FakeSystem;
use crate::after::finding::Owner;
use crate::after::item::Item;

fn text(system: &FakeSystem, findings: &[Finding], snapshots: &[pacman::Snapshot]) -> String {
    let mut after = system.take();
    after.unchecked.insert("/x: cannot look at it".into());
    Report {
        surroundings: Surroundings {
            system: system.root(),
            home: None,
            config: None,
        },
        findings,
        snapshots,
        busy: false,
        after: &after,
    }
    .text()
}

fn jobs(count: usize) -> Vec<Finding> {
    (0..count)
        .map(|number| Finding::Entry {
            subject: Subject::Cron,
            change: Change {
                path: format!("/etc/cron.d/{number:02}").into(),
                before: Some(Item {
                    kind: Kind::Special,
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                }),
                after: None,
            },
            owner: Owner::Nobody,
        })
        .collect()
}

#[test]
fn a_clean_run_is_one_line_plus_what_was_not_read() {
    let system = FakeSystem::new();
    system.write("etc/shadow", "a");
    let shadow = system.path("etc/shadow");
    fs::set_permissions(&shadow, Permissions::from_mode(0o000)).expect("chmod");
    let text = text(&system, &[], &[]);
    assert!(text.starts_with("\nsos-aur: after the install, nothing unexplained changed"));
    assert!(
        text.contains("  Not checked: /x: cannot look at it"),
        "{text}"
    );
    // Root reads everything, so this only holds for another user.
    if fs::read(&shadow).is_err() {
        let sealed = format!(
            "Not read without root: {} (only whether they changed).",
            shadow.display()
        );
        assert!(text.contains(&sealed), "{text}");
    }
    assert!(!text.contains("snapshot"), "{text}");
}

#[test]
fn changes_are_listed_and_a_flood_is_counted_with_where_it_is() {
    let system = FakeSystem::new();
    let text = text(&system, &jobs(12), &[]);
    assert!(text.contains("these changed during the run"), "{text}");
    assert!(text.contains("  removed scheduled job: /etc/cron.d/00 (in no package)\n"));
    assert!(!text.contains("/etc/cron.d/11 "), "{text}");
    assert!(
        text.contains("and 2 more of this kind, in /etc/cron.d: look"),
        "{text}"
    );
}

#[test]
fn a_snap_pac_snapshot_is_named_without_advising_a_rollback() {
    let system = FakeSystem::new();
    let taken = pacman::Snapshot {
        config: "root".into(),
        number: 42,
    };
    let text = text(&system, &[], &[taken]);
    assert!(text.contains("snap-pac took root snapshot #42"), "{text}");
    assert!(
        text.contains("`sudo snapper -c root status 42..0`"),
        "{text}"
    );
    assert!(
        !text.contains("rollback") && !text.contains("undochange"),
        "{text}"
    );
}

#[test]
fn what_could_not_be_checked_is_counted_beyond_what_is_named() {
    let system = FakeSystem::new();
    let mut after = system.take();
    after.unchecked = (0..13).map(|number| format!("/p{number:02}")).collect();
    let report = Report {
        surroundings: Surroundings {
            system: system.root(),
            home: None,
            config: None,
        },
        findings: &[],
        snapshots: &[],
        busy: true,
        after: &after,
    };
    let text = report.text();
    assert!(text.contains("  Not checked: 3 more like these."), "{text}");
    assert!(text.contains("pacman is still running"), "{text}");
}
