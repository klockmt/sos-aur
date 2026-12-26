use super::*;
use crate::built::fixture::{FakeInstalled, entry, file, link};
use crate::verdict::Report;

fn judged(installed: &FakeInstalled, entry: &Entry) -> Report {
    let mut found = Found::new("pkg");
    Privilege { installed }.judge(entry, entry, &mut found);
    found.report()
}

fn tool(mode: u32) -> Entry {
    let mut tool = file("usr/bin/tool", "elf");
    tool.mode = mode;
    tool
}

fn installed(mode: u32) -> FakeInstalled {
    FakeInstalled {
        path: "/usr/bin/tool",
        mode,
        ..FakeInstalled::default()
    }
}

fn ids(report: &Report) -> Vec<&str> {
    report.findings.iter().map(|f| f.id.as_str()).collect()
}

#[test]
fn a_new_setuid_or_setgid_file_is_asked_about() {
    let none = FakeInstalled::default();
    assert_eq!(ids(&judged(&none, &tool(0o4755))), ["setuid"]);
    assert_eq!(ids(&judged(&none, &tool(0o2755))), ["setgid"]);
    assert_eq!(judged(&none, &tool(0o755)), Report::default());
    let detail = judged(&none, &tool(0o4755)).findings[0].detail.clone();
    assert!(
        detail
            .expect("evidence")
            .starts_with("mode 4755, owner 0:0, sha256 ")
    );
}

#[test]
fn one_the_installed_version_had_is_a_notice() {
    let report = judged(&installed(0o4755), &tool(0o4755));
    assert!(report.findings.is_empty());
    assert_eq!(report.notices.len(), 1);
}

#[test]
fn more_than_the_installed_file_grants_is_new() {
    for (old, new) in [
        (0o755, 0o4755),
        (0o4750, 0o4755),
        (0o4755, 0o6755),
        (0o2755, 0o4755),
    ] {
        let report = judged(&installed(old), &tool(new));
        assert_eq!(report.findings.len(), 1, "{old:o} to {new:o}");
    }
    let mut other_owner = installed(0o4755);
    other_owner.uid = 33;
    assert_eq!(ids(&judged(&other_owner, &tool(0o4755))), ["setuid"]);
    let mut elsewhere = installed(0o4755);
    elsewhere.path = "/usr/bin/other";
    assert_eq!(ids(&judged(&elsewhere, &tool(0o4755))), ["setuid"]);
}

#[test]
fn capabilities_are_new_unless_the_installed_file_has_the_same() {
    let mut new = tool(0o755);
    new.xattrs = vec![("security.capability".into(), vec![1, 2])];
    let mut old = installed(0o755);
    assert_eq!(ids(&judged(&old, &new)), ["capability"]);
    old.capability = Some(vec![1, 3]);
    assert_eq!(ids(&judged(&old, &new)), ["capability"]);
    old.capability = Some(vec![1, 2]);
    assert!(judged(&old, &new).findings.is_empty());
    new.xattrs.push(("security.capability".into(), vec![9]));
    assert_eq!(ids(&judged(&old, &new)), ["capability"]);
}

#[test]
fn other_attributes_owners_and_open_modes_are_asked_about() {
    let none = FakeInstalled::default();
    let mut listed = tool(0o755);
    listed.xattrs = vec![
        ("system.posix_acl_access".into(), vec![2]),
        ("user.x".into(), vec![1]),
    ];
    assert_eq!(ids(&judged(&none, &listed)), ["attribute"]);
    let mut owned = tool(0o755);
    owned.uid = 1000;
    assert_eq!(ids(&judged(&none, &owned)), ["owner"]);
    assert_eq!(ids(&judged(&none, &tool(0o666))), ["world-writable"]);
    let mut open = entry("opt/x", Kind::Directory);
    open.mode = 0o777;
    assert_eq!(judged(&none, &open).notices.len(), 1);
    open.mode = 0o1777;
    assert_eq!(judged(&none, &open), Report::default());
    let symlink = link("usr/bin/l", Kind::Symlink, "x");
    assert_eq!(judged(&none, &symlink), Report::default());
}
