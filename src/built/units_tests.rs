use super::*;
use crate::built::fixture::{file, link};
use crate::verdict::Report;

fn judged(entries: &[Entry]) -> Report {
    let all: Vec<(String, &Entry)> = entries.iter().map(|e| (e.path.clone(), e)).collect();
    let own = shipped(all.iter().map(|(path, _)| path.as_str()));
    let mut found = Found::new("pkg");
    for (path, entry) in &all {
        judge(&Unit { path, entry }, &own, &all, &|_| false, &mut found);
    }
    found.report()
}

fn ids(report: &Report) -> Vec<&str> {
    report.findings.iter().map(|f| f.id.as_str()).collect()
}

#[test]
fn a_wants_link_enables_and_is_bound_to_the_unit() {
    let wants = "usr/lib/systemd/system/multi-user.target.wants/a.service";
    let detail = |text: &str| {
        let report = judged(&[
            file("usr/lib/systemd/system/a.service", text),
            link(wants, Kind::Symlink, "../a.service"),
        ]);
        assert_eq!(ids(&report), ["enabled-unit"]);
        report.findings[0].detail.clone()
    };
    assert_ne!(detail("ExecStart=/one"), detail("ExecStart=/two"));
    for suffix in ["requires", "upholds"] {
        let path = format!("etc/systemd/user/default.target.{suffix}/a.service");
        let report = judged(&[link(
            &path,
            Kind::Symlink,
            "/usr/lib/systemd/user/a.service",
        )]);
        assert_eq!(ids(&report), ["enabled-unit"], "{path}");
    }
}

#[test]
fn a_unit_that_needs_enabling_is_not_mentioned() {
    let report = judged(&[
        file("usr/lib/systemd/system/a.service", "x"),
        file("usr/lib/systemd/system/a.timer", "x"),
        file("usr/lib/systemd/system/a.service.d/b.conf", "x"),
        file("usr/lib/systemd/system-preset-x", "x"),
    ]);
    assert_eq!(report, Report::default());
}

#[test]
fn drop_ins_for_others_and_units_in_etc_are_asked_about() {
    let report = judged(&[
        file("usr/lib/systemd/system/sshd.service.d/x.conf", "x"),
        file("usr/lib/systemd/system/service.d/x.conf", "x"),
        file("etc/systemd/system/a.service", "x"),
        link("etc/systemd/system/b.service", Kind::Symlink, "/dev/null"),
    ]);
    assert_eq!(
        ids(&report),
        ["unit-drop-in", "unit-drop-in", "unit-in-etc", "unit-in-etc"]
    );
}

#[test]
fn every_directory_systemd_loads_units_from_counts() {
    for directory in [
        "usr/share/systemd/user",
        "etc/systemd/system.control",
        "etc/systemd/system.attached",
    ] {
        assert!(in_systemd(&format!("{directory}/a.service")), "{directory}");
        let report = judged(&[link(
            &format!("{directory}/a.target.wants/a.service"),
            Kind::Symlink,
            "../a.service",
        )]);
        assert_eq!(ids(&report), ["enabled-unit"], "{directory}");
    }
    let report = judged(&[file("usr/share/systemd/user/b.service.d/x.conf", "x")]);
    assert_eq!(ids(&report), ["unit-drop-in"]);
}

#[test]
fn a_unit_under_a_name_that_is_already_wanted_is_asked_about() {
    for name in [
        "display-manager.service",
        "plymouth-start.service",
        "dbus-org.freedesktop.resolve1.service",
    ] {
        let path = format!("usr/lib/systemd/system/{name}");
        for entry in [file(&path, "x"), link(&path, Kind::Symlink, "a.service")] {
            assert_eq!(ids(&judged(&[entry])), ["wanted-name"], "{name}");
        }
    }
    let report = judged(&[
        file("usr/lib/systemd/system/a.service", "x"),
        file("usr/lib/systemd/user/display-manager.service", "x"),
        link(
            "usr/lib/systemd/system/display-manager.service",
            Kind::Symlink,
            "/dev/null",
        ),
    ]);
    assert_eq!(report, Report::default());
}
