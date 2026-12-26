use super::*;
use crate::built::fixture::{FakeInstalled, entry, file, link};
use crate::verdict::Report;

struct Judged {
    report: Report,
    scripts: Vec<String>,
    referenced: Vec<String>,
}

fn judged(entries: &[Entry]) -> Judged {
    judged_beside(entries, &FakeInstalled::default())
}

fn judged_beside(entries: &[Entry], installed: &FakeInstalled) -> Judged {
    let mut found = Found::new("pkg");
    let privilege = Privilege { installed };
    let followed = crate::built::links::Links::new(entries).follow();
    let run = judge(entries, &followed, &privilege, &mut found);
    Judged {
        scripts: run.scripts.iter().map(|entry| entry.path.clone()).collect(),
        referenced: run.referenced.into_iter().collect(),
        report: found.report(),
    }
}

fn ids(judged: &Judged) -> Vec<&str> {
    judged
        .report
        .findings
        .iter()
        .map(|f| f.id.as_str())
        .collect()
}

#[test]
fn an_ordinary_package_is_clean() {
    let clean = judged(&[
        file(".PKGINFO", "pkgname = pkg\n"),
        entry("usr", Kind::Directory),
        file("usr/bin/tool", "x"),
        file("usr/lib/udev/rules.d/a.rules", "MODE=\"0660\"\n"),
        file("usr/lib/systemd/system/a.service", "x"),
        link("usr/lib/liba.so", Kind::Symlink, "liba.so.1"),
    ]);
    assert_eq!(clean.report, Report::default());
    assert!(clean.scripts.is_empty() && clean.referenced.is_empty());
}

#[test]
fn a_hook_shows_its_exec_line_and_is_read() {
    let hook = "usr/share/libalpm/hooks/a.hook";
    let found = judged(&[file(hook, "[Action]\nExec = /usr/bin/x --y\n")]);
    assert_eq!(ids(&found), ["pacman-hook"]);
    let detail = found.report.findings[0].detail.as_deref().expect("detail");
    assert!(
        detail.starts_with("Exec = /usr/bin/x --y, sha256 "),
        "{detail}"
    );
    assert_eq!(found.scripts, [hook]);
}

#[test]
fn places_reached_through_a_system_link_are_still_judged() {
    let found = judged(&[link(
        "lib/systemd/system/multi-user.target.wants/a.service",
        Kind::Symlink,
        "../a.service",
    )]);
    assert_eq!(ids(&found), ["unusual-place", "enabled-unit"]);
}

#[test]
fn a_link_from_a_place_that_runs_is_followed() {
    let found = judged(&[link(
        "etc/profile.d/a.sh",
        Kind::Symlink,
        "../../usr/share/x/a.sh",
    )]);
    assert_eq!(found.referenced, ["usr/share/x/a.sh"]);
    assert_eq!(found.report.notices.len(), 1);
    assert_eq!(target("etc/a", "/opt/b"), Some("opt/b".into()));
    assert_eq!(target("a", "../b"), None);
}

#[test]
fn a_setting_that_cannot_be_read_is_asked_about() {
    let rules = "usr/lib/udev/rules.d/a.rules";
    let linked = judged(&[link(rules, Kind::Symlink, "/opt/x")]);
    assert_eq!(ids(&linked), ["unread-setting"]);
    let masked = judged(&[link(rules, Kind::Symlink, "/dev/null")]);
    assert_eq!(masked.report, Report::default());
}

#[test]
fn a_setting_behind_a_link_within_the_package_is_judged_by_its_target() {
    let actions = "usr/share/polkit-1/actions";
    let report = judged(&[
        file(&format!("{actions}/a.choice"), "<allow_any>yes</allow_any>"),
        link(&format!("{actions}/a.policy"), Kind::Symlink, "a.choice"),
    ]);
    assert_eq!(ids(&report), ["polkit-action", "polkit-action"]);
}

#[test]
fn modules_are_named_without_kernel_version_or_content() {
    let detail = |version: &str, content: &str, name: &str| {
        let path = format!("usr/lib/modules/{version}/extra/{name}");
        let found = judged(&[file(&path, content)]);
        assert_eq!(ids(&found), ["kernel-module"]);
        (
            found.report.findings[0].message.clone(),
            found.report.findings[0].detail.clone(),
        )
    };
    let old = detail("6.1.0-arch1", "a", "x.ko.zst");
    assert_eq!(old, detail("6.2.0-arch1", "b", "x.ko.zst"));
    assert_ne!(old, detail("6.2.0-arch1", "b", "y.ko.zst"));
    assert_eq!(
        judged(&[file("usr/lib/modules/6/modules.alias", "")]).report,
        Report::default()
    );
}

#[test]
fn a_dkms_answer_survives_a_new_literal_version_only() {
    let detail = |directory: &str, text: &str| {
        let path = format!("usr/src/{directory}/dkms.conf");
        let found = judged(&[file(&path, text)]);
        assert_eq!(ids(&found), ["dkms"]);
        assert_eq!(found.scripts, [path]);
        let finding = &found.report.findings[0];
        (finding.message.clone(), finding.detail.clone())
    };
    let old = detail("m-1.0", "PACKAGE_VERSION=\"1.0\"\nMAKE=x\n");
    assert_eq!(old, detail("m-2.0", "PACKAGE_VERSION=\"2.0\"\nMAKE=x\n"));
    for changed in [
        "PACKAGE_VERSION=\"$(curl x)\"\nMAKE=x\n",
        "PACKAGE_VERSION=1;curl x\nMAKE=x\n",
        "PACKAGE_VERSION=\"2.0\"\nMAKE=y\n",
    ] {
        assert_ne!(old, detail("m-2.0", changed), "{changed}");
    }
}

#[test]
fn a_hard_link_is_judged_by_what_it_names() {
    let mut hard = link("usr/bin/b", Kind::Hardlink, "usr/bin/a");
    hard.mode = 0o4755;
    let found = judged(&[file("usr/bin/a", "elf"), hard]);
    assert_eq!(ids(&found), ["setuid"]);
    let detail = found.report.findings[0].detail.as_deref().expect("detail");
    assert!(detail.contains("sha256 "), "{detail}");
}

const WANTED: &str = "/usr/lib/systemd/system/dbus-org.example.service";

/// Whether the name is asked about when `member` is shipped beside its target.
fn wanted_is_asked(member: Entry, installed: &FakeInstalled) -> bool {
    let target = file("usr/lib/systemd/system/a.service", "x");
    let judged = judged_beside(&[target, member], installed);
    let asked = ids(&judged).contains(&"wanted-name");
    let noted = judged.report.notices.iter().any(|n| n.id == "wanted-name");
    assert_ne!(asked, noted);
    asked
}

type Files = &'static [(&'static str, &'static str)];

/// The installed version of `pkg` with the unit's path as a link or a file.
fn has(links: Files, texts: Files) -> FakeInstalled {
    FakeInstalled {
        path: WANTED,
        links,
        texts,
        ..FakeInstalled::default()
    }
}

#[test]
fn a_wanted_name_that_the_installed_version_has_unchanged_is_only_noted() {
    let alias = || link(&WANTED[1..], Kind::Symlink, "a.service");
    let unit = || file(&WANTED[1..], "new");
    let same_link: Files = &[(WANTED, "a.service")];
    let same_text: Files = &[(WANTED, "new")];
    assert!(!wanted_is_asked(alias(), &has(same_link, &[])));
    assert!(!wanted_is_asked(unit(), &has(&[], same_text)));

    let other_link = has(&[(WANTED, "b.service")], &[]);
    assert!(wanted_is_asked(alias(), &other_link));
    assert!(wanted_is_asked(alias(), &has(&[], same_text)));
    assert!(wanted_is_asked(unit(), &has(&[], &[(WANTED, "old")])));
    assert!(wanted_is_asked(unit(), &has(same_link, &[])));
    // A link where a file comes, though it leads to the same content.
    assert!(wanted_is_asked(unit(), &has(same_link, same_text)));
    let not_owned = FakeInstalled {
        links: same_link,
        texts: same_text,
        ..FakeInstalled::default()
    };
    assert!(wanted_is_asked(alias(), &not_owned));
    assert!(wanted_is_asked(unit(), &not_owned));
}
