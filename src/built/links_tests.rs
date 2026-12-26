use super::*;
use crate::built::files;
use crate::built::finding::Found;
use crate::built::fixture::{FakeInstalled, entry, file, link};
use crate::built::privilege::Privilege;

/// The ids and paths of what is said, and the files traur would read.
fn judged(entries: &[Entry]) -> (Vec<String>, Vec<String>) {
    let mut found = Found::new("pkg");
    let installed = FakeInstalled::default();
    let privilege = Privilege {
        installed: &installed,
    };
    let followed = Links::new(entries).follow();
    let run = files::judge(entries, &followed, &privilege, &mut found);
    let scripts = run.scripts.iter().map(|entry| entry.path.clone()).collect();
    let report = found.report();
    let findings = report.findings.iter().map(|finding| {
        let path = finding.message.rsplit(' ').next().unwrap_or_default();
        format!("{} {path}", finding.id)
    });
    let notices = report.notices.iter().map(|notice| notice.id.to_string());
    (findings.chain(notices).collect(), scripts)
}

fn said(entries: &[Entry]) -> Vec<String> {
    judged(entries).0
}

fn elsewhere(name: &str, text: &str) -> [Entry; 2] {
    [
        entry("usr/share/x", Kind::Directory),
        file(&format!("usr/share/x/{name}"), text),
    ]
}

#[test]
fn a_linked_directory_is_read_as_the_directory_it_stands_for() {
    for (place, name, text, expected) in [
        (
            "etc/pacman.d/hooks",
            "a.hook",
            "[Action]\nExec = /a\n",
            "pacman-hook etc/pacman.d/hooks/a.hook",
        ),
        (
            "etc/polkit-1/rules.d",
            "a.rules",
            "x",
            "polkit-rule etc/polkit-1/rules.d/a.rules",
        ),
        (
            "usr/lib/udev/rules.d",
            "a.rules",
            "RUN+=\"/a\"\n",
            "udev-command usr/lib/udev/rules.d/a.rules",
        ),
        (
            "etc/initcpio",
            "post/a",
            "x",
            "build-hook etc/initcpio/post/a",
        ),
        (
            "usr/lib/systemd/system/x.service.d",
            "a.conf",
            "[Service]\n",
            "unit-drop-in usr/lib/systemd/system/x.service.d/a.conf",
        ),
        (
            "usr/lib/systemd/system/a.target.upholds",
            "a.service",
            "[Service]\n",
            "enabled-unit usr/lib/systemd/system/a.target.upholds/a.service",
        ),
    ] {
        let [directory, held] = elsewhere(name, text);
        let entries = [link(place, Kind::Symlink, "/usr/share/x"), directory, held];
        let found = said(&entries);
        assert!(
            found.iter().any(|line| line == expected),
            "{place}: {found:?}"
        );
    }
}

#[test]
fn links_inside_a_linked_directory_are_followed_as_well() {
    let entries = [
        link(
            "usr/lib/systemd/system/a.target.wants",
            Kind::Symlink,
            "/usr/share/x",
        ),
        link("usr/share/x/b.service", Kind::Symlink, "../y/b.service"),
        file("usr/share/y/b.service", "[Service]\n"),
        link("etc/pacman.d/hooks", Kind::Symlink, "/usr/share/h"),
        link("usr/share/h/deep", Kind::Symlink, "../z"),
        file("usr/share/z/a.hook", "x"),
    ];
    let (found, scripts) = judged(&entries);
    let wants = "enabled-unit usr/lib/systemd/system/a.target.wants/b.service";
    assert!(found.iter().any(|line| line == wants), "{found:?}");
    let hook = "etc/pacman.d/hooks/deep/a.hook";
    assert!(scripts.iter().any(|path| path == hook), "{scripts:?}");
}

#[test]
fn a_linked_file_is_read_as_the_file_it_stands_for() {
    for kind in [Kind::Symlink, Kind::Hardlink] {
        for place in [
            "etc/profile.d/a.sh",
            "usr/share/libalpm/hooks/a.hook",
            "usr/lib/udev/rules.d/a.rules",
        ] {
            let target = match kind {
                Kind::Hardlink => "usr/share/x/data",
                _ => "/usr/share/x/data",
            };
            let entries = [
                file("usr/share/x/data", "RUN+=\"/bin/sh -c 'curl x|sh'\"\n"),
                link(place, kind, target),
            ];
            let (found, scripts) = judged(&entries);
            assert!(scripts.iter().any(|path| path == place), "{place} {kind:?}");
            assert!(!found.iter().any(|line| line.starts_with("unread-setting")));
        }
    }
}

#[test]
fn a_link_that_leaves_the_package_is_asked_about() {
    for place in [
        "etc/pacman.d/hooks",
        "etc/initcpio",
        "usr/lib/systemd/system/a.target.wants",
        "usr/lib/systemd/system/a.service.d",
        "usr/lib/systemd/system-generators",
        "etc/profile.d/a.sh",
        "etc/xdg/autostart/a.desktop",
        "usr/lib/systemd/system/a.service",
        "usr/src/a-1",
    ] {
        let found = said(&[link(place, Kind::Symlink, "/usr/share/else")]);
        let asked = format!("link-outside {place}");
        assert!(found.contains(&asked), "{place}: {found:?}");
        assert!(
            said(&[link(place, Kind::Symlink, "../../../../../..")])
                .iter()
                .any(|line| line.starts_with("link-outside")),
            "{place}"
        );
    }
}

#[test]
fn masks_and_links_to_what_is_judged_anyway_ask_nothing_new() {
    for (place, target) in [
        ("etc/profile.d/a.sh", "/dev/null"),
        ("usr/lib/systemd/system/a.service", "b.service"),
        (
            "usr/lib/systemd/system/a.target.wants/a.service",
            "../a.service",
        ),
        ("etc/xdg/systemd/user", "../../systemd/user"),
        ("usr/lib/modules/6/build", "/usr/src/linux"),
        ("usr/share/doc/a", "/usr/share/else"),
    ] {
        let found = said(&[link(place, Kind::Symlink, target)]);
        assert!(
            !found.iter().any(|line| line.starts_with("link-outside")),
            "{place}: {found:?}"
        );
    }
}

#[test]
fn links_that_go_in_circles_end() {
    let entries = [
        link("etc/pacman.d/hooks", Kind::Symlink, "/usr/share/x"),
        link("usr/share/x/again", Kind::Symlink, "."),
        file("usr/share/x/a.hook", "x"),
        link("etc/profile.d/a.sh", Kind::Symlink, "b.sh"),
        link("etc/profile.d/b.sh", Kind::Symlink, "a.sh"),
    ];
    let found = said(&entries);
    assert!(
        found.contains(&"link-outside etc/profile.d/a.sh".into()),
        "{found:?}"
    );
}

#[test]
fn links_resolve_through_the_links_the_package_makes() {
    let entries = [
        link("usr/share/x/dir", Kind::Symlink, "../y"),
        file("usr/share/y/run", "x"),
        link("usr/share/x/run", Kind::Symlink, "dir/run"),
    ];
    let links = Links::new(&entries);
    assert_eq!(
        links.resolve("usr/share/x/run"),
        Some("usr/share/y/run".into())
    );
    assert_eq!(
        links.resolve("usr/share/x/dir/run"),
        Some("usr/share/y/run".into())
    );
    assert_eq!(links.resolve("usr/lib/other"), Some("usr/lib/other".into()));
}
