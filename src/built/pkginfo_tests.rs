use super::*;
use crate::built::fixture::{FakeInstalled, file};
use crate::verdict::Report;

fn info(text: &str) -> PkgInfo {
    PkgInfo::of(&[file(".PKGINFO", text)])
}

fn judged(text: &str, names: &[String]) -> Report {
    let mut found = Found::new("pkg");
    let declared = Declared {
        base: "base",
        names,
    };
    judge(
        &info(text),
        &declared,
        &FakeInstalled::default(),
        &mut found,
    );
    found.report()
}

fn judged_where(text: &str, met: Option<bool>) -> Report {
    let mut found = Found::new("pkg");
    let declared = Declared {
        base: "base",
        names: &[],
    };
    let installed = FakeInstalled {
        met,
        ..FakeInstalled::default()
    };
    judge(&info(text), &declared, &installed, &mut found);
    found.report()
}

#[test]
fn reads_lines_as_libalpm_does() {
    let text = "# pkgname = no\npkgname = a\npkgname=b\n pkgname = c\n\
                provides = x>=1\nconflict = y\nreplaces = z\n";
    let found = info(text);
    assert_eq!(found.names, ["a"]);
    assert_eq!(found.claims.len(), 3);
}

/// libalpm compares C strings, so a NUL ends the key or the value there.
#[test]
fn a_nul_cuts_a_key_or_value_as_it_does_for_libalpm() {
    let found = info("pkgname = a\npkgname\0x = b\nconflict\0y = bash\0z\n");
    assert_eq!(found.names, ["a", "b"]);
    assert_eq!(found.claims, [("conflict".to_string(), "bash".to_string())]);
}

#[test]
fn the_name_must_be_the_one_listed_and_single() {
    let one = info("pkgname = a\n");
    assert_eq!(faults(&one, Some("a")), None);
    assert!(faults(&one, Some("b")).expect("fault").contains("\"a\""));
    assert!(faults(&info("pkgname = a\npkgname = a\n"), Some("a")).is_some());
    assert!(faults(&info(""), Some("a")).is_some());
}

#[test]
fn an_undeclared_name_holds_for_the_exact_recipe_only() {
    let names = ["a".to_string(), "b".to_string()];
    for name in ["a", "b", "base-debug"] {
        assert_eq!(
            judged(&format!("pkgname = {name}\n"), &names),
            Report::default()
        );
    }
    assert_eq!(judged("pkgname = glibc\n", &[]), Report::default());
    let report = judged("pkgname = glibc\n", &names);
    assert_eq!(report.findings[0].id, "package-name");
    assert!(report.findings[0].exact_only);
}

#[test]
fn claiming_a_system_package_under_another_name_is_asked_about() {
    for (name, claim, asked) in [
        ("editor", "provides = sudo=1.9", true),
        ("editor", "conflict = glibc", true),
        ("editor", "replaces = pacman", true),
        ("sudo-git", "provides = sudo", false),
        ("sudo", "conflict = sudo", false),
        ("editor", "provides = vi", false),
    ] {
        let report = judged(&format!("pkgname = {name}\n{claim}\n"), &[]);
        assert_eq!(!report.findings.is_empty(), asked, "{name} {claim}");
    }
}

#[test]
fn a_conflict_with_a_version_that_is_not_installed_is_only_noted() {
    let text = |claim: &str| format!("pkgname = editor\n{claim}\n");
    for claim in ["conflict = mkinitcpio<38", "conflict = glibc>=99"] {
        let noted = judged_where(&text(claim), Some(false));
        assert_eq!(noted.findings, [], "{claim}");
        assert_eq!(noted.notices.len(), 1, "{claim}");
        for met in [Some(true), None] {
            assert_eq!(judged_where(&text(claim), met).findings.len(), 1, "{claim}");
        }
    }
    // Without a version, or as anything but a conflict, it is asked about.
    for claim in [
        "conflict = mkinitcpio",
        "provides = mkinitcpio=1",
        "replaces = mkinitcpio<38",
    ] {
        let asked = judged_where(&text(claim), Some(false));
        assert_eq!(asked.findings.len(), 1, "{claim}");
    }
}
