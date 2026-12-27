use std::os::unix::fs::symlink;
use std::rc::Rc;

use super::*;
use crate::private_dir::PrivateDir;
use crate::test_fakes::FakeRunner;

fn installed(name: &str, base: &str) -> Installed {
    Installed {
        name: name.into(),
        base: base.into(),
        ..Installed::default()
    }
}

fn answer(results: &[(&str, &str)]) -> String {
    let results: Vec<String> = results
        .iter()
        .map(|(name, base)| {
            format!(
                r#"{{"Name":"{name}","PackageBase":"{base}","Maintainer":"m","LastModified":1,"FirstSubmitted":1}}"#
            )
        })
        .collect();
    format!(
        r#"{{"type":"multiinfo","results":[{}]}}"#,
        results.join(",")
    )
}

#[test]
fn a_package_is_found_by_name_or_by_the_base_it_came_from() {
    let runner = Rc::new(FakeRunner::answering(
        0,
        &answer(&[("a", "a-base"), ("b", "b")]),
    ));
    let rpc = AurRpc::new(runner.clone(), "https://aur/rpc".into());
    let packages = [
        installed("a", "a"),
        installed("b-debug", "b"),
        installed("local", "local"),
    ];
    let found = look_up(&rpc, &packages).expect("answer");
    assert_eq!(found.get("a").map(String::as_str), Some("a-base"));
    assert_eq!(found.get("b-debug").map(String::as_str), Some("b"));
    assert_eq!(found.get("local"), None);
    assert_eq!(runner.calls().len(), 1);
    let down = Rc::new(FakeRunner::answering(6, ""));
    assert!(look_up(&AurRpc::new(down, "https://aur/rpc".into()), &packages).is_err());
}

#[test]
fn writes_versions_as_pacman_does() {
    let srcinfo = "pkgbase = a\n\tpkgver = 1.2\n\tpkgrel = 3\n\tepoch = 2\n";
    assert_eq!(version_of(srcinfo).as_deref(), Some("2:1.2-3"));
    assert_eq!(
        version_of("pkgver = 1\npkgrel = 1\nepoch = 0").as_deref(),
        Some("1-1")
    );
    assert_eq!(version_of("pkgbase = a"), None);
}

#[test]
fn a_recipe_that_builds_from_a_repository_has_no_version_to_compare() {
    let head = "pkgbase = x\n\tpkgver = 1.r2\n\tpkgrel = 1\n";
    let fixed = format!("{head}\tsource = https://e.example/x.tar.gz\npkgname = x\n");
    let moving = format!("{head}\tsource = git+https://e.example/x.git\npkgname = x\n");
    assert_eq!(fixed_version(&fixed).as_deref(), Some("1.r2-1"));
    assert_eq!(fixed_version(&moving), None);
}

#[test]
fn a_srcinfo_that_cannot_be_read_is_not_taken_for_no_version() {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    assert_eq!(declared_version(dir.path()), Ok(None));
    symlink("/dev/zero", dir.path().join(".SRCINFO")).expect("link");
    let why = declared_version(dir.path()).expect_err("unread");
    assert!(why.contains(".SRCINFO"), "{why}");
}
