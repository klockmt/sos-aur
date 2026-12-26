use std::fs;
use std::process::Command;
use std::rc::Rc;

use super::*;
use crate::origin::github::API;
use crate::private_dir::PrivateDir;
use crate::runner::SystemRunner;
use crate::test_fakes::FakeRunner;

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@localhost", "-C"])
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status();
    assert!(status.is_ok_and(|status| status.success()), "{args:?}");
}

/// A recipe history with one version per commit, oldest first.
fn history(versions: &[(&str, &str)]) -> PrivateDir {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    git(dir.path(), &["init", "-q"]);
    for (version, sum) in versions {
        let srcinfo = format!(
            "pkgbase = t-bin\n\tpkgver = {version}\n\tpkgrel = 1\n\tarch = x86_64\n\
             \tsource = https://github.com/o/t/releases/download/v{version}/t.tar.gz\n\
             \tsha256sums = {sum}\n\npkgname = t-bin\n"
        );
        fs::write(dir.path().join(".SRCINFO"), srcinfo).expect("write");
        git(dir.path(), &["add", ".SRCINFO"]);
        git(dir.path(), &["commit", "-q", "-m", version]);
    }
    dir
}

fn said(published: &str, installed: &str) -> Vec<Said> {
    let old = "a".repeat(64);
    let new = "b".repeat(64);
    let dir = history(&[("1", &old), ("2", &new)]);
    let body = format!(r#"{{"assets":[{{"name":"t.tar.gz","digest":"sha256:{published}"}}]}}"#);
    let answer = Rc::new(FakeRunner::answering(0, &format!("{body}\n200")));
    let releases = Releases::new(answer, API.into());
    check(
        &SystemRunner::from_env(),
        &releases,
        dir.path(),
        "t-bin",
        installed,
    )
}

#[test]
fn the_installed_version_is_compared_and_not_the_newest() {
    let same = said(&"a".repeat(64), "1-1");
    assert!(
        matches!(&same[..], [Said::Noted(what)] if what.contains("matches")),
        "{same:?}"
    );
    let other = said(&"b".repeat(64), "1-1");
    assert!(matches!(&other[..], [Said::Differs(_)]), "{other:?}");
}

#[test]
fn a_version_gone_from_the_history_cannot_be_checked() {
    let lost = said(&"a".repeat(64), "0.9-1");
    assert!(
        matches!(&lost[..], [Said::Unchecked(why)] if why.contains("0.9-1")),
        "{lost:?}"
    );
}
