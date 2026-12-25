use super::*;
use crate::private_dir::PrivateDir;
use crate::test_fakes::FakeRunner;

fn recipe(files: &[&str]) -> PrivateDir {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    for name in files {
        let path = dir.path().join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, name).expect("write");
    }
    dir
}

fn listed(dir: &Path, runner: &FakeRunner) -> Vec<String> {
    list(dir, runner)
        .expect("list")
        .all()
        .iter()
        .map(|path| path.display().to_string())
        .collect()
}

const SRCINFO: &str = "pkgbase = x\n\tsource = https://h/get/data.tar.gz\n\
    \tsource = local.patch\n\tsource_x86_64 = tool::git+https://h/r.git#tag=1\n";

#[test]
fn leaves_out_only_what_makepkg_writes() {
    let dir = recipe(&[
        ".git/config",
        ".SRCINFO",
        "PKGBUILD",
        ".hidden.install",
        "src/unpacked",
        "pkg/x/usr/file",
        "data.tar.gz",
        "data.tar.gz.part",
        "tool/HEAD",
        "x-1-1-any.pkg.tar.zst",
        "local.patch",
        "extra.sh",
        "sub/src/kept",
        "sub/data.tar.gz",
    ]);
    fs::write(dir.path().join(".SRCINFO"), SRCINFO).expect("write");
    let git = FakeRunner::answering(0, "PKGBUILD\0.SRCINFO\0");
    assert_eq!(
        listed(dir.path(), &git),
        [
            ".SRCINFO",
            ".hidden.install",
            "PKGBUILD",
            "extra.sh",
            "local.patch",
            "sub/data.tar.gz",
            "sub/src/kept",
        ]
    );
}

#[test]
fn a_tracked_file_counts_wherever_it_lies() {
    let dir = recipe(&[".git/config", "PKGBUILD", "src/shipped.sh"]);
    let git = FakeRunner::answering(0, "PKGBUILD\0src/shipped.sh\0gone\0");
    assert_eq!(
        listed(dir.path(), &git),
        ["PKGBUILD", "gone", "src/shipped.sh"]
    );
}

#[test]
fn tells_what_git_tracks_from_what_it_does_not() {
    let dir = recipe(&[".git/config", "PKGBUILD", "extra.sh"]);
    let git = FakeRunner::answering(0, "PKGBUILD\0");
    let files = list(dir.path(), &git).expect("list");
    assert_eq!(files.tracked, BTreeSet::from(["PKGBUILD".into()]));
    assert_eq!(files.untracked, BTreeSet::from(["extra.sh".into()]));
}

#[test]
fn without_git_nothing_is_left_out_and_git_is_not_run() {
    let dir = recipe(&["PKGBUILD", "src/unpacked", "x-1-1-any.pkg.tar.zst"]);
    let git = FakeRunner::default();
    assert_eq!(listed(dir.path(), &git).len(), 3);
    assert!(git.calls().is_empty());
}

#[test]
fn a_failing_git_is_an_error() {
    let dir = recipe(&[".git/config", "PKGBUILD"]);
    assert!(list(dir.path(), &FakeRunner::answering(128, "")).is_err());
}

#[test]
fn sources_are_named_as_makepkg_names_them() {
    for (source, name) in [
        ("https://h/a/b.tar.gz", Some("b.tar.gz")),
        ("https://h/get?id=1", Some("get?id=1")),
        ("new.zip::https://h/x", Some("new.zip")),
        ("git+https://h/repo.git#commit=1", Some("repo")),
        ("git+https://h/repo/?signed", Some("repo")),
        ("git://h/repo", Some("repo")),
        ("svn+https://h/trunk", Some("trunk")),
        ("lp:project", Some("project")),
        ("fix.patch", None),
        ("name::fix.patch", None),
    ] {
        assert_eq!(download_name(source).as_deref(), name, "{source}");
    }
}
