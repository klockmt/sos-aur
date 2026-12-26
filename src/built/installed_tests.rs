use std::env;
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::private_dir::PrivateDir;
use crate::runner::Output;
use crate::test_fakes::FakeRunner;

fn answer(status: i32, stdout: &str) -> Result<Output, String> {
    Ok(Output {
        status,
        stdout: stdout.into(),
        stderr: Vec::new(),
    })
}

fn installed(
    replies: Vec<Result<Output, String>>,
    database: &Path,
) -> (SystemInstalled, Rc<FakeRunner>) {
    let runner = Rc::new(FakeRunner::replying(replies));
    (
        SystemInstalled::new(runner.clone(), database.into(), database.into()),
        runner,
    )
}

#[test]
fn asks_pacman_once_about_a_package() {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    let entry = dir.path().join("local/tool-1.0-1");
    fs::create_dir_all(&entry).expect("mkdir");
    fs::write(entry.join("install"), "post_install() { :; }\n").expect("write");
    let replies = vec![
        answer(0, "tool 1.0-1\n"),
        answer(0, "/usr/bin/\n/usr/bin/tool\n"),
    ];
    let (installed, runner) = installed(replies, dir.path());
    assert!(installed.owns("tool", Path::new("/usr/bin/tool")));
    assert!(!installed.owns("tool", Path::new("/usr/bin/other")));
    assert_eq!(
        installed.install_script("tool").as_deref(),
        Some("post_install() { :; }\n")
    );
    let calls = runner.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].args, ["-Qlq", "--", "tool"]);
}

#[test]
fn a_provider_a_missing_package_or_no_pacman_count_as_nothing() {
    for reply in [
        answer(0, "bash 5.3-1\n"),
        answer(1, ""),
        Err("pacman is not installed".into()),
    ] {
        let (installed, _) = installed(vec![reply], Path::new("/nowhere"));
        assert!(!installed.owns("sh", Path::new("/usr/bin/sh")));
        assert_eq!(installed.install_script("sh"), None);
    }
    let (installed, runner) = installed(Vec::new(), Path::new("/nowhere"));
    assert!(!installed.owns("--root=/x", Path::new("/usr/bin/sh")));
    assert!(runner.calls().is_empty());
}

#[test]
fn reads_the_bits_of_a_file_and_no_link() {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    let (file, link) = (dir.path().join("f"), dir.path().join("l"));
    fs::write(&file, "x").expect("write");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o4750)).expect("chmod");
    std::os::unix::fs::symlink(&file, &link).expect("link");
    let (installed, _) = installed(Vec::new(), dir.path());
    let status = installed.status(&file).expect("status");
    assert_eq!(status.mode, 0o4750);
    assert_eq!(installed.status(&link), None);
    assert_eq!(installed.capability(&file), None);
    assert_eq!(installed.status(&dir.path().join("none")), None);
}

#[test]
fn pacman_says_whether_a_versioned_dependency_is_met() {
    for (reply, met) in [
        (answer(0, ""), Some(true)),
        (answer(127, "bash<1\n"), Some(false)),
        (answer(1, ""), None),
        (Err("pacman is not installed".into()), None),
    ] {
        let (installed, runner) = installed(vec![reply], Path::new("/nowhere"));
        assert_eq!(installed.satisfies("bash<1"), met);
        assert_eq!(runner.calls()[0].args, ["-T", "--", "bash<1"]);
    }
}

#[test]
fn finds_what_is_there_and_reads_both_pam_directories() {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    for (path, text) in [("etc/pam.d/a", "one"), ("usr/lib/pam.d/b", "two")] {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    }
    let (installed, _) = installed(Vec::new(), dir.path());
    assert!(installed.exists(Path::new("/usr/lib/pam.d/b")));
    assert!(!installed.exists(Path::new("/usr/lib/pam.d/a")));
    let mut texts = installed.login_files();
    texts.sort();
    assert_eq!(texts, ["one", "two"]);
    let text = installed.text(Path::new("/etc/pam.d/a"));
    assert_eq!(text.as_deref(), Some("one"));
    assert_eq!(installed.text(Path::new("/etc/pam.d/none")), None);
    std::os::unix::fs::symlink("a", dir.path().join("etc/pam.d/l")).expect("link");
    let link = installed.link(Path::new("/etc/pam.d/l"));
    assert_eq!(link, Some(PathBuf::from("a")));
    assert_eq!(installed.link(Path::new("/etc/pam.d/a")), None);
}
