use std::env;
use std::fs;

use super::*;
use crate::archive::fixture::{Member, tar};
use crate::built::fixture::FakeInstalled;
use crate::private_dir::PrivateDir;
use crate::runner::Output;
use crate::test_fakes::FakeRunner;
use crate::verdict::Verdict;
use crate::vetted::Vetted;

/// Archives on disk, and the replies bsdcat and bsdtar give for each.
struct Fixtures {
    dir: PrivateDir,
    paths: Vec<PathBuf>,
    replies: Vec<Result<Output, String>>,
}

fn reply(stdout: Vec<u8>) -> Result<Output, String> {
    Ok(Output {
        status: 0,
        stdout,
        stderr: Vec::new(),
    })
}

impl Fixtures {
    fn new() -> Self {
        Self {
            dir: PrivateDir::create(&env::temp_dir()).expect("dir"),
            paths: Vec::new(),
            replies: Vec::new(),
        }
    }

    fn package(mut self, name: &str, mut members: Vec<Member>) -> Self {
        let info = format!("pkgname = {name}\n");
        add_directories(&mut members);
        members.insert(0, Member::file(".PKGINFO", info.as_bytes()));
        let names: String = members
            .iter()
            .map(|member| format!("{}\n", String::from_utf8_lossy(&member.name)))
            .collect();
        let path = self.dir.path().join(format!("{name}-1-1-any.pkg.tar"));
        fs::write(&path, tar(&members)).expect("write");
        self.paths.push(path);
        self.replies.push(reply(tar(&members)));
        self.replies.push(reply(names.into_bytes()));
        self
    }

    fn check(self) -> Report {
        let runner: Rc<dyn Runner> = Rc::new(FakeRunner::replying(self.replies));
        let checks = BuiltArchives {
            traur: Traur::new(runner.clone()),
            installed: Box::new(FakeInstalled::default()),
            runner,
        };
        let built = Built {
            package_base: "base",
            declared: &[],
            archives: &self.paths,
            vetted: &Vetted::default(),
        };
        checks.check(&built).expect("report")
    }
}

/// The directories makepkg stores above each member.
fn add_directories(members: &mut Vec<Member>) {
    let names: Vec<String> = members
        .iter()
        .map(|member| String::from_utf8_lossy(&member.name).into_owned())
        .collect();
    let above = |name: &String| {
        let ends = name.trim_end_matches('/').match_indices('/');
        ends.map(|(at, _)| name[..=at].to_string())
            .collect::<Vec<_>>()
    };
    let missing: std::collections::BTreeSet<String> = names
        .iter()
        .flat_map(above)
        .filter(|directory| !names.contains(directory))
        .collect();
    members.splice(0..0, missing.iter().map(|name| Member::dir(name)));
}

fn setuid(name: &str) -> Member {
    let mut member = Member::file(name, b"elf");
    member.mode = 0o4755;
    member
}

#[test]
fn a_package_with_nothing_of_note_is_clean() {
    let members = vec![Member::dir("usr/"), Member::file("usr/bin/a", b"x")];
    let report = Fixtures::new().package("good", members).check();
    assert_eq!(report, Report::default());
}

#[test]
fn every_archive_of_a_split_package_is_checked_and_named() {
    let report = Fixtures::new()
        .package("one", vec![Member::file("usr/bin/a", b"x")])
        .package("two", vec![setuid("usr/bin/b")])
        .check();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].message,
        "two: runs with its owner's rights (setuid): usr/bin/b"
    );
}

#[test]
fn a_malformed_archive_is_dangerous_and_bound_to_its_digest() {
    let members = vec![Member::file("usr/a", b"1"), Member::file("usr/a", b"2")];
    let report = Fixtures::new().package("bad", members).check();
    assert_eq!(report.verdict(), Verdict::Dangerous);
    let finding = &report.findings[0];
    assert_eq!(finding.id, "archive-malformed");
    let detail = finding.detail.as_deref().expect("detail");
    assert!(
        detail.contains("stored twice: usr/a; archive sha256 "),
        "{detail}"
    );
}

#[test]
fn an_archive_that_cannot_be_read_is_not_remembered() {
    let mut built = Fixtures::new().package("bad", Vec::new());
    built.replies = vec![Err("bsdcat is not installed (not in PATH)".into())];
    let report = built.check();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].id, "archive-unread");
    assert!(!report.findings[0].rememberable);
}

#[test]
fn keeps_the_text_of_the_files_that_are_judged_by_it() {
    for path in [
        ".PKGINFO",
        ".INSTALL",
        "usr/share/libalpm/hooks/a.hook",
        "lib/udev/rules.d/a.rules",
        "usr/lib/systemd/system/a.service",
        "usr/src/a-1/dkms.conf",
    ] {
        assert!(wanted(path), "{path}");
    }
    for path in [".BUILDINFO", "usr/bin/a", "usr/share/doc/a"] {
        assert!(!wanted(path), "{path}");
    }
}

#[test]
fn an_installed_package_is_judged_from_the_members_given() {
    let runner: Rc<dyn Runner> = Rc::new(FakeRunner::default());
    let checks = BuiltArchives {
        traur: Traur::new(runner.clone()),
        installed: Box::new(FakeInstalled::default()),
        runner,
    };
    let preload = crate::built::fixture::file("etc/ld.so.preload", "/usr/lib/x.so\n");
    let report = checks.installed("pkg", &|_| Contents {
        entries: vec![preload.clone()],
        failure: None,
    });
    assert_eq!(report.verdict(), Verdict::Dangerous, "{report:?}");
    let lost = checks.installed("pkg", &|_| Contents {
        entries: Vec::new(),
        failure: Some(Failure::Unchecked("gone".into())),
    });
    assert_eq!(lost.findings[0].id, "archive-unread");
}
