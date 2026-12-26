use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::private_dir::PrivateDir;
use crate::test_fakes::FakeRunner;

/// A clone, a home, the run's scratch and a stand-in bwrap.
struct Fixture {
    root: PrivateDir,
}

impl Fixture {
    fn new(bwrap: &str) -> Self {
        let root = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        for dir in ["pkg", "home", "scratch", "bin"] {
            fs::create_dir(root.path().join(dir)).expect("mkdir");
        }
        let program = root.path().join("bin/bwrap");
        fs::write(&program, format!("#!/bin/sh\n{bwrap}\n")).expect("write");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("chmod");
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn prepare(&self, runner: &FakeRunner, search: &str) -> io::Result<Sandbox> {
        let host = Host {
            search_path: self.path(search).into(),
            variables: vec![("GITHUB_TOKEN".into(), "secret".into())],
            home: self.path("home"),
            uid: 1000,
            gid: 1000,
        };
        let args = [OsString::from("-o")];
        let request = Request {
            clone: &self.path("pkg"),
            args: &args,
            scratch: &self.path("scratch"),
            keys: &[],
            recipe: &[],
        };
        Sandbox::prepare(&request, &host, runner)
    }
}

fn settings(buildenv: &str) -> FakeRunner {
    FakeRunner::answering(0, &format!("\0\0\0\0\0{buildenv}\0"))
}

fn why(outcome: io::Result<Sandbox>) -> String {
    let error = outcome.err().expect("refused");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    error.to_string()
}

#[test]
fn a_missing_bwrap_rejects_and_says_what_to_install() {
    let fixture = Fixture::new("exit 0");
    let why = why(fixture.prepare(&settings("!sign"), "empty"));
    assert!(why.contains("bwrap is not installed"), "{why}");
    assert!(why.contains("bubblewrap"), "{why}");
}

#[test]
fn a_bwrap_that_cannot_start_rejects_with_its_reason() {
    let fixture = Fixture::new("echo 'bwrap: no namespaces' >&2; exit 1");
    let why = why(fixture.prepare(&settings("!sign"), "bin"));
    assert!(why.contains("bwrap: no namespaces"), "{why}");
    assert!(why.contains("user.max_user_namespaces"), "{why}");
    assert!(!fixture.path("pkg/.git").exists());
}

#[test]
fn signing_is_refused() {
    let fixture = Fixture::new("exit 0");
    let why = why(fixture.prepare(&settings("sign"), "bin"));
    assert!(why.contains("private key"), "{why}");
}

#[test]
fn a_clone_that_holds_the_home_is_refused() {
    let fixture = Fixture::new("exit 0");
    let mut sandbox_clone = fixture.path("home");
    sandbox_clone.pop();
    let host_home = fixture.path("home");
    assert!(shared::forbid_broad("the build directory", &sandbox_clone, &host_home).is_err());
}

#[test]
fn a_prepared_sandbox_carries_no_secret() {
    let fixture = Fixture::new("exit 0");
    let sandbox = fixture.prepare(&settings("!sign"), "bin").expect("prepare");
    let line = sandbox.command(&["-o".into()]);
    let words: Vec<_> = line.get_args().map(|arg| arg.to_string_lossy()).collect();
    assert!(!words.iter().any(|word| word.contains("secret")));
    assert_eq!(words.last().expect("args"), "-o");
    assert!(sandbox.plan.network);
}

#[test]
fn only_listing_calls_go_without_network() {
    assert!(lists(&["--packagelist".into()]));
    assert!(!lists(&["-feA".into()]));
}
