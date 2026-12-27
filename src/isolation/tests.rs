use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::private_dir::PrivateDir;
use crate::test_fakes::FakeRunner;

/// Finds the file the sandbox is told to write once up, and writes it.
const STARTS: &str = r#"while [ $# -gt 1 ]; do
    [ "$2" = /build/started ] && echo y >"$1"
    shift
done"#;

/// A clone, a home, the run's scratch and stand-ins for bwrap, pasta and
/// setpriv.
struct Fixture {
    root: PrivateDir,
}

impl Fixture {
    fn new(bwrap: &str) -> Self {
        let root = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        for dir in ["pkg", "home", "scratch", "bin"] {
            fs::create_dir(root.path().join(dir)).expect("mkdir");
        }
        let fixture = Self { root };
        fixture.program("bwrap", bwrap);
        for name in ["pasta", "setpriv"] {
            fixture.program(name, "exit 0");
        }
        fixture
    }

    fn program(&self, name: &str, script: &str) {
        let file = self.path("bin").join(name);
        fs::write(&file, format!("#!/bin/sh\n{script}\n")).expect("write");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn prepare(&self, runner: &FakeRunner, search: &str) -> io::Result<Sandbox> {
        self.prepare_for("-o", runner, search)
    }

    fn prepare_for(&self, arg: &str, runner: &FakeRunner, search: &str) -> io::Result<Sandbox> {
        let host = Host {
            search_path: self.path(search).into(),
            variables: vec![("GITHUB_TOKEN".into(), "secret".into())],
            home: self.path("home"),
            uid: 1000,
            gid: 1000,
            resolv_conf: self.path("resolv.conf"),
            no_ipv6: false,
        };
        let args = [OsString::from(arg)];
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

/// Answers for the configuration and pacman's own, then the two listings of own addresses.
fn settings(buildenv: &str) -> FakeRunner {
    let configuration = format!("\0\0\0\0\0{buildenv}\0");
    FakeRunner::replying([
        FakeRunner::says(&configuration),
        FakeRunner::says("[options]\nDBPath = /var/lib/pacman/\n"),
        FakeRunner::says(""),
        FakeRunner::says(""),
    ])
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
    let fixture = Fixture::new("echo 'no user namespaces' >&2; exit 1");
    let sandbox = fixture
        .prepare_for("--packagelist", &settings("!sign"), "bin")
        .expect("prepare");
    let error = sandbox
        .capture(&["--packagelist".into()])
        .expect_err("down");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("no user namespaces"), "{error}");
}

#[test]
fn a_pasta_that_cannot_start_rejects_with_its_reason() {
    let fixture = Fixture::new("exit 0");
    // Quiet the first time, so that nothing reaches the test output.
    let speaks = r#"for last; do :; done
[ "$last" = /usr/bin/true ] && echo 'no tun device' >&2
exit 1"#;
    fixture.program("setpriv", speaks);
    let sandbox = fixture.prepare(&settings("!sign"), "bin").expect("prepare");
    let why = sandbox.run(&["-o".into()]).expect_err("down").to_string();
    assert!(why.contains("no tun device"), "{why}");
    assert!(why.contains("passt"), "{why}");
}

#[test]
fn a_call_that_started_keeps_its_own_failure() {
    let fixture = Fixture::new(&format!("{STARTS}\nexit 3"));
    let sandbox = fixture
        .prepare_for("--packagelist", &settings("!sign"), "bin")
        .expect("prepare");
    let (status, _) = sandbox.capture(&["--packagelist".into()]).expect("ran");
    assert_eq!(status, 3);
}

#[test]
fn only_calls_with_network_go_through_pasta() {
    let fixture = Fixture::new("exit 0");
    let listing = fixture
        .prepare_for("--printsrcinfo", &settings("!sign"), "bin")
        .expect("prepare");
    let program = PathBuf::from(listing.makepkg(&[]).get_program());
    assert!(program.ends_with("bwrap"), "{program:?}");
    assert!(!listing.plan.network);
    let building = fixture.prepare(&settings("!sign"), "bin").expect("prepare");
    let program = PathBuf::from(building.makepkg(&[]).get_program());
    assert!(program.ends_with("setpriv"), "{program:?}");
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
    let line = sandbox.makepkg(&["-o".into()]);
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
