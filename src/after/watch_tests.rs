use super::*;
use crate::after::channel::{Ask, Baseline};
use crate::after::fake_system::{FakeGzip, FakeSystem};
use crate::private_dir::PrivateDir;

fn installing() -> Recorded {
    Recorded {
        install_point: true,
        ..Recorded::default()
    }
}

fn started(system: &FakeSystem) -> (PrivateDir, Watch) {
    let session = PrivateDir::create(&std::env::temp_dir()).expect("session");
    let watch = Watch::start(session.path(), system.sources(), Box::new(Default::default));
    (session, watch)
}

fn ask(session: &PrivateDir) {
    let ask = Ask {
        session: session.path().into(),
    };
    ask.before_install().expect("ask");
}

#[test]
fn compares_what_was_there_when_the_gate_asked_with_the_end() {
    let system = FakeSystem::new();
    let (session, watch) = started(&system);
    system.write("etc/cron.d/before", "x");
    ask(&session);
    system.install("evil-1-1", &[]);
    system.write("etc/cron.d/evil", "x");
    let text = watch.finish(installing(), &FakeGzip).expect("report");
    assert!(text.contains("etc/cron.d/evil (in no package)"), "{text}");
    assert!(!text.contains("cron.d/before"), "{text}");
}

#[test]
fn silent_when_pacman_installed_nothing_since() {
    let system = FakeSystem::new();
    let (session, watch) = started(&system);
    ask(&session);
    system.write("home/u/.bashrc", "edited by the user");
    assert_eq!(watch.finish(installing(), &FakeGzip), None);
}

#[test]
fn silent_when_the_gate_let_nothing_reach_paru() {
    let system = FakeSystem::new();
    let (_session, watch) = started(&system);
    system.install("repo-1-1", &[]);
    assert_eq!(watch.finish(Recorded::default(), &FakeGzip), None);
}

#[test]
fn a_snapshot_that_is_missing_is_said_and_never_called_clean() {
    let system = FakeSystem::new();
    let (_session, never) = started(&system);
    let mut broken = system.sources();
    broken.pacman.database = system.path("nowhere");
    let session = PrivateDir::create(&std::env::temp_dir()).expect("session");
    let failed = Watch::start(session.path(), broken, Box::new(Default::default));
    ask(&session);
    let nowhere = Path::new("/nonexistent");
    let unbound = Watch::start(nowhere, system.sources(), Box::new(Default::default));
    for watch in [never, failed, unbound, Watch::unable("elsewhere")] {
        let text = watch.finish(installing(), &FakeGzip).expect("report");
        assert!(text.contains("no comparison was made: "), "{text}");
        assert!(!text.contains("nothing"), "{text}");
    }
}
