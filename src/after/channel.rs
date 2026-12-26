//! The snapshot taken before an install lives in the shim's memory, where no
//! file a script could rewrite holds it. The gate asks for it over a socket in
//! the session directory and waits until it is taken.
//!
//! One is taken only while pacman has done nothing since the first was asked
//! for and no transaction is running, so what installed code asks for cannot
//! hide what it did. The names of the packages
//! about to be installed are kept in memory too, before they can be.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use super::pacman::Marker;
use super::snapshot::{Snapshot, Sources};

const SOCKET: &str = "snapshot.sock";
/// Longer than any snapshot takes; after it the gate goes on without one.
const PATIENCE: Duration = Duration::from_secs(60);

/// What the gate tells before paru may install.
pub trait Baseline {
    fn before_install(&self) -> io::Result<()>;
}

/// Asks the shim of this run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub session: PathBuf,
}

impl Baseline for Ask {
    fn before_install(&self) -> io::Result<()> {
        let mut stream = UnixStream::connect(self.session.join(SOCKET))?;
        stream.set_read_timeout(Some(PATIENCE))?;
        let mut done = Vec::new();
        stream.read_to_end(&mut done)?;
        match done.is_empty() {
            false => Ok(()),
            true => Err(io::Error::other("the shim took no snapshot")),
        }
    }
}

/// The snapshot, and pacman's state when one was first asked for.
#[derive(Debug, Default)]
struct State {
    kept: Kept,
    first: Option<Marker>,
}

/// What the shim has to compare with.
#[derive(Debug, Default)]
pub enum Kept {
    #[default]
    Never,
    Failed(String),
    Taken(Box<Snapshot>),
}

/// The AUR packages the gate has let through so far.
pub type Names = Box<dyn Fn() -> BTreeSet<String> + Send>;

/// The shim's end.
#[derive(Debug, Clone, Default)]
pub struct Keeper {
    state: Arc<Mutex<State>>,
    names: Arc<Mutex<BTreeSet<String>>>,
}

impl Keeper {
    /// Answers for as long as the program runs.
    pub fn listen(session: &Path, sources: Sources, names: Names) -> io::Result<Self> {
        let listener = UnixListener::bind(session.join(SOCKET))?;
        let keeper = Self::default();
        let serving = keeper.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                locked(&serving.names).extend(names());
                serving.answer(stream, &sources);
            }
        });
        Ok(keeper)
    }

    /// Nothing is read from the caller, which therefore cannot make us wait.
    fn answer(&self, mut stream: UnixStream, sources: &Sources) {
        self.refresh(sources);
        // A gate that is gone asks nothing more.
        let _ = stream.write_all(b"ok\n");
    }

    pub fn refresh(&self, sources: &Sources) {
        let mut state = locked(&self.state);
        let now = sources.pacman.marker();
        let first = *state.first.get_or_insert(now);
        // A script runs while the database is locked, or after it changed.
        if first != now || (sources.pacman.busy() && !matches!(state.kept, Kept::Never)) {
            return;
        }
        match sources.take() {
            Ok(snapshot) => state.kept = Kept::Taken(Box::new(snapshot)),
            // An older one still holds.
            Err(why) if !matches!(state.kept, Kept::Taken(_)) => state.kept = Kept::Failed(why),
            Err(_) => {}
        }
    }

    pub fn take(&self) -> Kept {
        std::mem::take(&mut locked(&self.state).kept)
    }

    pub fn names(&self) -> BTreeSet<String> {
        locked(&self.names).clone()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::after::fake_system::FakeSystem;
    use crate::private_dir::PrivateDir;

    fn items(keeper: &Keeper) -> Vec<PathBuf> {
        match keeper.take() {
            Kept::Taken(snapshot) => snapshot.items.keys().cloned().collect(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn asking_takes_the_snapshot_before_it_returns() {
        let system = FakeSystem::new();
        system.write("etc/cron.d/a", "x");
        let session = PrivateDir::create(&std::env::temp_dir()).expect("session");
        let names: Names = Box::new(|| ["a".to_string()].into());
        let keeper = Keeper::listen(session.path(), system.sources(), names).expect("listen");
        let ask = Ask {
            session: session.path().into(),
        };
        ask.before_install().expect("ask");
        assert!(keeper.names().contains("a"));
        system.write("etc/cron.d/later", "x");
        let seen = items(&keeper);
        assert!(seen.contains(&system.path("etc/cron.d/a")));
        assert!(!seen.contains(&system.path("etc/cron.d/later")));
    }

    #[test]
    fn it_is_retaken_only_while_pacman_has_done_nothing() {
        let system = FakeSystem::new();
        let keeper = Keeper::default();
        let sources = system.sources();
        keeper.refresh(&sources);
        system.write("etc/cron.d/before", "x");
        keeper.refresh(&sources);
        system.install("evil-1-1", &[]);
        system.write("etc/cron.d/after", "x");
        keeper.refresh(&sources);
        let seen = items(&keeper);
        assert!(seen.contains(&system.path("etc/cron.d/before")));
        assert!(!seen.contains(&system.path("etc/cron.d/after")));
    }

    #[test]
    fn a_failure_is_kept_as_such_and_does_not_lose_an_older_one() {
        let system = FakeSystem::new();
        let keeper = Keeper::default();
        let sources = system.sources();
        system.remove("etc/passwd");
        keeper.refresh(&sources);
        assert!(matches!(keeper.take(), Kept::Failed(_)));
        system.write("etc/passwd", "");
        keeper.refresh(&sources);
        system.remove("etc/passwd");
        keeper.refresh(&sources);
        assert!(matches!(keeper.take(), Kept::Taken(_)));
    }

    /// Otherwise a script could ask once its work is done and be believed.
    #[test]
    fn nothing_is_taken_after_an_install_when_the_first_one_failed() {
        let system = FakeSystem::new();
        let keeper = Keeper::default();
        let sources = system.sources();
        system.remove("etc/passwd");
        keeper.refresh(&sources);
        system.install("evil-1-1", &[]);
        system.write("etc/passwd", "");
        keeper.refresh(&sources);
        assert!(matches!(keeper.take(), Kept::Failed(_)));
    }

    #[test]
    fn a_locked_database_keeps_the_older_snapshot() {
        let system = FakeSystem::new();
        let keeper = Keeper::default();
        keeper.refresh(&system.sources());
        system.write("var/lib/pacman/db.lck", "");
        system.write("etc/cron.d/in-a-transaction", "x");
        keeper.refresh(&system.sources());
        assert!(!items(&keeper).contains(&system.path("etc/cron.d/in-a-transaction")));
    }

    #[test]
    fn without_a_shim_the_gate_learns_it() {
        let ask = Ask {
            session: "/nonexistent".into(),
        };
        assert!(ask.before_install().is_err());
    }
}
