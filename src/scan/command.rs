//! The `scan` command: sets a scan up from this run's environment, shows how
//! far it is, and prints what it found.

use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::after::setup::Environment;
use crate::after::snapshot::Sources;
use crate::aur_urls::{self, AurSettings};
use crate::builtin::Outside;
use crate::private_dir::PrivateDir;
use crate::runner::SystemRunner;
use crate::sanitize::printable;
use crate::shim;
use crate::supervise;

use super::report::{Scanned, exit, render};
use super::stop::UntilStopped;
use super::traur_cache::OwnCache;
use super::{Scan, listed};

/// The exit status when a signal ended the scan, as shells report one.
const INTERRUPTED: u8 = 130;

/// Returns the exit status; see `report::exit`, 2 when the scan could not run.
pub fn run() -> u8 {
    let stop = match watch_signals() {
        Ok(stop) => stop,
        Err(why) => return failed(&why),
    };
    match scanned(&stop) {
        Ok(scanned) => {
            let text = render(&scanned).join("\n");
            match writeln!(io::stdout().lock(), "{text}") {
                Ok(()) => exit(&scanned),
                Err(error) => failed(&format!("cannot write the result: {error}")),
            }
        }
        Err(why) if why == "interrupted" => INTERRUPTED,
        Err(why) => failed(&why),
    }
}

fn failed(why: &str) -> u8 {
    eprintln!("sos-aur: scan: {}", printable(why));
    2
}

/// Set on a signal that would end us, so that what was made is removed. A
/// second one ends at once: a long read notices the first only when done.
fn watch_signals() -> Result<Arc<AtomicBool>, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let heeded = supervise::heeded().map_err(|error| format!("cannot watch signals: {error}"))?;
    for signal in heeded {
        let status = i32::from(INTERRUPTED);
        // In this order, or the first signal would find the flag it just set.
        signal_hook::flag::register_conditional_shutdown(signal, status, Arc::clone(&stop))
            .and_then(|_| signal_hook::flag::register(signal, Arc::clone(&stop)))
            .map_err(|error| format!("cannot watch signal {signal}: {error}"))?;
    }
    Ok(stop)
}

fn scanned(stop: &Arc<AtomicBool>) -> Result<Scanned, String> {
    let urls = aur_urls::resolve(&AurSettings::default(), &shim::load_conf()?.aur);
    let cache = PrivateDir::create(&env::temp_dir())
        .map_err(|error| format!("no temporary directory: {error}"))?;
    let runner = Rc::new(UntilStopped {
        inner: OwnCache {
            inner: SystemRunner::from_env(),
            home: cache.path().into(),
        },
        stop: Arc::clone(stop),
    });
    let outside = Outside::with_runner(runner, urls.rpc.clone())?;
    let sources = sources(&outside)?;
    let terminal = io::stderr().is_terminal();
    let result = Scan {
        outside: &outside,
        sources: &sources,
        git_url: &urls.git,
        list_url: &list_url(),
        traur_cache: cache.path(),
        progress: &|what| show(terminal, what),
        stop,
    }
    .run();
    show(terminal, "");
    result
}

/// This system's watched places and pacman.
fn sources(outside: &Outside) -> Result<Sources, String> {
    let own = env::current_exe().map_err(|error| format!("cannot find our program: {error}"))?;
    let environment = Environment {
        variable: &|name| env::var_os(name),
        runner: outside.runner.as_ref(),
        system: PathBuf::from("/"),
        own,
    };
    Ok(environment.sources())
}

/// The progress line, over itself; nothing when stderr is not a terminal.
fn show(terminal: bool, what: &str) {
    if !terminal {
        return;
    }
    let line = match what {
        "" => "\r\x1b[K".to_string(),
        what => format!("\r\x1b[Ksos-aur scan: {}", printable(what)),
    };
    // Nothing depends on the progress line.
    let _ = write!(io::stderr(), "{line}");
}

/// The fixed one, and nothing in a release build can say otherwise.
fn list_url() -> String {
    #[cfg(feature = "test-checks")]
    if let Some(mock) = crate::test_checks::list_url() {
        return mock;
    }
    listed::URL.into()
}
