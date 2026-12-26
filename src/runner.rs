//! External programs. They are found only in absolute PATH entries, because the
//! gate runs inside a clone, where a relative entry would run a file the recipe
//! ships. Output goes to files, so a grandchild holding it open cannot hang us.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::private_dir::PrivateDir;

/// More than any answer we read; a longer one is refused.
const MAX_OUTPUT: u64 = 8 << 20;
const POLL: Duration = Duration::from_millis(10);

/// One program to run. `env` sets a variable, or removes it with `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub program: &'static str,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, Option<OsString>)>,
    pub timeout: Duration,
}

impl Call {
    /// ```
    /// use std::time::Duration;
    /// use sos_aur::runner::Call;
    /// let call = Call::new("git", ["--version"], Duration::from_secs(5));
    /// assert_eq!(call.args, ["--version"]);
    /// ```
    pub fn new<I, S>(program: &'static str, args: I, timeout: Duration) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self {
            program,
            args: args.into_iter().map(Into::into).collect(),
            env: Vec::new(),
            timeout,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Reads a program's standard output as it arrives.
pub type Consume<'a> = dyn FnMut(&mut dyn Read) -> io::Result<()> + 'a;

pub trait Runner {
    /// `Err` says why there is no exit status: missing, killed or too slow.
    fn run(&self, call: &Call) -> Result<Output, String>;

    /// Like `run`, for output of any size: `consume` gets it and the returned
    /// `stdout` is empty. This version holds it all in memory, for fakes.
    fn stream(&self, call: &Call, consume: &mut Consume<'_>) -> Result<Output, String> {
        let mut output = self.run(call)?;
        let stdout = std::mem::take(&mut output.stdout);
        consume(&mut stdout.as_slice()).map_err(|error| error.to_string())?;
        Ok(output)
    }
}

pub struct SystemRunner {
    search_path: OsString,
}

impl SystemRunner {
    pub fn new(search_path: OsString) -> Self {
        Self { search_path }
    }

    pub fn from_env() -> Self {
        Self::new(env::var_os("PATH").unwrap_or_default())
    }
}

impl SystemRunner {
    fn program(&self, call: &Call) -> Result<PathBuf, String> {
        find(&self.search_path, call.program)
            .ok_or_else(|| format!("{} is not installed (not in PATH)", call.program))
    }
}

impl Runner for SystemRunner {
    fn run(&self, call: &Call) -> Result<Output, String> {
        let program = self.program(call)?;
        let failed = |error: io::Error| format!("cannot run {}: {error}", program.display());
        let dir = PrivateDir::create(&env::temp_dir()).map_err(failed)?;
        let (out, err) = (dir.path().join("stdout"), dir.path().join("stderr"));
        let stdout = File::create(&out).map_err(failed)?;
        let mut child = spawn(&program, call, stdout.into(), &err).map_err(failed)?;
        let status = wait(&mut child, call.timeout)
            .map_err(failed)?
            .ok_or_else(|| too_slow(call))?;
        let mut output = finish(call.program, status, &err)?;
        output.stdout = read_output(call.program, &out)?;
        Ok(output)
    }

    fn stream(&self, call: &Call, consume: &mut Consume<'_>) -> Result<Output, String> {
        let program = self.program(call)?;
        let failed = |error: io::Error| format!("cannot run {}: {error}", program.display());
        let dir = PrivateDir::create(&env::temp_dir()).map_err(failed)?;
        let err = dir.path().join("stderr");
        let started = Instant::now();
        let mut child = spawn(&program, call, Stdio::piped(), &err).map_err(failed)?;
        let mut pipe = child.stdout.take().ok_or("no pipe to read from")?;
        let child = Arc::new(Mutex::new(child));
        let watchdog = Watchdog::start(child.clone(), call.timeout);
        let consumed =
            consume(&mut pipe).and_then(|()| io::copy(&mut pipe, &mut io::sink()).map(drop));
        if consumed.is_err() {
            locked(&child).kill().map_err(failed)?;
        }
        let late = watchdog.stop();
        let left = call.timeout.saturating_sub(started.elapsed());
        let status = wait(&mut locked(&child), left).map_err(failed)?;
        let status = status.filter(|_| !late).ok_or_else(|| too_slow(call))?;
        consumed.map_err(|error| format!("{} output: {error}", call.program))?;
        finish(call.program, status, &err)
    }
}

/// Kills a child that is still writing when its time is up, which ends a read
/// that would otherwise wait for it.
struct Watchdog {
    done: Sender<()>,
    thread: JoinHandle<bool>,
}

impl Watchdog {
    fn start(child: Arc<Mutex<Child>>, timeout: Duration) -> Self {
        let (done, finished) = mpsc::channel::<()>();
        let thread = thread::spawn(move || {
            let late = finished.recv_timeout(timeout) == Err(RecvTimeoutError::Timeout);
            // A child that is gone already needs no kill.
            late && locked(&child).kill().is_ok()
        });
        Self { done, thread }
    }

    /// Whether it had to kill.
    fn stop(self) -> bool {
        drop(self.done);
        self.thread.join().unwrap_or(true)
    }
}

fn locked(child: &Mutex<Child>) -> MutexGuard<'_, Child> {
    child.lock().unwrap_or_else(PoisonError::into_inner)
}

fn too_slow(call: &Call) -> String {
    format!("{} took over {:?}", call.program, call.timeout)
}

pub(crate) fn find(search_path: &OsStr, program: &str) -> Option<PathBuf> {
    env::split_paths(search_path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(program))
        .find(|path| {
            fs::metadata(path)
                .is_ok_and(|found| found.is_file() && found.permissions().mode() & 0o111 != 0)
        })
}

fn spawn(program: &Path, call: &Call, stdout: Stdio, err: &Path) -> io::Result<Child> {
    let mut command = Command::new(program);
    command
        .args(&call.args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(File::create(err)?);
    for (name, value) in &call.env {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    command.spawn()
}

/// `None` when the child had to be killed for taking too long.
fn wait(child: &mut Child, timeout: Duration) -> io::Result<Option<ExitStatus>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Ok(None);
        }
        thread::sleep(POLL);
    }
}

/// The exit status and what was said on standard error.
fn finish(program: &str, status: ExitStatus, err: &Path) -> Result<Output, String> {
    let status = status
        .code()
        .ok_or_else(|| format!("{program} was killed: {status}"))?;
    Ok(Output {
        status,
        stdout: Vec::new(),
        stderr: read_output(program, err)?,
    })
}

fn read_output(program: &str, path: &Path) -> Result<Vec<u8>, String> {
    read_capped(path, MAX_OUTPUT).map_err(|error| format!("{program} output: {error}"))
}

fn read_capped(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other(format!("more than {limit} bytes")));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "runner_tests.rs"]
mod tests;
