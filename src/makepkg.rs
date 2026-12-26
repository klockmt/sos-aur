//! The real makepkg, run inside the build isolation.

use std::ffi::OsString;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use crate::isolation::{self, Host, Request, Sandbox, Shared};
use crate::runner::Runner;
use crate::session::Session;

pub trait Makepkg {
    /// Runs with the output going to ours and returns the exit status.
    fn run(&mut self, args: &[OsString]) -> io::Result<i32>;

    /// Like `run`, but keeps stdout.
    fn capture(&mut self, args: &[OsString]) -> io::Result<(i32, Vec<u8>)>;

    /// The directory the archives of the last call go to.
    fn package_dir(&mut self) -> io::Result<PathBuf>;

    /// A proxy variable that points at this machine, which no build reaches.
    fn local_proxy(&self) -> Option<&'static str>;

    /// Refuses a listed archive that another package made.
    fn claim(&mut self, listed: &[PathBuf]) -> io::Result<()>;

    /// Puts what the last call built for `listed` where paru reads it.
    fn publish(&mut self, listed: &[PathBuf]) -> io::Result<()>;
}

pub struct SystemMakepkg<'a> {
    session: &'a Session,
    clone: &'a Path,
    runner: &'a dyn Runner,
    /// The shared directories of the last call.
    shared: Option<Shared>,
}

impl<'a> SystemMakepkg<'a> {
    /// ```no_run
    /// use sos_aur::{makepkg::SystemMakepkg, runner::SystemRunner, session::Session};
    /// let session = Session::open("/run/user/1000/sos-aur-x".as_ref())?;
    /// let runner = SystemRunner::from_env();
    /// let makepkg = SystemMakepkg::new(&session, "/clone/pkg".as_ref(), &runner);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn new(session: &'a Session, clone: &'a Path, runner: &'a dyn Runner) -> Self {
        Self {
            session,
            clone,
            runner,
            shared: None,
        }
    }

    fn sandbox(&mut self, args: &[OsString]) -> io::Result<Sandbox> {
        let scratch = self.session.scratch()?;
        let keys = self.session.keys(self.clone)?;
        let digests = self.session.digests(self.clone)?;
        let files = digests.map(|digests| digests.files).unwrap_or_default();
        let recipe: Vec<String> = files.into_iter().map(|(name, _)| name).collect();
        let request = Request {
            clone: self.clone,
            args,
            scratch: &scratch,
            keys: &keys,
            recipe: &recipe,
        };
        let sandbox = Sandbox::prepare(&request, &Host::from_env()?, self.runner)?;
        self.shared = Some(sandbox.shared.clone());
        Ok(sandbox)
    }

    fn shared(&self) -> io::Result<&Shared> {
        let missing = || io::Error::other("no makepkg call was made yet");
        self.shared.as_ref().ok_or_else(missing)
    }
}

impl Makepkg for SystemMakepkg<'_> {
    fn run(&mut self, args: &[OsString]) -> io::Result<i32> {
        self.sandbox(args)?.run(args)
    }

    fn capture(&mut self, args: &[OsString]) -> io::Result<(i32, Vec<u8>)> {
        self.sandbox(args)?.capture(args)
    }

    fn package_dir(&mut self) -> io::Result<PathBuf> {
        Ok(self.shared()?.package_dir.clone())
    }

    fn local_proxy(&self) -> Option<&'static str> {
        isolation::proxy_on_this_machine(std::env::vars_os())
    }

    fn claim(&mut self, listed: &[PathBuf]) -> io::Result<()> {
        self.shared()?.claim(listed)
    }

    fn publish(&mut self, listed: &[PathBuf]) -> io::Result<()> {
        let declared = self.session.names(self.clone)?;
        self.shared()?.publish(listed, &declared)
    }
}

/// The exit status as a shell would report it.
pub fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_follow_the_shell_convention() {
        assert_eq!(exit_code(ExitStatus::from_raw(3 << 8)), 3);
        assert_eq!(exit_code(ExitStatus::from_raw(2)), 130);
    }
}
