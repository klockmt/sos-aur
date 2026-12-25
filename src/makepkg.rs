//! The real makepkg, the one plain paru would have run.

use std::ffi::OsString;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Stdio};

use crate::session;

pub trait Makepkg {
    /// Runs with the terminal's streams and returns the exit status.
    fn run(&mut self, args: &[OsString]) -> io::Result<i32>;

    /// Like `run`, but keeps stdout.
    fn capture(&mut self, args: &[OsString]) -> io::Result<(i32, Vec<u8>)>;
}

pub struct SystemMakepkg;

impl SystemMakepkg {
    fn command(args: &[OsString]) -> Command {
        let mut command = Command::new("makepkg");
        // Recipe code has no business knowing where the decisions are kept.
        command.args(args).env_remove(session::VARIABLE);
        // Lets a test PKGBUILD tell whether it was loaded through the gate.
        #[cfg(feature = "test-checks")]
        command.env("SOSAUR_GATE", "1");
        command
    }
}

impl Makepkg for SystemMakepkg {
    fn run(&mut self, args: &[OsString]) -> io::Result<i32> {
        Ok(exit_code(Self::command(args).status()?))
    }

    fn capture(&mut self, args: &[OsString]) -> io::Result<(i32, Vec<u8>)> {
        let output = Self::command(args).stderr(Stdio::inherit()).output()?;
        Ok((exit_code(output.status), output.stdout))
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

    #[test]
    fn the_session_is_hidden_from_makepkg() {
        let command = SystemMakepkg::command(&["-o".into()]);
        let hidden = command
            .get_envs()
            .any(|(name, value)| name == session::VARIABLE && value.is_none());
        assert!(hidden);
    }
}
