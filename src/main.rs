//! One program, three roles, picked by the name it is run as.

use std::env;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{ExitCode, ExitStatus};

use sos_aur::gate::Gate;
use sos_aur::makepkg::{SystemMakepkg, exit_code};
use sos_aur::session::{self, Session};
use sos_aur::terminal::{Terminal, Tty};
use sos_aur::{builtin, shim};

#[derive(Debug, PartialEq, Eq)]
enum Role {
    Shim,
    Gate,
    Command,
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    let role = role(&args.next().unwrap_or_default());
    let args: Vec<OsString> = args.collect();
    match role {
        Role::Shim => run_shim(&args),
        Role::Gate => run_gate(&args),
        Role::Command => run_command(&args),
    }
}

fn role(program: &OsStr) -> Role {
    match Path::new(program).file_name().and_then(OsStr::to_str) {
        Some("paru") => Role::Shim,
        Some(shim::GATE_NAME) => Role::Gate,
        _ => Role::Command,
    }
}

fn run_shim(args: &[OsString]) -> ExitCode {
    match shim::run(args) {
        Ok(status) => pass_on(status),
        Err(message) => {
            eprintln!("sos-aur: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Ends the way paru did: same exit code, or killed by the same signal.
fn pass_on(status: ExitStatus) -> ExitCode {
    if let Some(signal) = status.signal()
        && let Err(error) = signal_hook::low_level::emulate_default_handler(signal)
    {
        eprintln!("sos-aur: cannot raise signal {signal}: {error}");
    }
    ExitCode::from(u8::try_from(exit_code(status)).unwrap_or(1))
}

fn run_gate(args: &[OsString]) -> ExitCode {
    let mut terminal = Tty::default();
    let opened = env::var_os(session::VARIABLE)
        .ok_or_else(|| io::Error::other(format!("{} is not set", session::VARIABLE)))
        .and_then(|root| Session::open(Path::new(&root)))
        .and_then(|session| Ok((session, env::current_dir()?)));
    let (session, dir) = match opened {
        Ok(found) => found,
        Err(error) => {
            terminal.tell(&format!("sos-aur: no usable session, rejected: {error}"));
            return ExitCode::FAILURE;
        }
    };
    let mut gate = Gate {
        session: &session,
        checks: &builtin::checks(),
        terminal: &mut terminal,
        makepkg: &mut SystemMakepkg,
    };
    let status = gate.answer(&dir, args, &mut io::stdout().lock());
    ExitCode::from(u8::try_from(status).unwrap_or(1))
}

fn run_command(args: &[OsString]) -> ExitCode {
    eprintln!("sos-aur: unknown command {args:?}");
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_name_picks_the_role() {
        assert_eq!(role("/home/x/.local/bin/paru".as_ref()), Role::Shim);
        assert_eq!(role("paru".as_ref()), Role::Shim);
        assert_eq!(role("/run/x/sos-aur-gate".as_ref()), Role::Gate);
        assert_eq!(role("/usr/bin/sos-aur".as_ref()), Role::Command);
    }
}
