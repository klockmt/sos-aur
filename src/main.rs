//! One program, three roles, picked by the name it is run as.

use std::env;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus};

use rustix::process::{Signal, set_parent_process_death_signal};
use sos_aur::after::channel::Ask;
use sos_aur::allow_command;
use sos_aur::aur_urls::{self, AurSettings, AurUrls};
use sos_aur::builtin::{self, Outside};
use sos_aur::check_command::{self, Checked};
use sos_aur::enable::Setup;
use sos_aur::gate::Gate;
use sos_aur::makepkg::{SystemMakepkg, exit_code};
use sos_aur::sanitize::printable;
use sos_aur::scan;
use sos_aur::session::{self, Session};
use sos_aur::shim;
use sos_aur::terminal::{Terminal, Tty};
use sos_aur::verdict::Verdict;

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
    // paru killed alone must not leave a build running. Everything the gate
    // starts dies with the gate.
    if let Err(error) = set_parent_process_death_signal(Some(Signal::KILL)) {
        terminal.tell(&format!("sos-aur: cannot follow paru, rejected: {error}"));
        return ExitCode::FAILURE;
    }
    let (session, dir, outside) = match gate_context() {
        Ok(found) => found,
        Err(error) => {
            terminal.tell(&format!("sos-aur: no usable session, rejected: {error}"));
            return ExitCode::FAILURE;
        }
    };
    let mut gate = Gate {
        session: &session,
        checks: &builtin::checks(&outside),
        records: outside.records.as_ref(),
        runner: outside.runner.as_ref(),
        terminal: &mut terminal,
        makepkg: &mut SystemMakepkg::new(&session, &dir, outside.runner.as_ref()),
        baseline: &Ask {
            session: session.root().into(),
        },
    };
    let status = gate.answer(&dir, args, &mut io::stdout().lock());
    ExitCode::from(u8::try_from(status).unwrap_or(1))
}

/// The run's session, the clone directory paru called us in, and what the
/// checks use.
fn gate_context() -> io::Result<(Session, PathBuf, Outside)> {
    let root = env::var_os(session::VARIABLE)
        .ok_or_else(|| io::Error::other(format!("{} is not set", session::VARIABLE)))?;
    let session = Session::open(Path::new(&root))?;
    let outside = Outside::from_env(session.aur()?.rpc).map_err(io::Error::other)?;
    Ok((session, env::current_dir()?, outside))
}

const HELP: &str = "Checks AUR packages that paru builds and installs.

  sos-aur enable           typing `paru` runs the checks (DRY_RUN=1 to preview)
  sos-aur disable          remove that link
  sos-aur check <package>  check the AUR recipe without building anything
                           exit 0 clean, 1 suspicious or dangerous, 2 error
  sos-aur scan             check the installed AUR packages and the system
                           entries no package owns; changes nothing
                           exit 0 nothing to look at, 1 something to look at,
                           3 nothing found but not all could be checked, 2 error
                           (traur's `traur scan` also weighs votes, comments
                           and maintainer history, which this does not)
  sos-aur allow <package>  let through what the last block of <package> showed,
                           for that exact recipe";

fn run_command(args: &[OsString]) -> ExitCode {
    let words: Vec<Option<&str>> = args.iter().map(|arg| arg.to_str()).collect();
    let outcome = match words[..] {
        [Some("enable")] => with_setup(|setup| setup.enable()),
        [Some("disable")] => with_setup(|setup| setup.disable()),
        [Some("allow"), Some(name)] => run_allow(name),
        [Some("check"), Some(name)] => return show_checked(run_check(name)),
        [Some("scan")] => return ExitCode::from(scan::command::run()),
        [Some("--help" | "-h" | "help")] => Ok(vec![HELP.into()]),
        _ => {
            eprintln!("sos-aur: got {args:?}, expected a command:\n{HELP}");
            return ExitCode::from(2);
        }
    };
    show(outcome)
}

fn run_check(name: &str) -> Result<Checked, String> {
    let (urls, outside) = from_config()?;
    let checks = builtin::checks(&outside);
    check_command::check(name, &urls.git, &outside, &checks)
}

/// The exit codes of `check`, as `--help` lists them.
fn check_exit(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Clean => 0,
        Verdict::Suspicious | Verdict::Dangerous => 1,
    }
}

fn show_checked(outcome: Result<Checked, String>) -> ExitCode {
    match outcome {
        Ok(checked) => {
            checked.lines.iter().for_each(|line| println!("{line}"));
            ExitCode::from(check_exit(checked.verdict))
        }
        Err(message) => {
            eprintln!("sos-aur: {}", printable(&message));
            ExitCode::from(2)
        }
    }
}

/// The AUR in paru.conf, and what the checks use with it.
fn from_config() -> Result<(AurUrls, Outside), String> {
    let urls = aur_urls::resolve(&AurSettings::default(), &shim::load_conf()?.aur);
    let outside = Outside::from_env(urls.rpc.clone())?;
    Ok((urls, outside))
}

fn run_allow(name: &str) -> Result<Vec<String>, String> {
    let (_, outside) = from_config()?;
    allow_command::allow(name, outside.records.as_ref(), &outside.rpc)
}

fn show(outcome: Result<Vec<String>, String>) -> ExitCode {
    match outcome {
        Ok(lines) => {
            lines.iter().for_each(|line| println!("{line}"));
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("sos-aur: {}", printable(&message));
            ExitCode::FAILURE
        }
    }
}

/// Fills in the setup from the process environment.
fn with_setup(
    action: impl FnOnce(&Setup<'_>) -> Result<Vec<String>, String>,
) -> Result<Vec<String>, String> {
    let own = env::current_exe()
        .and_then(|path| path.canonicalize())
        .map_err(|error| format!("cannot find our own program: {error}"))?;
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .ok_or("HOME is not set to an absolute directory")?;
    let search_path = env::var_os("PATH").unwrap_or_default();
    action(&Setup {
        bin_dir: home.join(".local/bin"),
        own: &own,
        search_path: &search_path,
        dry_run: env::var_os("DRY_RUN").is_some_and(|value| value == "1"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_exits_by_verdict() {
        assert_eq!(check_exit(Verdict::Clean), 0);
        assert_eq!(check_exit(Verdict::Suspicious), 1);
        assert_eq!(check_exit(Verdict::Dangerous), 1);
    }

    #[test]
    fn the_program_name_picks_the_role() {
        assert_eq!(role("/home/x/.local/bin/paru".as_ref()), Role::Shim);
        assert_eq!(role("paru".as_ref()), Role::Shim);
        assert_eq!(role("/run/x/sos-aur-gate".as_ref()), Role::Gate);
        assert_eq!(role("/usr/bin/sos-aur".as_ref()), Role::Command);
    }
}
