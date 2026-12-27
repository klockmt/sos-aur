//! What runs when the user types `paru`: the real paru, told to use the gate.

use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use crate::after::attribute::Run;
use crate::after::setup::Environment;
use crate::after::watch::{Recorded, Watch};
use crate::aur_urls::{self, AurUrls};
use crate::paru_args::{self, Invocation};
use crate::paru_conf::{self, ParuConf, Sources};
use crate::private_dir::PrivateDir;
use crate::runner::SystemRunner;
use crate::session::{self, Session};
use crate::summary::summary;
use crate::{real_paru, supervise};

/// The name the gate is run as; `main` picks the mode by it.
pub const GATE_NAME: &str = "sos-aur-gate";

/// Makepkg values that mean what paru does anyway.
const DEFAULT_MAKEPKG: [&str; 2] = ["makepkg", "/usr/bin/makepkg"];

pub fn run(args: &[OsString]) -> Result<ExitStatus, String> {
    let own = env::current_exe()
        .and_then(|path| path.canonicalize())
        .map_err(|error| format!("cannot find our own program: {error}"))?;
    let search_path = env::var_os("PATH").unwrap_or_default();
    let paru = real_paru::find(&search_path, &own)
        .ok_or_else(|| format!("no paru program in PATH {search_path:?}"))?;
    let invocation = paru_args::read(args);
    // Without a build the gate is not called, and a broken paru.conf is paru's
    // to report.
    let mut urls = None;
    if invocation.may_build {
        let conf = load_conf()?;
        refuse_bypass(&invocation, &conf)?;
        urls = Some(aur_urls::resolve(&invocation.aur, &conf.aur));
    }
    run_gated(&paru, &own, args, &invocation, urls)
}

pub fn load_conf() -> Result<ParuConf, String> {
    let variable = |name: &str| env::var(name).ok();
    paru_conf::load(&Sources {
        system: Path::new("/etc/paru.conf"),
        variable: &variable,
    })
}

/// Settings under which paru would build without asking the gate.
fn refuse_bypass(invocation: &Invocation, conf: &ParuConf) -> Result<(), String> {
    if invocation.chroot.unwrap_or(conf.chroot) {
        return Err(
            "Chroot mode is on (--chroot or paru.conf): paru builds there without \
             calling the gate. Use --nochroot, or /usr/bin/paru to go unchecked."
                .into(),
        );
    }
    refuse_makepkg(invocation, conf)
}

fn refuse_makepkg(invocation: &Invocation, conf: &ParuConf) -> Result<(), String> {
    let configured = conf.makepkg.as_deref();
    let own = configured.filter(|makepkg| !DEFAULT_MAKEPKG.contains(makepkg));
    if invocation.own_makepkg || own.is_some() {
        let source = own.map_or("--makepkg".into(), |path| {
            format!("Makepkg = {path} in paru.conf")
        });
        return Err(format!(
            "{source} conflicts with the gate, which replaces makepkg. Remove it, \
             or use /usr/bin/paru to go unchecked."
        ));
    }
    Ok(())
}

fn run_gated(
    paru: &Path,
    own: &Path,
    args: &[OsString],
    invocation: &Invocation,
    urls: Option<AurUrls>,
) -> Result<ExitStatus, String> {
    let failed = |error: std::io::Error| format!("cannot run {}: {error}", paru.display());
    let (dir, scratch) = private_dirs().map_err(failed)?;
    let no_confirm = invocation.no_confirm;
    let session = prepare(dir.path(), scratch.path(), no_confirm, urls).map_err(failed)?;
    let mut command = gated_paru(paru, own, args, &session, dir.path()).map_err(failed)?;
    // A query or a search can install nothing, so nothing is read for it.
    let may_build = invocation.may_build;
    let watch = may_build.then(|| watch(&session, own, invocation.other_root));
    let status = supervise::run(&mut command).map_err(failed)?;
    report(&session);
    after_install(watch, &session);
    Ok(status)
}

/// paru, told to call the gate in `dir` for what it does with a package.
fn gated_paru(
    paru: &Path,
    own: &Path,
    args: &[OsString],
    session: &Session,
    dir: &Path,
) -> io::Result<Command> {
    let gate = dir.join(GATE_NAME);
    symlink(own, &gate)?;
    let mut command = Command::new(paru);
    command
        .args(paru_line(&gate, args))
        .env(session::VARIABLE, session.root());
    Ok(command)
}

/// The session's directory, and one for what builds write.
fn private_dirs() -> io::Result<(PrivateDir, PrivateDir)> {
    let parent = session_parent(env::var_os("XDG_RUNTIME_DIR"));
    let dir = PrivateDir::create(&parent)?;
    // On disk: downloads can outgrow the runtime directory, held in memory.
    let scratch = PrivateDir::create(Path::new("/var/tmp")).map_err(|error| {
        let why = format!("cannot create a build directory in /var/tmp: {error}");
        io::Error::other(why)
    })?;
    Ok((dir, scratch))
}

fn watch(session: &Session, own: &Path, other_root: bool) -> Watch {
    if other_root {
        return Watch::unable("paru installs under another root");
    }
    let runner = SystemRunner::from_env();
    let sources = Environment {
        variable: &|name| env::var_os(name),
        runner: &runner,
        system: "/".into(),
        own: own.into(),
    }
    .sources();
    let root = session.root().to_path_buf();
    let names = move || {
        let session = Session::open(&root).and_then(|session| session.installing());
        session.ok().flatten().unwrap_or_default()
    };
    Watch::start(session.root(), sources, Box::new(names))
}

fn after_install(watch: Option<Watch>, session: &Session) {
    let Some(watch) = watch else {
        return;
    };
    // A session that cannot be read may have installed anything.
    let installing = session
        .installing()
        .unwrap_or_else(|_| Some(Default::default()));
    let recorded = Recorded {
        install_point: installing.is_some(),
        run: Run {
            aur: installing.unwrap_or_default(),
            decided: session.decided().unwrap_or_default(),
            // Unread, the answers of this run are told as changes.
            answered: session.answers().unwrap_or_default(),
        },
    };
    if let Some(text) = watch.finish(recorded, &SystemRunner::from_env()) {
        say(&text);
    }
}

/// A closed terminal must not change how we end: paru's status is passed on.
fn say(text: &str) {
    let _ = writeln!(io::stderr(), "{text}");
}

fn prepare(
    root: &Path,
    scratch: &Path,
    no_confirm: bool,
    urls: Option<AurUrls>,
) -> std::io::Result<Session> {
    let session = Session::start(root, no_confirm)?;
    session.record_scratch(scratch)?;
    if let Some(urls) = urls {
        session.record_aur(&urls)?;
    }
    Ok(session)
}

/// Ours go first, so the user's come later and nothing after `--` is moved.
fn paru_line(gate: &Path, args: &[OsString]) -> Vec<OsString> {
    let mut line: Vec<OsString> = vec!["--makepkg".into(), gate.into(), "--nofailfast".into()];
    // paru upgrades when given nothing at all, which our flags would hide.
    if args.is_empty() {
        line.push("-Syu".into());
    }
    line.extend_from_slice(args);
    line
}

fn session_parent(runtime_dir: Option<OsString>) -> PathBuf {
    runtime_dir
        .as_deref()
        .map(OsStr::as_ref)
        .filter(|path: &&Path| path.is_absolute() && path.is_dir())
        .map_or_else(env::temp_dir, Path::to_path_buf)
}

fn report(session: &Session) {
    match session.skips() {
        Ok(skips) => {
            if let Some(text) = summary(&skips) {
                say(&text);
            }
        }
        Err(error) => say(&format!("sos-aur: cannot list skipped packages: {error}")),
    }
}

#[cfg(test)]
#[path = "shim_tests.rs"]
mod tests;
