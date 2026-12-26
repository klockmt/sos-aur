//! What runs when the user types `paru`: the real paru, told to use the gate.

use std::env;
use std::ffi::{OsStr, OsString};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use crate::aur_urls::{self, AurUrls};
use crate::paru_args::{self, Invocation};
use crate::paru_conf::{self, ParuConf, Sources};
use crate::private_dir::PrivateDir;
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
    run_gated(&paru, &own, args, invocation.no_confirm, urls)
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
    no_confirm: bool,
    urls: Option<AurUrls>,
) -> Result<ExitStatus, String> {
    let failed = |error: std::io::Error| format!("cannot run {}: {error}", paru.display());
    let parent = session_parent(env::var_os("XDG_RUNTIME_DIR"));
    let dir = PrivateDir::create(&parent).map_err(failed)?;
    // On disk: downloads can outgrow the runtime directory, held in memory.
    let scratch = PrivateDir::create(Path::new("/var/tmp"))
        .map_err(|error| format!("cannot create a build directory in /var/tmp: {error}"))?;
    let session = prepare(dir.path(), scratch.path(), no_confirm, urls).map_err(failed)?;
    let gate = dir.path().join(GATE_NAME);
    symlink(own, &gate).map_err(failed)?;
    let mut command = Command::new(paru);
    command
        .args(paru_line(&gate, args))
        .env(session::VARIABLE, session.root());
    let status = supervise::run(&mut command).map_err(failed)?;
    report(&session);
    Ok(status)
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
                eprintln!("{text}");
            }
        }
        Err(error) => eprintln!("sos-aur: cannot list skipped packages: {error}"),
    }
}

#[cfg(test)]
#[path = "shim_tests.rs"]
mod tests;
