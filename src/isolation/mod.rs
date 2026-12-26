//! Build isolation: every makepkg call runs inside `bwrap`. Recipe code sees
//! the system directories, its clone with a blank `.git`, and private copies of
//! what it needs; everything it starts dies with the call. If that cannot be set up,
//! the package is rejected, and nothing turns it off.

pub mod bwrap;
mod environment;
mod guard;
mod private;
mod relay;
pub mod settings;
mod shared;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::makepkg::exit_code;
use crate::runner::{self, Runner};
use bwrap::{Bind, Plan};
use guard::Guard;
use private::{Private, User};
use settings::Settings;
pub use shared::Shared;

/// Closes what paru or the shell left open, imports the recipe's keys, and runs
/// makepkg. As a child: process 1 ignores a signal it sends itself, which is
/// how makepkg stops after a failed command.
const SCRIPT: &str = r#"for fd in /proc/self/fd/*; do
    fd=${fd##*/}
    if ((fd > 2)); then eval "exec $fd>&-"; fi
done
if [[ -f /build/keys/pgp.gpg ]]; then
    gpg --batch --quiet --no-tty --import /build/keys/pgp.gpg >/dev/null 2>&1
fi
/usr/bin/makepkg "$@"
exit $?"#;

/// The caller's side: where to find bwrap, who builds and with what variables.
pub struct Host {
    pub search_path: OsString,
    pub variables: Vec<(OsString, OsString)>,
    pub home: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

impl Host {
    pub fn from_env() -> io::Result<Self> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .ok_or_else(|| refused("HOME is not set to an absolute directory"))?;
        Ok(Self {
            search_path: std::env::var_os("PATH").unwrap_or_default(),
            variables: std::env::vars_os().collect(),
            home,
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
        })
    }

    fn variable(&self, name: &str) -> Option<OsString> {
        let found = self.variables.iter().find(|(known, _)| known == name);
        found.map(|(_, value)| value.clone())
    }
}

/// One makepkg call of one package.
pub struct Request<'a> {
    pub clone: &'a Path,
    pub args: &'a [OsString],
    /// The run's scratch directory, holding each package's private files.
    pub scratch: &'a Path,
    /// `validpgpkeys` and the recipe's files, from before any recipe code ran.
    pub keys: &'a [String],
    pub recipe: &'a [String],
}

pub struct Sandbox {
    bwrap: PathBuf,
    plan: Plan,
    guard: Guard,
    pub shared: Shared,
}

impl Sandbox {
    /// Sets everything up and checks that bwrap can start it.
    pub fn prepare(request: &Request<'_>, host: &Host, runner: &dyn Runner) -> io::Result<Self> {
        let bwrap = runner::find(&host.search_path, "bwrap")
            .ok_or_else(|| refused("bwrap is not installed: install the bubblewrap package"))?;
        let variable = host.variable("MAKEPKG_CONF");
        let config = settings::custom_config(request.args, variable, request.clone)
            .map_err(|why| refused(&why))?;
        let settings = settings_of(request, config.as_ref(), runner)?;
        let private = private_files(request, host, &settings, config.as_deref(), runner)?;
        let sandbox = Self::assemble(bwrap, request, host, &settings, private)?;
        sandbox.probe()?;
        Ok(sandbox)
    }

    fn assemble(
        bwrap: PathBuf,
        request: &Request<'_>,
        host: &Host,
        settings: &Settings,
        private: Private,
    ) -> io::Result<Self> {
        let package = shared::Package {
            clone: request.clone,
            base: base_of(request.clone)?,
        };
        shared::forbid_broad("the build directory", request.clone, &host.home)?;
        let shared = shared::prepare(settings, package, &host.home, &private.fixed)?;
        let guard = Guard::before(request.clone, request.recipe)?;
        let plan = plan(request, host, private, &shared, &guard)?;
        Ok(Self {
            bwrap,
            plan,
            guard,
            shared,
        })
    }

    /// Runs `makepkg args` and returns its exit status.
    pub fn run(&self, args: &[OsString]) -> io::Result<i32> {
        let status = relay::run(self.command(args));
        self.guard.after()?;
        Ok(exit_code(status?))
    }

    /// Like `run`, but keeps stdout.
    pub fn capture(&self, args: &[OsString]) -> io::Result<(i32, Vec<u8>)> {
        let output = relay::capture(self.command(args));
        self.guard.after()?;
        let (status, stdout) = output?;
        Ok((exit_code(status), stdout))
    }

    fn command(&self, args: &[OsString]) -> Command {
        let mut command = Command::new(&self.bwrap);
        command
            .args(bwrap::arguments(&self.plan))
            .args(["--", "/usr/bin/bash", "--norc", "--noprofile", "-c"])
            .args([SCRIPT, "makepkg"])
            .args(args);
        command
    }

    /// bwrap's own failure would otherwise look like makepkg's.
    fn probe(&self) -> io::Result<()> {
        let output = Command::new(&self.bwrap)
            .args(bwrap::arguments(&self.plan))
            .args(["--", "/usr/bin/true"])
            .output()?;
        if output.status.success() {
            return Ok(());
        }
        self.guard.after()?;
        let why = String::from_utf8_lossy(&output.stderr);
        Err(refused(&format!(
            "bwrap did not start ({}). Unprivileged user namespaces must be allowed: \
             check the sysctls kernel.unprivileged_userns_clone and \
             user.max_user_namespaces, and any AppArmor rule for bwrap",
            why.trim()
        )))
    }
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("cannot isolate: {why}"))
}

fn base_of(clone: &Path) -> io::Result<&str> {
    clone
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| refused(&format!("{} has no usable name", clone.display())))
}

fn settings_of(
    request: &Request<'_>,
    config: Option<&PathBuf>,
    runner: &dyn Runner,
) -> io::Result<Settings> {
    let settings = settings::load(config, runner).map_err(|why| refused(&why))?;
    if settings::signs(&settings, request.args) {
        return Err(refused(
            "signing packages would hand the recipe your private key: remove `sign` \
             from BUILDENV in makepkg.conf, or drop --sign",
        ));
    }
    Ok(settings)
}

fn private_files(
    request: &Request<'_>,
    host: &Host,
    settings: &Settings,
    config: Option<&Path>,
    runner: &dyn Runner,
) -> io::Result<Private> {
    let base = base_of(request.clone)?;
    let dir = request.scratch.join(base);
    let variable = |name: &str| host.variable(name);
    let user = User {
        uid: host.uid,
        gid: host.gid,
        home: &host.home,
        variable: &variable,
    };
    let mut private = private::prepare(&dir, &user)?;
    private::makepkg_config(config, &user, &mut private);
    if settings.ccache {
        private::ccache(base, &user, &mut private)?;
    }
    private::keys(&dir, request.keys, runner, &mut private).map_err(|why| refused(&why))?;
    Ok(private)
}

fn plan(
    request: &Request<'_>,
    host: &Host,
    private: Private,
    shared: &Shared,
    guard: &Guard,
) -> io::Result<Plan> {
    let mut environment = environment::build(host.variables.iter().cloned());
    environment.extend(private.environment);
    let directories = shared.variables.iter();
    environment.extend(directories.map(|(name, dir)| ((*name).into(), dir.into())));
    let mut writable = private.writable;
    writable.extend(shared.binds.iter().cloned());
    #[cfg(feature = "test-checks")]
    writable.extend(crate::test_checks::markers());
    let mut read_only = private.read_only;
    read_only.extend(frozen(request.clone));
    Ok(Plan {
        clone: request.clone.to_path_buf(),
        git: guard.git(),
        blank_git: private.blank_git,
        etc: java_directories()?,
        read_only,
        writable,
        environment,
        network: !lists(request.args),
    })
}

/// makepkg never writes `.SRCINFO`, which paru reads again later.
fn frozen(clone: &Path) -> Option<Bind> {
    let srcinfo = clone.join(".SRCINFO");
    let plain = fs::symlink_metadata(&srcinfo).is_ok_and(|found| found.is_file());
    plain.then(|| Bind::same(&srcinfo))
}

/// Calls that only print need no network.
fn lists(args: &[OsString]) -> bool {
    args.iter()
        .any(|arg| arg == "--packagelist" || arg == "--printsrcinfo")
}

/// `/etc/java-17-openjdk` and the like, whose names carry the version.
fn java_directories() -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/etc")? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with("java") {
            found.push(name);
        }
    }
    found.sort();
    Ok(found)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
