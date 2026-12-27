//! The bwrap command line. An allowlist: the sandbox starts empty and gets only
//! what is listed here.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Where the build's private files appear inside.
pub const HOME: &str = "/build/home";
pub const CONFIG: &str = "/build/config";
pub const GNUPG: &str = "/build/gnupg";
pub const RUSTUP: &str = "/build/rustup";
pub const KEYS: &str = "/build/keys";
pub const CCACHE: &str = "/build/ccache";
/// A file the sandbox writes once it is up.
pub const STARTED: &str = "/build/started";

/// What a build reads under /etc. The rest, private or not, stays out. Several
/// compilers find their own library only through a file here.
const ETC: &[&str] = &[
    "GNUstep",
    "ImageMagick-7",
    "R",
    "alternatives",
    "bash.bashrc",
    "ca-certificates",
    "clang",
    "debuginfod",
    "dmd.conf",
    "findlib.conf",
    "findlib.conf.d",
    "fonts",
    "fpc.cfg",
    "gai.conf",
    "gitconfig",
    "gnutls",
    "host.conf",
    "inputrc",
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "ldc2.conf",
    "locale.conf",
    "localtime",
    "login.defs",
    "lsb-release",
    "luarocks",
    "mailcap",
    "makepkg.conf",
    "makepkg.conf.d",
    "makepkg.d",
    "mime.types",
    "mono",
    "nim",
    "nsswitch.conf",
    "os-release",
    "pacman.conf",
    "pacman.d",
    "papersize",
    "paperspecs",
    "perl",
    "php/conf.d",
    "php/php.ini",
    "pkcs11",
    "profile",
    "profile.d",
    "protocols",
    "rpc",
    "services",
    "sgml",
    "shells",
    "ssl",
    "texmf",
    "xdg",
    "xml",
];

/// Read-only system directories, and the pacman database.
const SYSTEM: &[&str] = &["/usr", "/opt", "/var/lib/pacman", "/var/lib/texmf"];

const MERGED_USR: &[(&str, &str)] = &[
    ("usr/bin", "/bin"),
    ("usr/bin", "/sbin"),
    ("usr/lib", "/lib"),
    ("usr/lib", "/lib64"),
];

/// What `.git` in the clone is, so it can be hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitEntry {
    /// Also when there is none yet: the recipe must not create one.
    Directory,
    File,
}

/// A host path and where it appears inside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub source: PathBuf,
    pub target: PathBuf,
}

impl Bind {
    pub fn same(path: &Path) -> Self {
        Self::new(path, path)
    }

    pub fn new(source: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        Self {
            source: source.into(),
            target: target.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub clone: PathBuf,
    pub git: GitEntry,
    /// The repository shown where the clone's `.git` directory is.
    pub blank_git: PathBuf,
    /// Extra names under /etc, such as the Java ones.
    pub etc: Vec<String>,
    /// Read-only: generated system files, configuration, toolchains.
    pub read_only: Vec<Bind>,
    /// Writable: the private HOME and the per-package shared directories.
    pub writable: Vec<Bind>,
    pub environment: Vec<(OsString, OsString)>,
    /// Shares the network it is started in: pasta's, or none of its own.
    pub network: bool,
    /// The caller's, who is root in pasta's namespace.
    pub uid: u32,
    pub gid: u32,
}

/// Everything before the `--` and the command.
pub fn arguments(plan: &Plan) -> Vec<OsString> {
    let mut line = Line(Vec::new());
    namespaces(&mut line, plan);
    system(&mut line, &plan.etc);
    files(&mut line, plan);
    environment(&mut line, plan);
    line.0
}

struct Line(Vec<OsString>);

impl Line {
    fn flags(&mut self, words: &[&str]) {
        self.0.extend(words.iter().map(OsString::from));
    }

    fn path(&mut self, flag: &str, path: &Path) {
        self.0.extend([flag.into(), path.into()]);
    }

    fn bind(&mut self, flag: &str, source: &Path, target: &Path) {
        self.0.extend([flag.into(), source.into(), target.into()]);
    }
}

/// A new session, so there is no controlling terminal to read or type into.
/// Our own shell as process 1: the kernel kills everything left when it ends,
/// and waits for that before bwrap returns.
fn namespaces(line: &mut Line, plan: &Plan) {
    line.flags(&["--unshare-all", "--unshare-user", "--disable-userns"]);
    let (uid, gid) = (plan.uid.to_string(), plan.gid.to_string());
    line.flags(&["--uid", &uid, "--gid", &gid]);
    if plan.network {
        line.flags(&["--share-net"]);
    }
    line.flags(&["--new-session", "--die-with-parent", "--as-pid-1"]);
    line.flags(&["--cap-drop", "ALL", "--hostname", "sos-aur"]);
}

fn system(line: &mut Line, extra_etc: &[String]) {
    for path in SYSTEM {
        line.bind("--ro-bind-try", path.as_ref(), path.as_ref());
    }
    for (target, link) in MERGED_USR {
        line.flags(&["--symlink", target, link]);
    }
    let names = ETC.iter().copied();
    for name in names.chain(extra_etc.iter().map(String::as_str)) {
        let path = Path::new("/etc").join(name);
        line.bind("--ro-bind-try", &path, &path);
    }
    line.flags(&["--symlink", "/proc/self/mounts", "/etc/mtab"]);
    line.flags(&["--proc", "/proc", "--dev", "/dev"]);
    for dir in ["/tmp", "/run", "/var/tmp", CONFIG] {
        line.flags(&["--tmpfs", dir]);
    }
    line.flags(&["--perms", "0700", "--tmpfs", GNUPG]);
}

/// Later mounts cover earlier ones: the clone comes after the tmpfs, and what
/// is hidden or frozen in it after the clone.
fn files(line: &mut Line, plan: &Plan) {
    line.bind("--bind", &plan.clone, &plan.clone);
    for bind in &plan.writable {
        line.bind("--bind", &bind.source, &bind.target);
    }
    for bind in &plan.read_only {
        line.bind("--ro-bind", &bind.source, &bind.target);
    }
    hide_git(line, plan);
    line.flags(&["--remount-ro", "/"]);
    line.path("--chdir", &plan.clone);
}

fn hide_git(line: &mut Line, plan: &Plan) {
    let git = plan.clone.join(".git");
    match plan.git {
        GitEntry::Directory => line.bind("--ro-bind", &plan.blank_git, &git),
        // A device on a filesystem that does not allow devices: cannot be opened.
        GitEntry::File => line.bind("--ro-bind", "/dev/null".as_ref(), &git),
    }
}

fn environment(line: &mut Line, plan: &Plan) {
    line.flags(&["--clearenv"]);
    for (name, value) in &plan.environment {
        line.0
            .extend(["--setenv".into(), name.clone(), value.clone()]);
    }
}

#[cfg(test)]
#[path = "bwrap_tests.rs"]
mod tests;
