//! What the installed version of a package already has, read without root. When
//! something cannot be read it counts as absent, so it is asked about.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use super::place;
use crate::archive::{Entry, Kind};
use crate::package_name;
use crate::runner::{Call, Output, Runner};

const TIMEOUT: Duration = Duration::from_secs(60);
const CAPABILITY: &str = "security.capability";

/// The permissions and owner of an installed regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
}

pub trait Installed {
    /// Whether the installed `package` owns the file at `path`, absolute.
    fn owns(&self, package: &str, path: &Path) -> bool;
    fn status(&self, path: &Path) -> Option<Status>;
    /// The raw file capabilities of `path`.
    fn capability(&self, path: &Path) -> Option<Vec<u8>>;
    /// The install script pacman keeps for `package`.
    fn install_script(&self, package: &str) -> Option<String>;
    /// Whether an installed package, or what one provides, matches
    /// `dependency`, such as `linux<6`. `None` when pacman cannot tell.
    fn satisfies(&self, dependency: &str) -> Option<bool>;
    /// Whether anything is at `path`, absolute.
    fn exists(&self, path: &Path) -> bool;
    /// The text of the file at `path`, absolute.
    fn text(&self, path: &Path) -> Option<String>;
    /// What the link at `path`, absolute, says.
    fn link(&self, path: &Path) -> Option<PathBuf>;
    /// The text of every PAM file of the system.
    fn login_files(&self) -> Vec<String>;
}

/// Whether the installed `package` already has what `members` put at `path`,
/// as it is: a link that says the same, or a file with the same content.
pub fn has_unchanged(
    installed: &dyn Installed,
    package: &str,
    members: &[Entry],
    path: &str,
) -> bool {
    let absolute = Path::new("/").join(path);
    if !installed.owns(package, &absolute) {
        return false;
    }
    let mut stored = members
        .iter()
        .filter(|member| place::resolved(&member.path) == path)
        .peekable();
    stored.peek().is_some() && stored.all(|member| same_as(installed, &absolute, member))
}

fn same_as(installed: &dyn Installed, path: &Path, member: &Entry) -> bool {
    let link = installed.link(path);
    match member.kind {
        Kind::Symlink => link.is_some_and(|to| to.as_os_str().as_bytes() == member.link_raw),
        Kind::File if link.is_none() => installed
            .text(path)
            .is_some_and(|old| member.text.as_deref() == Some(old.as_bytes())),
        _ => false,
    }
}

/// The raw file capabilities of `path`.
pub fn capability_of(path: &Path) -> Option<Vec<u8>> {
    let mut value = [0; 64];
    let length = rustix::fs::lgetxattr(path, CAPABILITY, &mut value[..]).ok()?;
    value.get(..length).map(<[u8]>::to_vec)
}

/// pacman's database and the filesystem.
pub struct SystemInstalled {
    runner: Rc<dyn Runner>,
    database: PathBuf,
    root: PathBuf,
    /// Version and files by package, asked once.
    packages: RefCell<BTreeMap<String, Option<Package>>>,
}

#[derive(Clone)]
struct Package {
    version: String,
    files: Rc<BTreeSet<PathBuf>>,
}

impl SystemInstalled {
    pub fn new(runner: Rc<dyn Runner>, database: PathBuf, root: PathBuf) -> Self {
        Self {
            runner,
            database,
            root,
            packages: RefCell::default(),
        }
    }

    fn pacman(&self, operation: &str, name: &str) -> Option<String> {
        let output = self.run(operation, name)?;
        (output.status == 0).then(|| String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn run(&self, operation: &str, name: &str) -> Option<Output> {
        let mut call = Call::new("pacman", [operation, "--", name], TIMEOUT);
        call.env = vec![("LC_ALL".into(), Some("C".into()))];
        self.runner.run(&call).ok()
    }

    fn package(&self, name: &str) -> Option<Package> {
        if let Some(known) = self.packages.borrow().get(name) {
            return known.clone();
        }
        let found = self.asked(name);
        let known = found.clone();
        self.packages.borrow_mut().insert(name.into(), known);
        found
    }

    /// `pacman -Q` answers for whatever provides `name` too, so the answer
    /// must name it.
    fn asked(&self, name: &str) -> Option<Package> {
        if !package_name::is_valid(name) {
            return None;
        }
        let listed = self.pacman("-Q", name)?;
        let (found, version) = listed.trim().split_once(' ')?;
        if found != name || version.contains(['/', ' ', '\n']) {
            return None;
        }
        let files = self.pacman("-Qlq", name)?;
        Some(Package {
            version: version.into(),
            files: Rc::new(files.lines().map(PathBuf::from).collect()),
        })
    }
}

impl Installed for SystemInstalled {
    fn owns(&self, package: &str, path: &Path) -> bool {
        self.package(package)
            .is_some_and(|package| package.files.contains(path))
    }

    fn status(&self, path: &Path) -> Option<Status> {
        let found = fs::symlink_metadata(path).ok()?;
        found.is_file().then(|| Status {
            mode: found.mode() & 0o7777,
            uid: found.uid().into(),
            gid: found.gid().into(),
        })
    }

    fn capability(&self, path: &Path) -> Option<Vec<u8>> {
        capability_of(path)
    }

    fn install_script(&self, package: &str) -> Option<String> {
        let version = self.package(package)?.version;
        let directory = self
            .database
            .join("local")
            .join(format!("{package}-{version}"));
        fs::read_to_string(directory.join("install")).ok()
    }

    fn satisfies(&self, dependency: &str) -> Option<bool> {
        // `-T` leaves with 127 for what nothing installed matches.
        match self.run("-T", dependency)?.status {
            0 => Some(true),
            127 => Some(false),
            _ => None,
        }
    }

    fn exists(&self, path: &Path) -> bool {
        let under = path.strip_prefix("/").unwrap_or(path);
        fs::symlink_metadata(self.root.join(under)).is_ok()
    }

    fn text(&self, path: &Path) -> Option<String> {
        let under = path.strip_prefix("/").unwrap_or(path);
        fs::read_to_string(self.root.join(under)).ok()
    }

    fn link(&self, path: &Path) -> Option<PathBuf> {
        let under = path.strip_prefix("/").unwrap_or(path);
        fs::read_link(self.root.join(under)).ok()
    }

    fn login_files(&self) -> Vec<String> {
        let directories = ["etc/pam.d", "usr/lib/pam.d"].map(|name| self.root.join(name));
        let listed = directories
            .iter()
            .filter_map(|path| fs::read_dir(path).ok());
        listed
            .flat_map(|entries| entries.flatten())
            .filter_map(|entry| fs::read_to_string(entry.path()).ok())
            .collect()
    }
}

#[cfg(test)]
#[path = "installed_tests.rs"]
mod tests;
