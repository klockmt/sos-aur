//! The directories makepkg.conf shares between packages (PKGDEST, SRCDEST and
//! so on). A shared one would let a recipe poison another package's sources or
//! archives, so each package gets its own part, `sos-aur/<base>`, mounted where
//! the shared directory is. Built archives move to the real PKGDEST only when
//! the gate asks for the ones it listed.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::bwrap::Bind;
use super::settings::Settings;
use crate::listing::package_name;

const PART: &str = "sos-aur";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shared {
    /// Where paru reads the archives, as makepkg would spell it.
    pub package_dir: PathBuf,
    /// The five directories as the build is told them.
    pub variables: Vec<(&'static str, PathBuf)>,
    pub binds: Vec<Bind>,
    /// The package's own part of a shared PKGDEST.
    staging: Option<PathBuf>,
}

/// The package being built: its clone and base name.
#[derive(Debug, Clone, Copy)]
pub struct Package<'a> {
    pub clone: &'a Path,
    pub base: &'a str,
}

/// `fixed` are the other mounts under the user's directories, which no shared
/// directory may contain or lie in.
pub fn prepare(
    settings: &Settings,
    package: Package<'_>,
    home: &Path,
    fixed: &[PathBuf],
) -> io::Result<Shared> {
    let mut shared = Shared::default();
    for (name, configured) in directories(settings) {
        let real = resolve(configured, package.clone)?;
        if !real.starts_with(package.clone) {
            forbid_broad(name, &real, home)?;
            shared.add(name, &real, package.base)?;
        }
        if name == "PKGDEST" {
            shared.package_dir.clone_from(&real);
        }
        shared.variables.push((name, real));
    }
    forbid_nesting(&shared.binds, package.clone, fixed)?;
    Ok(shared)
}

fn directories(settings: &Settings) -> [(&'static str, &Path); 5] {
    [
        ("SRCDEST", &settings.source_dir),
        ("SRCPKGDEST", &settings.source_package_dir),
        ("LOGDEST", &settings.log_dir),
        ("BUILDDIR", &settings.build_dir),
        ("PKGDEST", &settings.package_dir),
    ]
}

/// As makepkg does: the clone by default, relative to it otherwise, and
/// without symlinks once it exists.
fn resolve(configured: &Path, clone: &Path) -> io::Result<PathBuf> {
    let path = clone.join(configured);
    fs::create_dir_all(&path)
        .and_then(|()| path.canonicalize())
        .map_err(|error| io::Error::other(format!("{}: {error}", path.display())))
}

pub fn forbid_broad(name: &str, dir: &Path, home: &Path) -> io::Result<()> {
    if !home.starts_with(dir) {
        return Ok(());
    }
    Err(refused(format!(
        "{name} is {}, expected a directory that does not hold your home",
        dir.display()
    )))
}

/// A mount inside a writable one would be created through files the recipe
/// controls.
fn forbid_nesting(binds: &[Bind], clone: &Path, fixed: &[PathBuf]) -> io::Result<()> {
    let targets: BTreeSet<&Path> = binds
        .iter()
        .map(|bind| bind.target.as_path())
        .chain(fixed.iter().map(PathBuf::as_path))
        .chain([clone])
        .collect();
    for outer in &targets {
        let inner = targets.iter().find(|t| *t != outer && t.starts_with(outer));
        if let Some(inner) = inner {
            return Err(refused(format!(
                "{} lies inside {}, expected separate directories",
                inner.display(),
                outer.display()
            )));
        }
    }
    Ok(())
}

fn refused(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("cannot isolate: {why}"))
}

impl Shared {
    fn add(&mut self, name: &str, real: &Path, base: &str) -> io::Result<()> {
        let part = real.join(PART).join(base);
        fs::create_dir_all(&part)?;
        // Somebody else able to write the shared directory could have left a
        // link there.
        if part.canonicalize()? != part {
            return Err(refused(format!(
                "{} is a link, expected a directory",
                part.display()
            )));
        }
        if name == "PKGDEST" {
            self.staging = Some(part.clone());
        }
        // Two names for one directory need one mount.
        if !self.binds.iter().any(|bind| bind.target == real) {
            self.binds.push(Bind::new(part, real));
        }
        Ok(())
    }

    /// Moves what the build left for `listed` to where paru reads it. Archives
    /// of names this package does not declare stay behind.
    pub fn publish(&self, listed: &[PathBuf], declared: &[String]) -> io::Result<()> {
        let Some(staging) = &self.staging else {
            return Ok(());
        };
        for path in listed {
            let name = path.file_name().filter(|_| is_declared(path, declared));
            if let Some(name) = name {
                move_plain(&staging.join(name), path)?;
            }
        }
        Ok(())
    }
}

/// Every name when `.SRCINFO` declared none.
fn is_declared(path: &Path, declared: &[String]) -> bool {
    let Some(name) = package_name(path) else {
        return false;
    };
    let debug_of = name.strip_suffix("-debug");
    let is = |wanted: &str| declared.iter().any(|d| d == wanted);
    declared.is_empty() || is(name) || debug_of.is_some_and(is)
}

/// A link or a second name would still be writable by a later build.
fn move_plain(staged: &Path, target: &Path) -> io::Result<()> {
    let found = match fs::symlink_metadata(staged) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !found.is_file() || found.nlink() != 1 {
        return Err(io::Error::other(format!(
            "{} is not a plain file, expected a built archive",
            staged.display()
        )));
    }
    fs::rename(staged, target)
}

#[cfg(test)]
#[path = "shared_tests.rs"]
mod tests;
