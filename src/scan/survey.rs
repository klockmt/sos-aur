//! Everything a package shipped, by pacman's records, beside what stands there
//! now. A record that cannot be read is an error: a part nobody looked at must
//! not pass as checked.

use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use crate::after::mtree::{self, Shipped};
use crate::after::pacman::Pacman;
use crate::runner::Runner;

use super::disk::{self, Disk, Kind};
use super::foreign::{self, Installed};

/// One path a package shipped.
#[derive(Debug, Clone)]
pub struct File {
    /// The path below the root, as pacman stores it.
    pub relative: Vec<u8>,
    pub path: PathBuf,
    pub shipped: Shipped,
    pub disk: Disk,
    /// Whether the package calls it configuration.
    pub backup: bool,
}

pub fn survey(
    pacman: &Pacman,
    runner: &dyn Runner,
    package: &Installed,
) -> Result<Vec<File>, String> {
    let mut shipped = mtree::read(runner, &pacman.manifest(&package.entry()), &pacman.root)?;
    let backups = foreign::backups(&pacman.database, package)?;
    let listed = pacman.listed(&package.entry()).into_iter();
    let files = listed.filter_map(|path| {
        let relative = path.strip_prefix(&pacman.root).ok()?.as_os_str().as_bytes();
        let disk = disk::look(&path);
        // The packager writes the manifest, and may leave out what matters.
        let shipped = shipped.remove(&path).unwrap_or_else(|| unrecorded(&disk));
        Some(File {
            relative: relative.to_vec(),
            backup: backups.contains(relative),
            path: path.clone(),
            disk,
            shipped,
        })
    });
    Ok(files.collect())
}

/// As it stands now, with no checksum to compare.
fn unrecorded(disk: &Disk) -> Shipped {
    let (kind, link) = match &disk.kind {
        Kind::Directory => ("dir", PathBuf::new()),
        Kind::Link(to) => ("link", to.clone()),
        _ => ("file", PathBuf::new()),
    };
    Shipped {
        kind: kind.into(),
        mode: disk.mode,
        uid: disk.uid,
        gid: disk.gid,
        link,
        ..Shipped::default()
    }
}

/// The path below the root for showing, control characters and all escaped.
pub fn shown(file: &File) -> String {
    crate::archive::shown(&file.relative)
}

#[cfg(test)]
#[path = "survey_tests.rs"]
mod tests;
