//! What differs between what a package installed, by pacman's records, and
//! what stands there now. Records that code running as root rewrote show
//! nothing.

use crate::after::traur_hook;

use super::disk::Kind as OnDisk;
use super::survey::File;

/// Bits that hand over rights: setuid, setgid and writable by anyone.
const DANGEROUS_BITS: u32 = 0o6002;
const EXECUTABLE: u32 = 0o111;

/// What one path shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Difference {
    /// Worth a look: what happened, in words, under an id.
    Found(&'static str, &'static str),
    /// Expected to happen, only mentioned under a heading.
    Noted(&'static str),
    /// This user may not look.
    Unread,
    /// The manifest has no checksum to compare with.
    Unrecorded,
}

pub fn differences(file: &File) -> Vec<Difference> {
    let mut found = Vec::new();
    found.extend(content(file));
    found.extend(rights(file));
    if is_cache(&file.relative) {
        found.iter_mut().for_each(only_noted);
        found.dedup();
    }
    found
}

/// A changed cache is still code that programs load, so it is mentioned. What
/// could not be compared stays as it is.
fn only_noted(difference: &mut Difference) {
    if matches!(difference, Difference::Found(..) | Difference::Noted(_)) {
        *difference = Difference::Noted("Python caches that differ from the package's");
    }
}

/// Python rewrites these when it pleases.
fn is_cache(path: &[u8]) -> bool {
    let parts = path.split(|byte| *byte == b'/');
    path.ends_with(b".pyc") && parts.into_iter().any(|part| part == b"__pycache__")
}

fn content(file: &File) -> Option<Difference> {
    let shipped = file.shipped.kind.as_str();
    match (&file.disk.kind, shipped) {
        (OnDisk::Missing, _) => Some(Difference::Noted("files missing since the install")),
        (OnDisk::Unreadable, _) | (OnDisk::File { hash: None, .. }, "file") => {
            Some(Difference::Unread)
        }
        (OnDisk::Directory, "dir") => None,
        (OnDisk::Link(to), "link") => (to != &file.shipped.link).then_some(Difference::Found(
            "altered-link",
            "a link now points somewhere else than the package's",
        )),
        (
            OnDisk::File {
                hash: Some(hash), ..
            },
            "file",
        ) => hashed(file, hash),
        _ => Some(Difference::Found(
            "altered-kind",
            "is something else than what the package installed",
        )),
    }
}

fn hashed(file: &File, hash: &str) -> Option<Difference> {
    let shipped = file.shipped.sha256.as_str();
    if shipped.is_empty() {
        return Some(Difference::Unrecorded);
    }
    if hash == shipped || traur_hook::only_set(&file.path, hash, shipped) {
        return None;
    }
    Some(match file.backup {
        true => Difference::Noted("configuration files changed since the install"),
        false => Difference::Found("altered-content", "was changed after the install"),
    })
}

/// Mode and owner, of files and directories alone: a link has none of its own.
fn rights(file: &File) -> Option<Difference> {
    let disk = &file.disk;
    let shipped = &file.shipped;
    if !matches!(disk.kind, OnDisk::File { .. } | OnDisk::Directory) {
        return None;
    }
    let gained = disk.mode & !shipped.mode & DANGEROUS_BITS;
    if gained != 0 {
        return Some(Difference::Found(
            "altered-rights",
            "can do more than the package gave it (setuid, setgid or writable by anyone)",
        ));
    }
    if disk.uid != shipped.uid && disk.kind != OnDisk::Directory && shipped.mode & EXECUTABLE != 0 {
        return Some(Difference::Found(
            "altered-owner",
            "is a program that now belongs to another user than the package gave it",
        ));
    }
    let same = (disk.mode, disk.uid, disk.gid) == (shipped.mode, shipped.uid, shipped.gid);
    (!same).then_some(Difference::Noted(
        "modes or owners changed since the install",
    ))
}

#[cfg(test)]
#[path = "altered_tests.rs"]
mod tests;
