//! Member lists makepkg cannot produce. pacman would still act on each of
//! these, some of them in ways the other checks could not follow.

use std::collections::{BTreeMap, BTreeSet};

use crate::archive::{Entry, Kind};

/// The dot files pacman knows; it silently skips any other at the root.
const METADATA: [&str; 5] = [".PKGINFO", ".BUILDINFO", ".MTREE", ".INSTALL", ".CHANGELOG"];

/// What is wrong, one line each, naming the member.
pub fn faults(entries: &[Entry]) -> Vec<String> {
    let mut kinds: BTreeMap<&str, Kind> = BTreeMap::new();
    let mut faults = member_faults(entries, &mut kinds);
    // A name that is wrong in itself is reported once, above.
    let sound = entries.iter().filter(|entry| name_fault(entry).is_none());
    let misplaced = sound.filter_map(|entry| parent_fault(entry, &kinds));
    faults.extend(misplaced);
    if !kinds.contains_key(".PKGINFO") {
        faults.push("there is no .PKGINFO".into());
    }
    faults
}

/// The faults each member shows with those before it.
fn member_faults<'a>(entries: &'a [Entry], kinds: &mut BTreeMap<&'a str, Kind>) -> Vec<String> {
    let mut faults = Vec::new();
    let mut files = BTreeSet::new();
    for entry in entries {
        if let Some(fault) = name_fault(entry).or_else(|| link_fault(entry, &files)) {
            faults.push(format!("{fault}: {}", entry.path));
        }
        if kinds.insert(&entry.path, entry.kind).is_some() {
            faults.push(format!("stored twice: {}", entry.path));
        }
        if entry.kind == Kind::File {
            files.insert(without_slash(&entry.raw));
        }
    }
    faults
}

fn name_fault(entry: &Entry) -> Option<&'static str> {
    if entry.raw.starts_with(b"/") {
        return Some("an absolute name");
    }
    // pacman's database holds one name per line, so a line break claims, and
    // later deletes, whatever file the rest of the name spells.
    if entry.raw.iter().any(u8::is_ascii_control) {
        return Some("a name with a control character");
    }
    let mut parts = without_slash(&entry.raw).split(|byte| *byte == b'/');
    if parts.any(|part| matches!(part, b"" | b"." | b"..")) {
        return Some("a name with `.`, `..` or an empty part");
    }
    let dot = entry.raw.starts_with(b".");
    if !dot {
        return None;
    }
    if !METADATA.contains(&entry.path.as_str()) {
        return Some("an unknown file that pacman would skip");
    }
    (entry.kind != Kind::File).then_some("metadata that is not a plain file")
}

/// A hard link may only name a file stored before it: anything else would tie
/// the new name to a file of the installed system.
fn link_fault(entry: &Entry, files: &BTreeSet<&[u8]>) -> Option<&'static str> {
    if entry.kind != Kind::Hardlink {
        return None;
    }
    let target = entry.link_raw.as_slice();
    (!files.contains(target)).then_some("a hard link to a file that is not in the archive")
}

/// Anything stored under a link or a file would be written somewhere else. And
/// makepkg stores every directory above a member: without one, pacman makes a
/// directory in place of whatever the system has there, a link included.
fn parent_fault(entry: &Entry, kinds: &BTreeMap<&str, Kind>) -> Option<String> {
    let mut path = entry.path.as_str();
    while let Some((parent, _)) = path.rsplit_once('/') {
        let what = match kinds.get(parent) {
            Some(Kind::Directory) => {
                path = parent;
                continue;
            }
            Some(_) => format!("stored under {parent}, which is no directory"),
            None => format!("no directory entry for {parent}"),
        };
        return Some(format!("{what}: {}", entry.path));
    }
    None
}

fn without_slash(name: &[u8]) -> &[u8] {
    name.strip_suffix(b"/").unwrap_or(name)
}

#[cfg(test)]
#[path = "structure_tests.rs"]
mod tests;
