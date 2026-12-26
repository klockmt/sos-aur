//! Reads watched places. Nothing but plain files is opened, links are recorded
//! with where they point, and whatever cannot be read is said.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;
use sha2::{Digest, Sha256};

use super::item::{Content, Item, Kind, Stamp};
use crate::sanitize::printable;

/// Per place; a normal system has a few thousand programs, its largest one.
const MAX_ENTRIES: usize = 20_000;
/// Larger files are compared by their metadata.
const MAX_HASHED: u64 = 1 << 20;

/// How far below a place to look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// The place itself, a single file.
    Entry,
    /// What is directly inside.
    Flat,
    Tree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    Hashed,
    /// Metadata only, for programs.
    Stamped,
}

#[derive(Debug, Default)]
pub struct Walk {
    pub items: BTreeMap<PathBuf, Item>,
    /// What could not be looked at, ready to print.
    pub unchecked: BTreeSet<String>,
    /// Places that are one directory under two names are read once.
    places: BTreeSet<(u64, u64)>,
}

/// The walk of one place.
struct Visit<'a> {
    walk: &'a mut Walk,
    place: &'a Path,
    reading: Reading,
    entries: usize,
    /// Directories listed already, so that links cannot make a loop.
    listed: BTreeSet<(u64, u64)>,
}

impl Walk {
    pub fn place(&mut self, path: &Path, depth: Depth, reading: Reading) {
        let read_already = fs::metadata(path)
            .ok()
            .filter(Metadata::is_dir)
            .is_some_and(|found| !self.places.insert((found.dev(), found.ino())));
        let depth = if read_already { Depth::Entry } else { depth };
        let mut visit = Visit {
            walk: self,
            place: path,
            reading,
            entries: 0,
            listed: BTreeSet::new(),
        };
        visit.entry(path, depth);
    }
}

impl Visit<'_> {
    fn entry(&mut self, path: &Path, depth: Depth) {
        let Some(found) = self.stat(path) else {
            return;
        };
        let kind = if found.is_symlink() {
            self.link(path, depth)
        } else if found.is_dir() {
            Some(self.directory(path, &found, depth))
        } else if found.is_file() {
            self.content(path, &found).map(Kind::File)
        } else {
            Some(Kind::Special)
        };
        if let Some(kind) = kind {
            let item = Item::new(kind, &found);
            self.walk.items.entry(path.into()).or_insert(item);
        }
    }

    fn stat(&mut self, path: &Path) -> Option<Metadata> {
        match fs::symlink_metadata(path) {
            Ok(found) => Some(found),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                self.cannot(path, &error);
                None
            }
        }
    }

    /// A link to a directory counts as the directory.
    fn link(&mut self, path: &Path, depth: Depth) -> Option<Kind> {
        let to = fs::read_link(path).ok()?;
        let target = fs::metadata(path).ok();
        let file = match &target {
            Some(found) if found.is_file() => self.content(path, found),
            _ => None,
        };
        if let Some(found) = target.filter(Metadata::is_dir)
            && depth != Depth::Entry
        {
            self.children(path, &found, depth);
        }
        Some(Kind::Link { to, file })
    }

    fn directory(&mut self, path: &Path, found: &Metadata, depth: Depth) -> Kind {
        if depth == Depth::Entry {
            return match fs::read_dir(path) {
                Err(error) if denied(&error) => Kind::Closed(Stamp::of(found)),
                _ => Kind::Dir,
            };
        }
        match self.children(path, found, depth) {
            true => Kind::Dir,
            false => Kind::Closed(Stamp::of(found)),
        }
    }

    /// `false` when this user may not list the directory.
    fn children(&mut self, path: &Path, found: &Metadata, depth: Depth) -> bool {
        if !self.listed.insert((found.dev(), found.ino())) {
            return true;
        }
        let names = fs::read_dir(path).and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<io::Result<BTreeSet<PathBuf>>>()
        });
        let below = match depth {
            Depth::Tree => Depth::Tree,
            Depth::Entry | Depth::Flat => Depth::Entry,
        };
        match names {
            Ok(names) => names.iter().for_each(|name| self.counted(name, below)),
            Err(error) if denied(&error) => return false,
            Err(error) => self.cannot(path, &error),
        }
        true
    }

    fn counted(&mut self, path: &Path, depth: Depth) {
        self.entries += 1;
        if self.entries <= MAX_ENTRIES {
            return self.entry(path, depth);
        }
        let place = printable(&self.place.display().to_string());
        self.walk.unchecked.insert(format!(
            "{place}: more than {MAX_ENTRIES} entries, the rest was not looked at"
        ));
    }

    /// `None` when the file is gone already.
    fn content(&mut self, path: &Path, found: &Metadata) -> Option<Content> {
        let stamp = Content::Stamp(Stamp::of(found));
        if self.reading == Reading::Stamped || found.len() > MAX_HASHED {
            return Some(stamp);
        }
        match hash(path, MAX_HASHED) {
            Ok(hash) => Some(hash.map_or(stamp, Content::Hash)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            // Not readable by this user: the metadata still tells a write.
            Err(error) if denied(&error) => Some(stamp),
            Err(error) => {
                self.cannot(path, &error);
                Some(stamp)
            }
        }
    }

    fn cannot(&mut self, path: &Path, error: &io::Error) {
        let path = printable(&path.display().to_string());
        let note = format!("{path}: cannot look at it: {}", error.kind());
        self.walk.unchecked.insert(note);
    }
}

fn denied(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
}

/// SHA-256 of a plain file of at most `limit` bytes; `None` when it is not one
/// or is larger. A fifo swapped in meanwhile does not block.
pub fn hash(path: &Path, limit: u64) -> io::Result<Option<[u8; 32]>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let (mut file, mut read) = (file.take(limit.saturating_add(1)), 0);
    let mut sha = Sha256::new();
    let mut chunk = vec![0; 1 << 16];
    loop {
        let length = file.read(&mut chunk)?;
        if length == 0 {
            return Ok((read <= limit).then(|| sha.finalize().into()));
        }
        sha.update(&chunk[..length]);
        read += length as u64;
    }
}

#[cfg(test)]
#[path = "walk_tests.rs"]
mod tests;
