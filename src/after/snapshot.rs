//! One reading of everything compared after an install.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::accounts::Accounts;
use super::fish;
use super::item::{Content, Item, Kind};
use super::keys::{self, Keys};
use super::pacman::{Installed, Marker, Pacman};
use super::places::{Layout, Subject, Watched};
use super::walk::Walk;
use crate::record::{self, Record};
use crate::sanitize::printable;

/// Larger than any real passwd, group or authorized_keys.
const MAX_TEXT: u64 = 4 << 20;

/// Where a snapshot is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sources {
    pub layout: Layout,
    pub pacman: Pacman,
    /// What the surroundings could not tell, said with every report.
    pub unchecked: BTreeSet<String>,
}

/// What a stored answer lets through, and what a later version is compared
/// with, each as a hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    pub grants: [u8; 32],
    pub trust: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub watched: Vec<Watched>,
    pub items: BTreeMap<PathBuf, Item>,
    pub accounts: Accounts,
    pub keys: BTreeMap<PathBuf, Keys>,
    /// sos-aur's records by package base.
    pub stored: BTreeMap<String, Stored>,
    pub installed: Installed,
    /// Which database entry owns each item, where one does.
    pub owners: BTreeMap<PathBuf, String>,
    pub unchecked: BTreeSet<String>,
    pub marker: Marker,
}

impl Sources {
    pub fn take(&self) -> Result<Snapshot, String> {
        // First, so that a transaction running meanwhile shows later.
        let marker = self.pacman.marker();
        let watched = self.layout.watched();
        let mut walk = self.read(&watched);
        let installed = self.pacman.installed()?;
        let owners = self.pacman.owners(&installed, &wanted(&walk.items))?;
        Ok(Snapshot {
            accounts: self.accounts()?,
            keys: authorized(&watched),
            stored: self.stored(&mut walk.unchecked),
            watched,
            items: walk.items,
            installed,
            owners,
            unchecked: walk.unchecked,
            marker,
        })
    }

    fn read(&self, watched: &[Watched]) -> Walk {
        let mut walk = walked(watched);
        self.settle_fish(&mut walk.items);
        walk.unchecked.extend(self.unchecked.iter().cloned());
        walk
    }

    /// Its prompts write data there all the time.
    fn settle_fish(&self, items: &mut BTreeMap<PathBuf, Item>) {
        let Some(config) = &self.layout.config else {
            return;
        };
        let path = config.join("fish/fish_variables");
        let content = items.get_mut(&path).and_then(|item| match &mut item.kind {
            Kind::File(content) => Some(content),
            Kind::Link { file, .. } => file.as_mut(),
            _ => None,
        });
        if let (Some(content), Ok(all)) = (content, text(&path)) {
            *content = Content::Hash(Sha256::digest(fish::acting(&all)).into());
        }
    }

    fn accounts(&self) -> Result<Accounts, String> {
        let read = |name: &str| {
            let path = self.layout.system.join(name);
            text(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))
        };
        Ok(Accounts::read(&read("etc/passwd")?, &read("etc/group")?))
    }

    /// Where sos-aur keeps one record per package base.
    pub fn records(&self) -> Option<PathBuf> {
        let state = self.layout.state.as_ref()?;
        Some(state.join("sos-aur/packages"))
    }

    fn stored(&self, unchecked: &mut BTreeSet<String>) -> BTreeMap<String, Stored> {
        let Some(dir) = self.records() else {
            return BTreeMap::new();
        };
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return BTreeMap::new(),
            Err(error) => {
                let dir = printable(&dir.display().to_string());
                unchecked.insert(format!("{dir}: cannot list it: {}", error.kind()));
                return BTreeMap::new();
            }
        };
        entries
            .filter_map(|entry| stored_at(&entry.ok()?.path()))
            .collect()
    }
}

fn walked(watched: &[Watched]) -> Walk {
    let mut walk = Walk::default();
    for place in watched {
        walk.place(&place.path, place.depth, place.reading());
    }
    walk
}

/// What to ask pacman about: what was read, and where a link really led.
fn wanted(items: &BTreeMap<PathBuf, Item>) -> BTreeSet<PathBuf> {
    let is_link = |path: &Path| {
        let item = items.get(path);
        item.is_some_and(|item| matches!(item.kind, Kind::Link { .. }))
    };
    let behind = items
        .keys()
        .filter(|path| path.ancestors().skip(1).any(is_link));
    let real = behind.filter_map(|path| real_name(path));
    items.keys().cloned().chain(real).collect()
}

/// `path` with the links in its directory followed, which is how pacman lists it.
pub(super) fn real_name(path: &Path) -> Option<PathBuf> {
    let dir = fs::canonicalize(path.parent()?).ok()?;
    Some(dir.join(path.file_name()?))
}

/// An unreadable record is compared by its bytes, or by their absence.
fn stored_at(path: &Path) -> Option<(String, Stored)> {
    let base = path.file_name()?.to_str()?.strip_suffix(".json")?;
    let bytes = text(path).unwrap_or_default();
    Some((base.into(), stored(&bytes)))
}

fn hashed(record: &Record) -> [u8; 32] {
    Sha256::digest(record::to_json(record)).into()
}

/// A record not understood counts as a whole for both.
fn unread(bytes: &[u8]) -> Stored {
    let whole = Sha256::digest(bytes).into();
    Stored {
        grants: whole,
        trust: whole,
    }
}

/// Only what `record` lets through, as a hash.
pub fn grants(record: &Record) -> [u8; 32] {
    hashed(&Record {
        answered: record.answered.clone(),
        answered_exact: record.answered_exact.clone(),
        allowed: record.allowed.clone(),
        ..Record::default()
    })
}

fn stored(bytes: &[u8]) -> Stored {
    let Ok(record) = record::from_json(bytes) else {
        return unread(bytes);
    };
    Stored {
        grants: grants(&record),
        trust: hashed(&Record {
            maintainer: record.maintainer,
            origins: record.origins,
            ..Record::default()
        }),
    }
}

fn authorized(watched: &[Watched]) -> BTreeMap<PathBuf, Keys> {
    watched
        .iter()
        .filter(|place| place.subject == Subject::SshKeys)
        .filter_map(|place| Some((place.path.clone(), keys::read(&text(&place.path).ok()?))))
        .collect()
}

/// The content of a plain file of a believable size.
fn text(path: &Path) -> io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("not a plain file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_TEXT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TEXT {
        return Err(io::Error::other(format!("more than {MAX_TEXT} bytes")));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
