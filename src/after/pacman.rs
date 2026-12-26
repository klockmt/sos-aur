//! What pacman itself knows, read without root and never through its lock.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::item::Stamp;

/// More of the log than one run writes.
const MAX_LOG: u64 = 16 << 20;
const PRE_HOOK: &str = "[ALPM] running '05-snap-pac-pre.hook'";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pacman {
    /// The root packages are installed into.
    pub root: PathBuf,
    pub database: PathBuf,
    pub log: PathBuf,
}

/// Moves whenever pacman installs, upgrades or removes anything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Marker {
    log: Option<Stamp>,
    local: Option<Stamp>,
}

impl Marker {
    pub fn log_length(&self) -> u64 {
        self.log.map_or(0, |log| log.size)
    }
}

/// Database entries, `name-version-release`, each with its stamp, which a
/// reinstall renews.
pub type Installed = BTreeMap<String, Stamp>;

/// A snapper config and the number snap-pac took before a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub config: String,
    pub number: u32,
}

impl Pacman {
    pub fn marker(&self) -> Marker {
        let stamp = |path: &Path| fs::metadata(path).ok().map(|found| Stamp::of(&found));
        Marker {
            log: stamp(&self.log),
            local: stamp(&self.database.join("local")),
        }
    }

    /// Whether a transaction holds the database.
    pub fn busy(&self) -> bool {
        self.database.join("db.lck").exists()
    }

    pub fn installed(&self) -> Result<Installed, String> {
        let local = self.database.join("local");
        let failed = |error: io::Error| format!("cannot read {}: {error}", local.display());
        let mut installed = Installed::new();
        for entry in fs::read_dir(&local).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let found = entry.metadata().map_err(failed)?;
            if let Some(name) = entry.file_name().to_str().filter(|_| found.is_dir()) {
                installed.insert(name.into(), Stamp::of(&found));
            }
        }
        Ok(installed)
    }

    /// The database entry that owns each of the `wanted` paths, where one does.
    pub fn owners(
        &self,
        installed: &Installed,
        wanted: &BTreeSet<PathBuf>,
    ) -> Result<BTreeMap<PathBuf, String>, String> {
        let relative: BTreeMap<&[u8], &PathBuf> = wanted
            .iter()
            .filter_map(|path| Some((path.strip_prefix(&self.root).ok()?, path)))
            .map(|(short, path)| (short.as_os_str().as_bytes(), path))
            .collect();
        let mut owners = BTreeMap::new();
        for entry in installed.keys() {
            for name in files(&self.list(entry)?) {
                if let Some(path) = relative.get(name) {
                    owners.insert((*path).clone(), entry.clone());
                }
            }
        }
        Ok(owners)
    }

    /// What `entry` lists as its own.
    pub fn listed(&self, entry: &str) -> Vec<PathBuf> {
        let text = self.list(entry).unwrap_or_default();
        files(&text)
            .map(|name| self.root.join(OsStr::from_bytes(name)))
            .collect()
    }

    fn list(&self, entry: &str) -> Result<Vec<u8>, String> {
        let list = self.database.join("local").join(entry).join("files");
        fs::read(&list).map_err(|error| format!("cannot read {}: {error}", list.display()))
    }

    /// The manifest pacman keeps for `entry`.
    pub fn manifest(&self, entry: &str) -> PathBuf {
        self.database.join("local").join(entry).join("mtree")
    }

    /// The snapshots snap-pac reported in the log after `offset`, the first of
    /// each config.
    pub fn snapshots(&self, offset: u64) -> Vec<Snapshot> {
        // Without snap-pac, or with an unreadable log, there is none to name.
        let text = read_from(&self.log, offset).unwrap_or_default();
        snapshots(&String::from_utf8_lossy(&text))
    }
}

/// The names in a `files` list, directories without their final slash.
fn files(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|byte| *byte == b'\n')
        .skip_while(|line| *line != b"%FILES%")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .map(|line| line.strip_suffix(b"/").unwrap_or(line))
}

/// `name` of a database entry `name-version-release`.
pub fn name_of(entry: &str) -> &str {
    entry.rsplitn(3, '-').last().unwrap_or(entry)
}

fn read_from(path: &Path, offset: u64) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut text = Vec::new();
    file.take(MAX_LOG).read_to_end(&mut text)?;
    Ok(text)
}

/// Only the lines right after snap-pac's own hook line count: a scriptlet
/// cannot write an `[ALPM]` line.
fn snapshots(log: &str) -> Vec<Snapshot> {
    let mut found: Vec<Snapshot> = Vec::new();
    let mut pre = false;
    for line in log.lines() {
        let text = line.split_once("] ").map_or("", |(_, text)| text);
        if text.starts_with(PRE_HOOK) {
            pre = true;
            continue;
        }
        let taken = pre.then(|| snapshot(text)).flatten();
        pre = taken.is_some();
        if let Some(taken) = taken
            && !found.iter().any(|known| known.config == taken.config)
        {
            found.push(taken);
        }
    }
    found
}

fn snapshot(text: &str) -> Option<Snapshot> {
    let (config, number) = text
        .strip_prefix("[ALPM-SCRIPTLET] ==> ")?
        .split_once(": ")?;
    let plain = |character: char| character.is_ascii_alphanumeric() || "_-".contains(character);
    if config.is_empty() || !config.chars().all(plain) {
        return None;
    }
    Some(Snapshot {
        config: config.into(),
        number: number.parse().ok()?,
    })
}

#[cfg(test)]
#[path = "pacman_tests.rs"]
mod tests;
