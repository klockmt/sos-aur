//! An installed package as the archive checks read a package: one entry per
//! file, with the text of those a check asks for, as the file stands now.

use std::fs::File as Opened;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::archive::{self, Contents, Entry, Failure, Kind, MAX_TEXT, Wanted};
use crate::built::capability_of;

use super::disk::Kind as OnDisk;
use super::survey::File;

/// All the text held for one package, as for one archive.
const MAX_TEXTS: u64 = 64 << 20;

/// `install` is the script pacman keeps, which it runs as root.
pub fn contents(files: &[File], install: Option<&[u8]>, wanted: &Wanted<'_>) -> Contents {
    let mut held = 0;
    let mut entries = Vec::new();
    entries.extend(install.map(|text| script(text, wanted)));
    for file in files {
        entries.extend(entry(file, wanted, &mut held));
        if held > MAX_TEXTS {
            let why = format!("more than {MAX_TEXTS} bytes of text to read");
            let failure = Some(Failure::Unchecked(why));
            return Contents { entries, failure };
        }
    }
    Contents {
        entries,
        failure: None,
    }
}

fn script(text: &[u8], wanted: &Wanted<'_>) -> Entry {
    let mut entry = blank(b".INSTALL", Kind::File);
    entry.mode = 0o644;
    entry.size = text.len() as u64;
    entry.hash = archive::hex(&Sha256::digest(text));
    entry.head = text.iter().take(4).copied().collect();
    entry.text = wanted(".INSTALL").then(|| text.to_vec());
    entry
}

fn blank(name: &[u8], kind: Kind) -> Entry {
    Entry {
        raw: name.to_vec(),
        path: archive::shown(name),
        kind,
        link: String::new(),
        link_raw: Vec::new(),
        mode: 0,
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        size: 0,
        hash: String::new(),
        text: None,
        head: Vec::new(),
    }
}

/// Nothing for what is not there: it runs no more.
fn entry(file: &File, wanted: &Wanted<'_>, held: &mut u64) -> Option<Entry> {
    let kind = match (&file.disk.kind, file.shipped.kind.as_str()) {
        (OnDisk::Missing | OnDisk::Special | OnDisk::Unreadable, _) => return None,
        (OnDisk::Link(_), _) => Kind::Symlink,
        (OnDisk::Directory, _) => Kind::Directory,
        (OnDisk::File { .. }, _) => Kind::File,
    };
    let mut entry = blank(&file.relative, kind);
    let shipped = &file.shipped;
    (entry.mode, entry.uid, entry.gid) = (shipped.mode, shipped.uid.into(), shipped.gid.into());
    match &file.disk.kind {
        OnDisk::Link(to) => {
            entry.link_raw = to.as_os_str().as_bytes().to_vec();
            entry.link = archive::shown(&entry.link_raw);
        }
        OnDisk::File { hash, head, size } => {
            (entry.head, entry.size) = (head.clone(), *size);
            entry.hash = hash.clone().unwrap_or_else(|| file.shipped.sha256.clone());
            fill(&mut entry, file, wanted);
            *held += entry.text.as_ref().map_or(0, |text| text.len() as u64);
        }
        _ => {}
    }
    Some(entry)
}

/// What takes another look at the file.
fn fill(entry: &mut Entry, file: &File, wanted: &Wanted<'_>) {
    entry.xattrs = capabilities(&file.path);
    let keep = entry.size <= MAX_TEXT && wanted(&entry.path);
    entry.text = keep.then(|| text(&file.path)).flatten();
}

fn capabilities(path: &Path) -> Vec<(String, Vec<u8>)> {
    let found = capability_of(path);
    found
        .map(|value| ("security.capability".into(), value))
        .into_iter()
        .collect()
}

/// At most one byte over what is read, so a file that grew is not half read.
fn text(path: &Path) -> Option<Vec<u8>> {
    let mut text = Vec::new();
    let opened = Opened::open(path).ok()?;
    opened.take(MAX_TEXT + 1).read_to_end(&mut text).ok()?;
    (text.len() as u64 <= MAX_TEXT).then_some(text)
}

#[cfg(test)]
#[path = "members_tests.rs"]
mod tests;
