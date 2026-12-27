//! Reading what the entries say, and telling what could not be read.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::after::item::Kind;
use crate::after::snapshot::{Snapshot, Sources};
use crate::sanitize::printable;

use super::system::System;

/// Larger than any real unit or settings file.
const MAX_TEXT: u64 = 1 << 20;

/// Directories this user cannot list. Outside the home that is normal, and
/// said in one line.
pub(super) fn closed(sources: &Sources, snapshot: &Snapshot, system: &mut System) {
    let items = snapshot.items.iter();
    let closed = items.filter(|(_, item)| matches!(item.kind, Kind::Closed(_)));
    let (own, others): (Vec<&PathBuf>, Vec<&PathBuf>) = closed
        .map(|(path, _)| path)
        .partition(|path| user_owned(sources, path));
    let own = own
        .iter()
        .map(|path| format!("{}: cannot list it", path.display()));
    system.unchecked.extend(own);
    let others: Vec<String> = others
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    if !others.is_empty() {
        let why = format!("only root can list {}", others.join(", "));
        system.unchecked.insert(why);
    }
}

/// What the reading of the places missed (cut places, what pacman could not
/// say), less what the line of the closed directories already covers.
pub(super) fn walked(snapshot: &Snapshot, system: &mut System) {
    let items = snapshot.items.iter();
    let closed: Vec<String> = items
        .filter(|(_, item)| matches!(item.kind, Kind::Closed(_)))
        .map(|(path, _)| format!("{}/", printable(&path.display().to_string())))
        .collect();
    let said = |note: &&String| closed.iter().any(|dir| note.starts_with(dir));
    let notes = snapshot.unchecked.iter().filter(|note| !said(note));
    system.unchecked.extend(notes.cloned());
}

fn read(path: &Path) -> io::Result<String> {
    let found = fs::metadata(path)?;
    if !found.is_file() {
        return Err(io::Error::other("not a plain file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_TEXT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TEXT {
        return Err(io::Error::other("larger than 1 MiB"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) fn user_owned(sources: &Sources, path: &Path) -> bool {
    let layout = &sources.layout;
    let own = [&layout.home, &layout.config, &layout.data, &layout.state];
    own.into_iter().flatten().any(|dir| path.starts_with(dir))
}

/// What a file that says what to run says. It is read whatever it starts with:
/// systemd and shells skip a bad first line and go on.
pub(super) fn text(path: &Path, system: &mut System) -> Option<String> {
    // A link to a directory: what is in it is judged file by file.
    if path.is_dir() {
        return None;
    }
    match read(path) {
        Ok(text) => Some(text),
        Err(error) => {
            unread(path, &error, system);
            None
        }
    }
}

/// Only what is not there may be left unsaid.
fn unread(path: &Path, error: &io::Error, system: &mut System) {
    let why = match error.kind() {
        io::ErrorKind::NotFound => return,
        io::ErrorKind::PermissionDenied => "only root can read it".into(),
        _ => format!("not read: {error}"),
    };
    let why = format!("{}: {why}", path.display());
    system.unchecked.insert(why);
}

pub(super) fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

pub(super) fn compiled(path: &Path) -> bool {
    // Opening a fifo would block.
    if !path.is_file() {
        return false;
    }
    let mut head = [0; 4];
    let read = fs::File::open(path).and_then(|mut file| file.read_exact(&mut head));
    read.is_ok() && head == *b"\x7fELF"
}
