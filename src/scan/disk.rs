//! What stands at one path now, read without root. Only plain files are opened.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::after::walk;
use crate::archive::hex;

/// Enough to tell a program from a script.
const HEAD: u64 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Missing,
    Directory,
    Link(PathBuf),
    /// `hash` is `None` for a file this user may not read.
    File {
        hash: Option<String>,
        head: Vec<u8>,
        size: u64,
    },
    /// A pipe, socket or device.
    Special,
    /// Not even what it is can be told.
    Unreadable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub kind: Kind,
    /// Permission bits, with setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

pub fn look(path: &Path) -> Disk {
    let found = match fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(error) => return nothing(&error),
    };
    let kind = if found.is_symlink() {
        fs::read_link(path).map_or(Kind::Unreadable, Kind::Link)
    } else if found.is_dir() {
        Kind::Directory
    } else if found.is_file() {
        file(path, found.len())
    } else {
        Kind::Special
    };
    Disk {
        kind,
        mode: found.mode() & 0o7777,
        uid: found.uid(),
        gid: found.gid(),
    }
}

fn nothing(error: &io::Error) -> Disk {
    let kind = match error.kind() {
        io::ErrorKind::NotFound => Kind::Missing,
        _ => Kind::Unreadable,
    };
    Disk {
        kind,
        mode: 0,
        uid: 0,
        gid: 0,
    }
}

fn file(path: &Path, size: u64) -> Kind {
    let hash = walk::hash(path, u64::MAX).ok().flatten();
    let mut head = Vec::new();
    let read = File::open(path).and_then(|file| file.take(HEAD).read_to_end(&mut head));
    Kind::File {
        hash: hash.filter(|_| read.is_ok()).map(|hash| hex(&hash)),
        head,
        size,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::private_dir::PrivateDir;

    #[test]
    fn tells_files_links_and_what_is_not_there() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let path = dir.path().join("f");
        fs::write(&path, "\x7fELFx").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o4755)).expect("mode");
        symlink("f", dir.path().join("l")).expect("link");
        let found = look(&path);
        assert_eq!(found.mode, 0o4755);
        let Kind::File { hash, head, size } = found.kind else {
            panic!("a file")
        };
        assert_eq!((head.as_slice(), size), (&b"\x7fELF"[..], 5));
        assert_eq!(hash.expect("readable").len(), 64);
        assert_eq!(look(&dir.path().join("l")).kind, Kind::Link("f".into()));
        assert_eq!(look(&dir.path().join("none")).kind, Kind::Missing);
        assert_eq!(look(dir.path()).kind, Kind::Directory);
    }

    #[test]
    fn a_file_nobody_may_read_has_no_hash() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let path = dir.path().join("f");
        fs::write(&path, "x").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("mode");
        let Kind::File { hash, .. } = look(&path).kind else {
            panic!("a file")
        };
        // root reads it all the same
        assert_eq!(hash.is_none(), !rustix::process::getuid().is_root());
    }
}
