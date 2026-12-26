//! What one entry of a watched place looked like. Contents are never kept, only
//! their hash.

use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// Enough to notice a write without reading: a change to the content or the
/// metadata moves the change time, which cannot be set back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub size: u64,
    pub inode: u64,
    pub modified: (i64, i64),
    pub changed: (i64, i64),
}

impl Stamp {
    pub fn of(found: &Metadata) -> Self {
        Self {
            size: found.size(),
            inode: found.ino(),
            modified: (found.mtime(), found.mtime_nsec()),
            changed: (found.ctime(), found.ctime_nsec()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// SHA-256.
    Hash([u8; 32]),
    /// A program or a large file, compared by its metadata.
    Stamp(Stamp),
    /// One this user may not read, compared by its metadata too.
    Sealed(Stamp),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    File(Content),
    /// Where the link points, and what the file there holds.
    Link {
        to: PathBuf,
        file: Option<Content>,
    },
    Dir,
    /// A directory whose entries this user cannot list.
    Closed(Stamp),
    /// A fifo, socket or device.
    Special,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub kind: Kind,
    /// Permission bits, with setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl Item {
    pub fn new(kind: Kind, found: &Metadata) -> Self {
        Self {
            kind,
            mode: found.mode() & 0o7777,
            uid: found.uid(),
            gid: found.gid(),
        }
    }
}
