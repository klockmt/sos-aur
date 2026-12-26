//! Surveyed files for the unit tests, without a disk or a database.

use std::path::PathBuf;

use crate::after::mtree::Shipped;

use super::disk::{Disk, Kind};
use super::survey::File;

/// A plain file shipped with content hashing to `aa`, standing unchanged.
pub fn file(relative: &str) -> File {
    File {
        relative: relative.as_bytes().to_vec(),
        path: PathBuf::from("/").join(relative),
        shipped: Shipped {
            kind: "file".into(),
            mode: 0o644,
            sha256: "aa".into(),
            ..Shipped::default()
        },
        disk: Disk {
            kind: Kind::File {
                hash: Some("aa".into()),
                head: Vec::new(),
                size: 2,
            },
            mode: 0o644,
            uid: 0,
            gid: 0,
        },
        backup: false,
    }
}

pub fn holding(mut file: File, hash: Option<&str>) -> File {
    file.disk.kind = Kind::File {
        hash: hash.map(String::from),
        head: Vec::new(),
        size: 2,
    };
    file
}
