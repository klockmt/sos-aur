//! Members of an archive, as the reader would report them, for the unit tests.

use sha2::{Digest, Sha256};

use crate::archive::{Entry, Kind, hex};

pub fn entry(path: &str, kind: Kind) -> Entry {
    Entry {
        raw: path.into(),
        path: path.into(),
        kind,
        link: String::new(),
        link_raw: Vec::new(),
        mode: if kind == Kind::Directory {
            0o755
        } else {
            0o644
        },
        uid: 0,
        gid: 0,
        xattrs: Vec::new(),
        size: 0,
        hash: String::new(),
        text: None,
    }
}

pub fn file(path: &str, text: &str) -> Entry {
    Entry {
        size: text.len() as u64,
        hash: hex(&Sha256::digest(text.as_bytes())),
        text: Some(text.into()),
        ..entry(path, Kind::File)
    }
}

pub fn link(path: &str, kind: Kind, target: &str) -> Entry {
    Entry {
        link: target.into(),
        link_raw: target.into(),
        ..entry(path, kind)
    }
}
