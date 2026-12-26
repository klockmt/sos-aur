//! Members of an archive, as the reader would report them, for the unit tests.

use std::path::Path;

use sha2::{Digest, Sha256};

use super::installed::{Installed, Status};
use crate::archive::{Entry, Kind, hex};

/// Package `pkg` with at most one installed file.
#[derive(Default)]
pub struct FakeInstalled {
    pub path: &'static str,
    pub mode: u32,
    pub uid: u64,
    pub capability: Option<Vec<u8>>,
    pub script: Option<&'static str>,
    /// What pacman says of any versioned dependency.
    pub met: Option<bool>,
    /// What is on the system, and what its PAM files say.
    pub present: &'static [&'static str],
    pub logins: &'static [&'static str],
}

impl Installed for FakeInstalled {
    fn owns(&self, package: &str, path: &Path) -> bool {
        package == "pkg" && path == Path::new(self.path)
    }

    fn status(&self, _path: &Path) -> Option<Status> {
        Some(Status {
            mode: self.mode,
            uid: self.uid,
            gid: 0,
        })
    }

    fn capability(&self, _path: &Path) -> Option<Vec<u8>> {
        self.capability.clone()
    }

    fn install_script(&self, _package: &str) -> Option<String> {
        self.script.map(String::from)
    }

    fn satisfies(&self, _dependency: &str) -> Option<bool> {
        self.met
    }

    fn exists(&self, path: &Path) -> bool {
        self.present
            .iter()
            .any(|present| Path::new(present) == path)
    }

    fn login_files(&self) -> Vec<String> {
        self.logins.iter().map(ToString::to_string).collect()
    }
}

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
        head: Vec::new(),
    }
}

pub fn file(path: &str, text: &str) -> Entry {
    Entry {
        size: text.len() as u64,
        hash: hex(&Sha256::digest(text.as_bytes())),
        text: Some(text.into()),
        head: text.bytes().take(4).collect(),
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
