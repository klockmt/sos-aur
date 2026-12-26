//! A made-up system in a temporary directory, with pacman's database.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::pacman::Pacman;
use super::places::Layout;
use super::snapshot::{Snapshot, Sources};
use crate::private_dir::PrivateDir;
use crate::runner::{Call, Output, Runner};

pub struct FakeSystem(PrivateDir);

/// Answers `gzip -dc` with the manifest as it is, which the fake keeps unpacked.
pub struct FakeGzip;

impl Runner for FakeGzip {
    fn run(&self, call: &Call) -> Result<Output, String> {
        let path = call.args.last().ok_or("no file to unpack")?;
        Ok(Output {
            stdout: fs::read(path).map_err(|error| error.to_string())?,
            ..Output::default()
        })
    }
}

impl FakeSystem {
    pub fn new() -> Self {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let system = Self(dir);
        system.dir("var/lib/pacman/local");
        system.write("var/log/pacman.log", "");
        system.write("etc/passwd", "root:x:0:0::/root:/bin/sh\n");
        system.write("etc/group", "root:x:0:\nwheel:x:998:\n");
        system
    }

    pub fn root(&self) -> PathBuf {
        self.0.path().into()
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.0.path().join(relative)
    }

    pub fn dir(&self, relative: &str) {
        fs::create_dir_all(self.path(relative)).expect("mkdir");
    }

    pub fn write(&self, relative: &str, text: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    }

    pub fn append(&self, relative: &str, text: &str) {
        let old = fs::read_to_string(self.path(relative)).unwrap_or_default();
        self.write(relative, &format!("{old}{text}"));
    }

    pub fn link(&self, relative: &str, to: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        symlink(to, path).expect("link");
    }

    pub fn remove(&self, relative: &str) {
        fs::remove_file(self.path(relative)).expect("remove");
    }

    pub fn pacman(&self) -> Pacman {
        Pacman {
            root: self.root(),
            database: self.path("var/lib/pacman"),
            log: self.path("var/log/pacman.log"),
        }
    }

    /// The home is `home/u` of the made-up root.
    pub fn sources(&self) -> Sources {
        let home = self.path("home/u");
        Sources {
            layout: Layout {
                system: self.root(),
                config: Some(home.join(".config")),
                data: Some(home.join(".local/share")),
                state: Some(home.join(".local/state")),
                home: Some(home),
                more: Vec::new(),
            },
            pacman: self.pacman(),
            unchecked: Default::default(),
        }
    }

    pub fn take(&self) -> Snapshot {
        self.sources().take().expect("snapshot")
    }

    /// Records `entry`, such as `tool-1-1`, as shipping `files` as they are
    /// now; installing it again renews it, as pacman does.
    pub fn install(&self, entry: &str, files: &[&str]) {
        let dir = format!("var/lib/pacman/local/{entry}");
        // Removing and recreating may give the same inode back.
        let _ = fs::remove_dir_all(self.path(&dir));
        let list = files.join("\n");
        self.write(&format!("{dir}/files"), &format!("%FILES%\n{list}\n\n"));
        let manifest: String = files
            .iter()
            .map(|file| self.manifest_line(file.trim_end_matches('/')))
            .collect();
        self.write(&format!("{dir}/mtree"), &manifest);
        self.log(&format!("[ALPM] installed {entry}"));
    }

    fn manifest_line(&self, file: &str) -> String {
        let Ok(found) = fs::symlink_metadata(self.path(file)) else {
            return String::new();
        };
        let (mode, uid, gid) = (found.mode() & 0o7777, found.uid(), found.gid());
        let what = if found.is_symlink() {
            let to = fs::read_link(self.path(file)).expect("link");
            format!("type=link link={}", to.display())
        } else if found.is_dir() {
            "type=dir".into()
        } else {
            let hash = Sha256::digest(fs::read(self.path(file)).expect("read"));
            let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("type=file sha256digest={hex}")
        };
        let time = found.mtime();
        format!("./{file} time={time}.0 mode={mode:o} uid={uid} gid={gid} {what}\n")
    }

    pub fn log(&self, line: &str) {
        let log = self.path("var/log/pacman.log");
        let old = fs::read_to_string(&log).expect("log");
        fs::write(log, format!("{old}[2026-01-01T00:00:00+0000] {line}\n")).expect("log");
    }
}
