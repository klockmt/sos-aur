//! A made-up system in a temporary directory, with pacman's database.

use std::fs;
use std::path::PathBuf;

use super::pacman::Pacman;
use crate::private_dir::PrivateDir;

pub struct FakeSystem(PrivateDir);

impl FakeSystem {
    pub fn new() -> Self {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let system = Self(dir);
        system.dir("var/lib/pacman/local");
        system.write("var/log/pacman.log", "");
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

    pub fn pacman(&self) -> Pacman {
        Pacman {
            root: self.root(),
            database: self.path("var/lib/pacman"),
            log: self.path("var/log/pacman.log"),
        }
    }

    /// Records `entry`, such as `tool-1-1`, as owning `files`; installing it
    /// again renews it, as pacman does.
    pub fn install(&self, entry: &str, files: &[&str]) {
        let dir = format!("var/lib/pacman/local/{entry}");
        // Removing and recreating may give the same inode back.
        let _ = fs::remove_dir_all(self.path(&dir));
        let list = files.join("\n");
        self.write(&format!("{dir}/files"), &format!("%FILES%\n{list}\n\n"));
        self.write(&format!("{dir}/mtree"), "packed");
        self.log(&format!("[ALPM] installed {entry}"));
    }

    pub fn log(&self, line: &str) {
        let log = self.path("var/log/pacman.log");
        let old = fs::read_to_string(&log).expect("log");
        fs::write(log, format!("{old}[2026-01-01T00:00:00+0000] {line}\n")).expect("log");
    }
}
