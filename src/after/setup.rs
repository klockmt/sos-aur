//! Where this run's places are: the user's environment, pacman's settings and
//! this program.

use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::pacman::Pacman;
use super::places::{Layout, Subject, Watched};
use super::snapshot::Sources;
use super::walk::Depth;
use crate::runner::{Call, Runner};

/// By its own path: the user's `PATH` may hold what is being looked for.
const PACMAN_CONF: &str = "/usr/bin/pacman-conf";
const TIMEOUT: Duration = Duration::from_secs(30);
const ZSH_FILES: [&str; 5] = [".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout"];

/// The process environment, and the programs of this run.
pub struct Environment<'a> {
    pub variable: &'a dyn Fn(&str) -> Option<OsString>,
    pub runner: &'a dyn Runner,
    /// `/`, or the root of a made-up system.
    pub system: PathBuf,
    pub own: PathBuf,
}

impl Environment<'_> {
    pub fn sources(&self) -> Sources {
        let mut unchecked = BTreeSet::new();
        let (pacman, mut more) = self.pacman(&mut unchecked);
        let home = self.absolute("HOME");
        more.extend(self.programs(home.as_deref()));
        more.extend(self.chosen_files());
        Sources {
            layout: self.layout(home, more),
            pacman,
            unchecked,
        }
    }

    fn layout(&self, home: Option<PathBuf>, more: Vec<Watched>) -> Layout {
        let under = |variable: &str, default: &str| {
            let chosen = self.absolute(variable);
            chosen.or_else(|| home.as_ref().map(|home| home.join(default)))
        };
        Layout {
            system: self.system.clone(),
            config: under("XDG_CONFIG_HOME", ".config"),
            data: under("XDG_DATA_HOME", ".local/share"),
            state: under("XDG_STATE_HOME", ".local/state"),
            home,
            more,
        }
    }

    fn absolute(&self, name: &str) -> Option<PathBuf> {
        let value = PathBuf::from((self.variable)(name)?);
        value.is_absolute().then_some(value)
    }

    /// Directories searched before `/usr/bin`, the user's own bin directory,
    /// and this program.
    fn programs(&self, home: Option<&Path>) -> Vec<Watched> {
        let path = (self.variable)("PATH").unwrap_or_default();
        let system = [self.system.join("usr/bin"), self.system.join("bin")];
        let earlier = env::split_paths(&path)
            .take_while(|dir| !system.contains(dir))
            .filter(|dir| dir.is_absolute());
        let own = home.map(|home| home.join(".local/bin"));
        let dirs = own.into_iter().chain(earlier);
        let dirs = dirs.map(|path| watched(path, Depth::Flat, Subject::Program));
        dirs.chain([watched(self.own.clone(), Depth::Entry, Subject::Ours)])
            .collect()
    }

    /// Settings files the environment moved elsewhere.
    fn chosen_files(&self) -> Vec<Watched> {
        let paru = self.absolute("PARU_CONF");
        let paru = paru.map(|path| watched(path, Depth::Entry, Subject::Ours));
        let zsh = self.absolute("ZDOTDIR").into_iter().flat_map(|dir| {
            ZSH_FILES.map(|name| watched(dir.join(name), Depth::Entry, Subject::Shell))
        });
        paru.into_iter().chain(zsh).collect()
    }

    fn pacman(&self, unchecked: &mut BTreeSet<String>) -> (Pacman, Vec<Watched>) {
        let mut values = |key: &str, default: &str| self.value(key, default, unchecked);
        let database = values("DBPath", "var/lib/pacman").remove(0);
        let log = values("LogFile", "var/log/pacman.log").remove(0);
        let hooks = values("HookDir", "etc/pacman.d/hooks");
        let hooks = hooks
            .into_iter()
            .map(|path| watched(path, Depth::Tree, Subject::PacmanHook));
        let more = hooks.chain(self.included()).collect();
        let pacman = Pacman {
            root: self.system.clone(),
            database,
            log,
        };
        (pacman, more)
    }

    fn value(&self, key: &str, default: &str, unchecked: &mut BTreeSet<String>) -> Vec<PathBuf> {
        let found = self.configured(key).unwrap_or_else(|why| {
            unchecked.insert(format!("pacman's {key} could not be asked: {why}"));
            Vec::new()
        });
        match found.is_empty() {
            true => vec![self.system.join(default)],
            false => found,
        }
    }

    fn configured(&self, key: &str) -> Result<Vec<PathBuf>, String> {
        let output = self.runner.run(&Call::new(PACMAN_CONF, [key], TIMEOUT))?;
        if output.status != 0 {
            let why = String::from_utf8_lossy(&output.stderr);
            return Err(why.trim().into());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let absolute = text.lines().map(PathBuf::from).filter(|p| p.is_absolute());
        Ok(absolute.collect())
    }

    /// The files `pacman.conf` includes; for a pattern, its directory.
    fn included(&self) -> Vec<Watched> {
        // pacman.conf itself is a listed place, and pacman needs to read it.
        let text = fs::read_to_string(self.system.join("etc/pacman.conf")).unwrap_or_default();
        let value = |line: &str| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "Include").then(|| PathBuf::from(value.trim()))
        };
        let paths = text.lines().filter_map(value).filter(|p| p.is_absolute());
        let paths: BTreeSet<PathBuf> = paths.collect();
        paths
            .into_iter()
            .map(|path| {
                let pattern = path.as_os_str().to_string_lossy().contains(['*', '?', '[']);
                match path.parent().filter(|_| pattern) {
                    Some(dir) => watched(dir.into(), Depth::Flat, Subject::PacmanSetup),
                    None => watched(path, Depth::Entry, Subject::PacmanSetup),
                }
            })
            .collect()
    }
}

fn watched(path: PathBuf, depth: Depth, subject: Subject) -> Watched {
    Watched {
        path,
        depth,
        subject,
    }
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
