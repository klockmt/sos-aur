//! `sos-aur scan`: every installed foreign package, and the system entries no
//! package owns. Reads only; nothing is removed or changed.

pub mod altered;
pub mod command;
pub mod disk;
mod elsewhere;
#[cfg(test)]
mod fixture;
pub mod foreign;
pub mod listed;
pub mod local;
pub mod members;
pub mod old_download;
mod one;
pub mod programs;
mod reading;
pub mod recipe;
pub mod report;
mod sort;
pub mod stop;
pub mod survey;
pub mod system;
pub mod traur_cache;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::after::snapshot::Sources;
use crate::built::{self, BuiltArchives};
use crate::builtin::{self, Outside};
use crate::checks::Checks;
use crate::origin::github::Releases;
use crate::traur::Traur;
use crate::verdict::Severity;

use foreign::Installed;
use listed::List;
use local::Checker;
use one::One;
use recipe::Recipes;
use report::{Package, Scanned};

/// More of the log than any machine has written since the attack.
const MAX_LOG: u64 = 64 << 20;

/// What one scan works with.
pub struct Scan<'a> {
    pub outside: &'a Outside,
    pub sources: &'a Sources,
    pub git_url: &'a str,
    pub list_url: &'a str,
    /// traur's cache for this run; see `traur_cache`.
    pub traur_cache: &'a Path,
    /// Told what is being looked at.
    pub progress: &'a dyn Fn(&str),
    /// Set to end the scan early.
    pub stop: &'a AtomicBool,
}

impl Scan<'_> {
    pub fn run(&self) -> Result<Scanned, String> {
        let mut scanned = Scanned::default();
        let names = foreign::names(self.outside.runner.as_ref())?;
        let entries = names.iter();
        let foreign = entries.map(|(name, version)| format!("{name}-{version}"));
        let foreign = foreign.collect();
        let installed = self.described(names, &mut scanned);
        self.packages(&installed, &mut scanned)?;
        self.go_on()?;
        (self.progress)("system entries");
        match self.sources.take() {
            Ok(snapshot) => {
                let traur = Traur::new(self.outside.runner.clone());
                let read = |path: &str, text: &str| malicious(&traur, path, text);
                scanned.system = system::judge(self.sources, &snapshot, &foreign, &read);
            }
            Err(why) => drop(scanned.unchecked.insert(format!("system entries: {why}"))),
        }
        // A signal may have ended a program the last step ran.
        self.go_on()?;
        Ok(scanned)
    }

    fn go_on(&self) -> Result<(), String> {
        match self.stop.load(Ordering::Relaxed) {
            true => Err("interrupted".into()),
            false => Ok(()),
        }
    }

    /// What pacman's database says of each; one it cannot be read for is listed
    /// as not checked.
    fn described(&self, names: Vec<(String, String)>, scanned: &mut Scanned) -> Vec<Installed> {
        let database = &self.sources.pacman.database;
        let mut installed = Vec::new();
        for (name, version) in names {
            match foreign::read(database, &name, &version) {
                Ok(found) => installed.push(found),
                Err(why) => scanned.packages.push(Package {
                    name,
                    version,
                    unchecked: [why].into(),
                    ..Package::default()
                }),
            }
        }
        installed
    }

    fn packages(&self, installed: &[Installed], scanned: &mut Scanned) -> Result<(), String> {
        if installed.is_empty() {
            return Ok(());
        }
        (self.progress)("list of compromised packages");
        let list = self.list(scanned);
        (self.progress)("asking the AUR");
        let aur = recipe::look_up(&self.outside.rpc, installed);
        let database = self.sources.pacman.database.clone();
        let root = self.sources.pacman.root.clone();
        let archives = BuiltArchives::audit(self.outside.runner.clone(), database, root);
        let checks = builtin::checks(self.outside);
        let mut one = self.one(&archives, &checks, list.as_ref(), &aur);
        for (at, package) in installed.iter().enumerate() {
            self.go_on()?;
            (self.progress)(&format!("{}/{} {}", at + 1, installed.len(), package.name));
            scanned.packages.push(one.package(package));
        }
        Ok(())
    }

    fn one<'s>(
        &'s self,
        archives: &'s BuiltArchives,
        checks: &'s Checks,
        list: Option<&'s List>,
        aur: &'s Result<BTreeMap<String, String>, String>,
    ) -> One<'s> {
        let runner = self.outside.runner.clone();
        One {
            checker: Checker {
                pacman: &self.sources.pacman,
                runner: self.outside.runner.as_ref(),
                archives,
            },
            recipes: Recipes {
                outside: self.outside,
                checks,
                git_url: self.git_url,
                releases: Releases::new(runner, builtin::forge_api()),
            },
            list,
            log: log(&self.sources.pacman.log),
            aur,
            records: self.outside.records.as_ref(),
            examined: BTreeMap::new(),
        }
    }

    fn list(&self, scanned: &mut Scanned) -> Option<List> {
        let list = listed::fetch(self.outside.runner.as_ref(), self.list_url);
        match list {
            Ok(list) => {
                scanned.notes.push(compared(&list));
                if let Err(error) = traur_cache::name_nobody(self.traur_cache) {
                    let why = format!("traur's copy of the list: {error}");
                    scanned.unchecked.insert(why);
                }
                Some(list)
            }
            Err(why) => {
                let why = format!("the list of compromised packages: {why}");
                scanned.unchecked.insert(why);
                None
            }
        }
    }
}

/// More than traur reads in one scan of a file and its copies.
const MAX_READ: usize = 256 << 10;

/// What traur calls malicious in the text of an entry; anything milder is what
/// many honest ones do.
fn malicious(traur: &Traur, path: &str, text: &str) -> Result<Vec<String>, String> {
    let Some(file) = built::for_traur(path, text.into()) else {
        return Ok(Vec::new());
    };
    if file.text.len() > MAX_READ {
        return Err(format!("{path} is longer than {MAX_READ} bytes"));
    }
    let findings = traur.text_findings(&file, path)?.into_iter();
    let malicious = findings.filter(|finding| finding.severity == Severity::Dangerous);
    Ok(malicious.map(|finding| finding.message).collect())
}

fn compared(list: &List) -> String {
    let unread = match list.unread {
        0 => String::new(),
        1 => ", 1 line of it not a package name".into(),
        more => format!(", {more} lines of it not package names"),
    };
    format!(
        "Compared with the {} names of the June 2026 list of compromised packages{unread}; \
         later attacks are not on it.",
        list.len()
    )
}

/// pacman's log, which alone keeps the installs an upgrade has since replaced.
fn log(path: &Path) -> Result<String, String> {
    let at = path.display();
    let failed = |why: String| format!("pacman's log {at}: {why}");
    let found = fs::metadata(path).map_err(|error| failed(error.to_string()))?;
    if found.len() > MAX_LOG {
        return Err(failed("larger than 64 MiB".into()));
    }
    let text = fs::read(path).map_err(|error| failed(error.to_string()))?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
