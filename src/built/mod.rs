//! Checks of the built package archives, before paru installs them. Every
//! archive is read; a finding in any of them concerns the whole package base.

mod audit;
mod commands;
mod declared;
mod exec;
mod files;
mod finding;
#[cfg(test)]
mod fixture;
mod installed;
mod lines;
mod links;
mod pam;
mod pkginfo;
mod place;
mod privilege;
mod referenced;
mod rules;
mod script;
mod structure;
mod units;

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use sha2::{Digest, Sha256};

use crate::archive::{self, Contents, Entry, Failure, Wanted};
use crate::checks::{ArchiveCheck, Built, CheckError};
use crate::listing;
use crate::runner::Runner;
use crate::traur::Traur;
use crate::verdict::{Finding, Report, Severity};
use crate::vetted::Vetted;
use finding::{Found, Level, short};
pub(crate) use installed::capability_of;
use installed::{Installed, SystemInstalled};
use links::Links;
use pkginfo::{Declared, PkgInfo};
use privilege::Privilege;
use referenced::Referenced;
pub(crate) use script::for_traur;
use script::{Scripts, When};

const DATABASE: &str = "/var/lib/pacman";
/// How many faults of a malformed archive are spelled out.
const FAULTS: usize = 3;

/// Reads the members again, keeping the text of those `wanted`.
pub type Reread<'a> = dyn Fn(&Wanted<'_>) -> Contents + 'a;

pub struct BuiltArchives {
    runner: Rc<dyn Runner>,
    installed: Box<dyn Installed>,
    traur: Traur,
}

impl BuiltArchives {
    /// ```no_run
    /// use std::rc::Rc;
    /// let runner = Rc::new(sos_aur::runner::SystemRunner::from_env());
    /// let check = sos_aur::built::BuiltArchives::new(runner);
    /// ```
    pub fn new(runner: Rc<dyn Runner>) -> Self {
        let installed =
            SystemInstalled::new(runner.clone(), PathBuf::from(DATABASE), PathBuf::from("/"));
        Self {
            traur: Traur::new(runner.clone()),
            installed: Box::new(installed),
            runner,
        }
    }

    fn archive(&self, path: &Path, built: &Built<'_>) -> Report {
        let contents = archive::read(path, self.runner.as_ref(), &wanted);
        let info = PkgInfo::of(&contents.entries);
        let listed = listing::package_name(path);
        let name = info.names.last().map(String::as_str).or(listed);
        let mut found = Found::new(&archive::shown(name.unwrap_or("?").as_bytes()));
        soundness(path, &contents, &info, &mut found);
        let declared = Declared {
            base: built.package_base,
            names: built.declared,
        };
        pkginfo::judge(&info, &declared, self.installed.as_ref(), &mut found);
        let runner = self.runner.as_ref();
        let again = |wanted: &Wanted<'_>| archive::read(path, runner, wanted);
        self.contents(&contents, &again, built.vetted, &mut found);
        found.report()
    }

    fn contents(
        &self,
        contents: &Contents,
        again: &Reread<'_>,
        vetted: &Vetted,
        found: &mut Found,
    ) {
        let installed = self.installed.as_ref();
        let privilege = Privilege { installed };
        let more = behind_links(contents, again, found);
        let entries = more.as_ref().unwrap_or(&contents.entries);
        let links = Links::new(entries);
        let followed = links.follow();
        let run = files::judge(entries, &followed, &privilege, found);
        let mut scripts = Scripts::new(&self.traur, installed);
        let installs = entries.iter().filter(|e| e.path == ".INSTALL");
        for entry in installs.clone() {
            scripts.install(entry, vetted, found);
        }
        for entry in &run.scripts {
            let hook = entry.path.ends_with(".hook");
            let when = if hook { When::Installing } else { When::Later };
            scripts.file(entry, when, found);
        }
        let referenced = Referenced::of(installs, &run.scripts, run.referenced).through(&links);
        referenced::scan(&referenced, contents, again, &mut scripts, found);
    }

    /// The same checks on an installed package, whose members `read` gives.
    ///
    /// ```no_run
    /// use std::rc::Rc;
    /// use sos_aur::archive::Contents;
    /// use sos_aur::built::BuiltArchives;
    /// let runner = Rc::new(sos_aur::runner::SystemRunner::from_env());
    /// let report = BuiltArchives::audit(runner, "/var/lib/pacman".into(), "/".into())
    ///     .installed("name", &|_| Contents::default());
    /// ```
    pub fn installed(&self, package: &str, read: &Reread<'_>) -> Report {
        let contents = read(&wanted);
        let mut found = Found::new(&archive::shown(package.as_bytes()));
        if let Some(Failure::Unchecked(why) | Failure::Malformed(why)) = &contents.failure {
            found.push(unread(&found.package, why));
        }
        self.contents(&contents, read, &Vetted::default(), &mut found);
        found.report()
    }

    /// For judging what is installed, against nothing to compare with.
    pub fn audit(runner: Rc<dyn Runner>, database: PathBuf, root: PathBuf) -> Self {
        let installed = SystemInstalled::new(runner.clone(), database, root);
        Self {
            traur: Traur::new(runner.clone()),
            installed: Box::new(audit::Audit(installed)),
            runner,
        }
    }
}

/// The members read once more when a link stands for one whose text was not
/// kept the first time.
fn behind_links(contents: &Contents, again: &Reread<'_>, found: &mut Found) -> Option<Vec<Entry>> {
    let sources = Links::new(&contents.entries).follow().sources;
    if sources.iter().all(|source| wanted(source)) {
        return None;
    }
    let both = |member: &str| wanted(member) || sources.contains(&place::resolved(member));
    let more = again(&both);
    if more.failure.is_some() && contents.failure.is_none() {
        found.push(unread(&found.package, "it could not be read a second time"));
    }
    Some(more.entries)
}

impl ArchiveCheck for BuiltArchives {
    fn name(&self) -> &'static str {
        "built archive"
    }

    fn check(&self, built: &Built<'_>) -> Result<Report, CheckError> {
        let mut report = Report::default();
        for path in built.archives {
            report.merge(self.archive(path, built));
        }
        Ok(report)
    }
}

/// The members whose text some check reads.
fn wanted(path: &str) -> bool {
    let place = place::resolved(path);
    matches!(path, ".PKGINFO" | ".INSTALL")
        || place::route_of(&place).is_some()
        || rules::rule_of(&place).is_some()
        || units::in_systemd(&place)
        || pam::is_settings(&place)
        || place.ends_with("/dkms.conf")
}

/// Whether the archive was read to the end and is one makepkg could have made.
fn soundness(path: &Path, contents: &Contents, info: &PkgInfo, found: &mut Found) {
    let mut faults = Vec::new();
    match &contents.failure {
        Some(Failure::Unchecked(why)) => return found.push(unread(&found.package, why)),
        Some(Failure::Malformed(why)) => faults.push(why.clone()),
        None => (),
    }
    faults.extend(structure::faults(&contents.entries));
    faults.extend(pkginfo::faults(info, listing::package_name(path)));
    if !faults.is_empty() {
        malformed(path, &faults, found);
    }
}

fn malformed(path: &Path, faults: &[String], found: &mut Found) {
    let shown: Vec<String> = faults
        .iter()
        .take(FAULTS)
        .map(|fault| short(fault))
        .collect();
    // An allowance must not stretch to another archive with the same fault.
    let digest = file_digest(path).unwrap_or_else(|error| format!("unreadable: {error}"));
    let count = faults.len();
    let evidence = format!(
        "{count} in all, {}; archive sha256 {digest}",
        shown.join("; ")
    );
    let what = "is not an archive makepkg writes";
    found.add(
        Level::Dangerous,
        "archive-malformed",
        what,
        &shown[0],
        &evidence,
    );
}

fn file_digest(path: &Path) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut file = File::open(path)?;
    let mut buffer = vec![0; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(archive::hex(&hasher.finalize()));
        }
        hasher.update(&buffer[..read]);
    }
}

fn unread(package: &str, why: &str) -> Finding {
    Finding {
        id: "archive-unread".into(),
        severity: Severity::Suspicious,
        message: format!("{package}: the built archive could not be checked"),
        detail: Some(why.into()),
        rememberable: false,
        exact_only: false,
    }
}

#[cfg(test)]
#[path = "built_tests.rs"]
mod tests;
