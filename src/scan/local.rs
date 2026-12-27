//! What one installed package shows on this system: the archive checks on its
//! files as they stand, and what differs from what it installed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;

use crate::after::pacman::Pacman;
use crate::built::BuiltArchives;
use crate::runner::Runner;
use crate::verdict::{Finding, Report, Severity};

use super::altered::{Difference, differences};
use super::foreign::Installed;
use super::members;
use super::survey::{self, File};

/// Files told one by one for each kind of change; pacman lists the rest.
const SHOWN: usize = 5;
/// Findings of the archive checks that say a file could not be read.
const NEEDS_TEXT: [&str; 2] = ["unread-setting", "unread-script"];

#[derive(Debug, Default)]
pub struct Local {
    pub report: Report,
    /// Expected differences: a heading and what it concerns.
    pub noted: BTreeSet<(String, String)>,
    pub unchecked: BTreeSet<String>,
}

pub struct Checker<'a> {
    pub pacman: &'a Pacman,
    pub runner: &'a dyn Runner,
    pub archives: &'a BuiltArchives,
}

impl Checker<'_> {
    pub fn check(&self, package: &Installed) -> Local {
        let mut local = Local::default();
        let files = match survey::survey(self.pacman, self.runner, package) {
            Ok(files) => files,
            Err(why) => {
                local
                    .unchecked
                    .insert(format!("its installed files: {why}"));
                return local;
            }
        };
        let install = self.install_script(package, &mut local);
        local.report = self.archives.installed(&package.name, &|wanted| {
            members::contents(&files, install.as_deref(), wanted)
        });
        let unread = compare(package, &files, &mut local);
        dropped_unread(&mut local.report, &unread);
        local
    }

    fn install_script(&self, package: &Installed, local: &mut Local) -> Option<Vec<u8>> {
        let entry = self.pacman.database.join("local").join(package.entry());
        match fs::read(entry.join("install")) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                let why = format!("the install script pacman keeps cannot be read: {error}");
                local.unchecked.insert(why);
                None
            }
        }
    }
}

/// What the differences of all files come to, by kind.
#[derive(Default)]
struct Compared {
    /// By id and what happened: the paths worth a look.
    found: BTreeMap<(&'static str, &'static str), Vec<String>>,
    noted: BTreeMap<&'static str, Vec<String>>,
    unread: Vec<String>,
    unrecorded: Vec<String>,
}

/// Returns the paths this user could not read.
fn compare(package: &Installed, files: &[File], local: &mut Local) -> Vec<String> {
    let mut compared = Compared::default();
    for file in files {
        for difference in differences(file) {
            let path = survey::shown(file);
            match difference {
                Difference::Found(id, what) => {
                    compared.found.entry((id, what)).or_default().push(path)
                }
                Difference::Noted(heading) => compared.noted.entry(heading).or_default().push(path),
                Difference::Unread => compared.unread.push(path),
                Difference::Unrecorded => compared.unrecorded.push(path),
            }
        }
    }
    told(package, &compared, local);
    compared.unread
}

fn told(package: &Installed, compared: &Compared, local: &mut Local) {
    for ((id, what), paths) in &compared.found {
        let findings = changed(package, id, what, paths);
        local.report.findings.extend(findings);
    }
    for (heading, paths) in &compared.noted {
        let about = counted(&package.name, paths);
        local.noted.insert(((*heading).into(), about));
    }
    if !compared.unread.is_empty() {
        let why = "only root can read some of its installed files";
        local.unchecked.insert(why.into());
    }
    if let Some(first) = compared.unrecorded.first() {
        let why = format!(
            "its manifest records no checksum for some files, so changes to them cannot be \
             told (first: {first})"
        );
        local.unchecked.insert(why);
    }
}

/// `name (path)`, or `name (path and 3 more)`.
fn counted(name: &str, paths: &[String]) -> String {
    let first = paths.first().map(String::as_str).unwrap_or_default();
    match paths.len() {
        0 | 1 => format!("{name} ({first})"),
        more => format!("{name} ({first} and {} more)", more - 1),
    }
}

/// One finding per file, up to `SHOWN`, and one that counts the others.
fn changed(package: &Installed, id: &str, what: &str, paths: &[String]) -> Vec<Finding> {
    let shown = paths.iter().take(SHOWN);
    let mut findings: Vec<Finding> = shown.map(|path| altered(package, id, what, path)).collect();
    let more = paths.len().saturating_sub(SHOWN);
    if more > 0 {
        let rest = format!("see all with: pacman -Qkk {}", package.name);
        let what = format!("{more} more files the same way");
        findings.push(altered(package, id, &what, &rest));
    }
    findings
}

fn altered(package: &Installed, id: &str, what: &str, path: &str) -> Finding {
    Finding {
        id: id.into(),
        severity: Severity::Suspicious,
        message: format!("{}: {what}: {path}", package.name),
        detail: None,
        rememberable: true,
        exact_only: false,
    }
}

/// A file nobody may read is told as not checked, not as odd settings.
fn dropped_unread(report: &mut Report, unread: &[String]) {
    report.findings.retain(|finding| {
        let about_text = NEEDS_TEXT.contains(&finding.id.as_str());
        let mut unread = unread.iter().map(|path| format!(": {path}"));
        let unread = unread.any(|path| finding.message.ends_with(&path));
        !(about_text && unread)
    });
}

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
