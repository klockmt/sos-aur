//! The result of a scan: per package a standing, and the text of it all, the
//! worst first and what was not checked last.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use crate::sanitize::printable;
use crate::verdict::{Finding, Severity};

use super::system::System;

/// Ordered: the later is the worse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    Clean,
    NotChecked,
    Suspicious,
    Dangerous,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub findings: Vec<Finding>,
    /// Why parts of it were not checked.
    pub unchecked: BTreeSet<String>,
    /// What needs nothing done: a heading and what it concerns.
    pub noted: BTreeSet<(String, String)>,
}

impl Package {
    pub fn standing(&self) -> Standing {
        match self.findings.iter().map(|finding| finding.severity).max() {
            Some(Severity::Dangerous) => Standing::Dangerous,
            Some(Severity::Suspicious) => Standing::Suspicious,
            None if self.unchecked.is_empty() => Standing::Clean,
            None => Standing::NotChecked,
        }
    }
}

#[derive(Debug, Default)]
pub struct Scanned {
    pub packages: Vec<Package>,
    pub system: System,
    /// What was not checked for all packages alike.
    pub unchecked: BTreeSet<String>,
    /// Said once after the summary.
    pub notes: Vec<String>,
}

/// 0 nothing to look at, 1 something to look at, 3 nothing found but not
/// everything could be checked.
pub fn exit(scanned: &Scanned) -> u8 {
    let worst = scanned.packages.iter().map(Package::standing).max();
    if worst >= Some(Standing::Suspicious) || !scanned.system.findings.is_empty() {
        return 1;
    }
    let missed = !scanned.unchecked.is_empty() || !scanned.system.unchecked.is_empty();
    match worst == Some(Standing::NotChecked) || missed {
        true => 3,
        false => 0,
    }
}

pub fn render(scanned: &Scanned) -> Vec<String> {
    let mut lines = vec![summary(scanned)];
    lines.push("Clean means nothing known was found, not that a package is safe; code run as root can forge pacman's records.".to_string());
    lines.extend(scanned.notes.iter().map(|note| printable(note)));
    for standing in [Standing::Dangerous, Standing::Suspicious] {
        let found = scanned.packages.iter().filter(|p| p.standing() == standing);
        lines.extend(found.flat_map(|package| flagged(package, standing)));
    }
    lines.extend(system(&scanned.system));
    lines.extend(noted(scanned));
    lines.extend(unchecked(scanned));
    lines
}

fn summary(scanned: &Scanned) -> String {
    let count = scanned.packages.len();
    let plural = if count == 1 { "" } else { "s" };
    let parts = match counts(scanned) {
        parts if parts.is_empty() => String::new(),
        parts => format!(": {}", parts.join(", ")),
    };
    format!("sos-aur scan: {count} foreign package{plural}{parts}")
}

/// How many stand how, the worst first, and what the system showed.
fn counts(scanned: &Scanned) -> Vec<String> {
    const WORDS: [(Standing, &str); 4] = [
        (Standing::Dangerous, "dangerous"),
        (Standing::Suspicious, "suspicious"),
        (Standing::NotChecked, "not checked"),
        (Standing::Clean, "clean"),
    ];
    let mut parts = Vec::new();
    for (standing, word) in WORDS {
        let packages = scanned.packages.iter();
        let of = packages.filter(|p| p.standing() == standing).count();
        parts.extend((of > 0).then(|| format!("{of} {word}")));
    }
    let found = scanned.system.findings.len();
    parts.extend((found > 0).then(|| format!("{found} system entries to look at")));
    parts
}

fn flagged(package: &Package, standing: Standing) -> Vec<String> {
    let word = match standing {
        Standing::Dangerous => "dangerous",
        _ => "suspicious",
    };
    let name = printable(&package.name);
    let mut lines = vec![
        String::new(),
        format!("{word}: {name} {}", printable(&package.version)),
    ];
    for finding in &package.findings {
        lines.extend(one(finding, &format!("{}: ", package.name)));
    }
    lines.push(format!("  look: pacman -Qi {name}; pacman -Ql {name}"));
    lines.push(format!("  remove: sudo pacman -Rns {name}"));
    lines
}

/// Without the package name a message starts with: its heading has it.
fn one(finding: &Finding, package: &str) -> Vec<String> {
    let message = finding
        .message
        .strip_prefix(package)
        .unwrap_or(&finding.message);
    let mut lines = vec![format!("  {}", printable(message))];
    lines.extend(
        finding
            .detail
            .iter()
            .map(|d| format!("      {}", printable(d))),
    );
    lines
}

fn system(system: &System) -> Vec<String> {
    if system.findings.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![String::new(), "system entries that no package owns:".into()];
    lines.extend(system.findings.iter().flat_map(|finding| one(finding, "")));
    lines
}

/// Headings with everything they concern, on one line each.
fn noted(scanned: &Scanned) -> Vec<String> {
    let mut all: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for package in &scanned.packages {
        for (heading, about) in &package.noted {
            all.entry(heading).or_default().push(printable(about));
        }
    }
    let each = all.into_iter();
    let each = each.map(|(heading, about)| format!("  {heading}: {}", about.join("; ")));
    let mut lines: Vec<String> = each.collect();
    lines.extend(named(&scanned.system));
    lines.extend(unlisted(scanned.system.unlisted));
    if !lines.is_empty() {
        let title = "for your information, nothing to do:".into();
        lines.splice(0..0, [String::new(), title]);
    }
    lines
}

/// One line per program worth naming, with everything that runs it.
fn named(system: &System) -> impl Iterator<Item = String> {
    let nobodys = system.named.iter();
    let nobodys = nobodys.map(|(program, by)| run_by(program, "belongs to no package and is", by));
    let foreign = system.foreign.iter();
    let by_entries = "belongs to a foreign package but is, from outside any package,";
    nobodys.chain(foreign.map(move |(program, by)| run_by(program, by_entries, by)))
}

fn run_by(program: &str, what: &str, entries: &BTreeSet<PathBuf>) -> String {
    let entries = entries.iter();
    let by: Vec<String> = entries
        .map(|entry| printable(&entry.display().to_string()))
        .collect();
    format!("  {} {what} run by {}", printable(program), by.join(", "))
}

fn unlisted(count: usize) -> Option<String> {
    (count > 0).then(|| {
        format!(
            "  {count} entries that start programs belong to no package (made by you or your \
             tools), not listed"
        )
    })
}

/// Equal reasons share a line, so a missing tool is said once.
fn unchecked(scanned: &Scanned) -> Vec<String> {
    let mut reasons: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for package in &scanned.packages {
        for reason in &package.unchecked {
            let names = reasons.entry(reason).or_default();
            names.push(printable(&package.name));
        }
    }
    let system = &scanned.system;
    let general = scanned.unchecked.iter().chain(&system.unchecked);
    let general = general.chain(&system.root_only);
    let general = general.map(|reason| format!("  {}", printable(reason)));
    let mut lines: Vec<String> = general.collect();
    let shared = reasons.into_iter();
    lines.extend(
        shared.map(|(reason, names)| format!("  {}: {}", names.join(", "), printable(reason))),
    );
    if !lines.is_empty() {
        lines.splice(0..0, [String::new(), "not checked:".into()]);
    }
    lines
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
