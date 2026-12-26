//! The download of an installed version that the recipe has moved on from: the
//! checksum in that version's `.SRCINFO`, found in the recipe's history,
//! against what GitHub publishes for the file.

use std::env::consts::ARCH;
use std::path::Path;

use crate::origin::download::{self, Download, Kind};
use crate::origin::github::Releases;
use crate::origin::history;
use crate::origin::published::{Comparison, compare};
use crate::pkgbuild::{self, Declared};
use crate::runner::Runner;

use super::recipe::version_of;

/// One thing to say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// Worth a look.
    Differs(String),
    Noted(String),
    Unchecked(String),
}

pub fn check(
    runner: &dyn Runner,
    releases: &Releases,
    clone_dir: &Path,
    base: &str,
    version: &str,
) -> Vec<Said> {
    match declared(runner, clone_dir, version) {
        Ok(Some(declared)) => compared(releases, base, version, &declared),
        Ok(None) => vec![Said::Unchecked(format!(
            "the recipe of version {version} is not in the AUR history, so its download cannot \
             be checked"
        ))],
        Err(why) => vec![Said::Unchecked(why)],
    }
}

/// What the newest recipe of `version` declares, if it is a prebuilt one.
fn declared(
    runner: &dyn Runner,
    clone_dir: &Path,
    version: &str,
) -> Result<Option<Declared>, String> {
    let texts = history::texts(runner, clone_dir)?;
    let found = texts
        .iter()
        .find(|text| version_of(text).as_deref() == Some(version));
    Ok(found.map(|text| pkgbuild::from_srcinfo(text, ARCH)))
}

fn compared(releases: &Releases, base: &str, version: &str, declared: &Declared) -> Vec<Said> {
    if !download::is_prebuilt(base, declared) {
        return Vec::new();
    }
    let fetched = download::judged(&declared.sources);
    let programs = fetched
        .iter()
        .filter(|one| one.kind == Kind::Program && !one.url.vcs);
    programs
        .map(|program| one(releases, version, program))
        .collect()
}

fn one(releases: &Releases, version: &str, program: &Download) -> Said {
    let file = &program.file;
    match compare(program, releases) {
        Comparison::Same { repo, .. } => Said::Noted(format!(
            "{file} of {version} matches what github.com/{repo} publishes now"
        )),
        Comparison::Differs { repo, .. } => Said::Differs(format!(
            "the recipe of the installed version {version} expected another {file} than \
             github.com/{repo} publishes now: the file was replaced since, or was not the \
             published one"
        )),
        Comparison::Absent { repo, tag } => Said::Noted(format!(
            "github.com/{repo} no longer publishes {file} in release {tag}"
        )),
        Comparison::Nothing(why) => Said::Noted(format!(
            "{file} of {version} has no published hash to compare: {why}"
        )),
        Comparison::Unchecked(why) => {
            Said::Unchecked(format!("the published hash could not be checked: {why}"))
        }
    }
}

#[cfg(test)]
#[path = "old_download_tests.rs"]
mod tests;
