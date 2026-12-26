//! Where a recipe's prebuilt programs come from, and what about that was
//! confirmed. It says nothing about recipes that compile their sources.

pub mod arch;
pub mod download;
mod finding;
pub mod github;
pub mod history;
pub mod identity;
pub mod published;
pub mod repeats;
pub mod shared;
pub mod url;

use std::collections::{BTreeMap, BTreeSet};
use std::env::consts::ARCH;
use std::rc::Rc;

use crate::aur_rpc::AurRpc;
use crate::checks::{CheckError, Recipe, RecipeCheck};
use crate::pkgbuild::{self, Declared, Failure};
use crate::runner::Runner;
use crate::srcinfo;
use crate::store::Records;
use crate::verdict::{Finding, Notice, Report, Severity};

use download::{Download, Kind, downloads, judged, places};
use finding::{note, suspicious};
use github::Releases;
use identity::Identity;
use published::{Comparison, compare};
use shared::{Author, author};
use url::{Flaw, Place};

const DAY: u64 = 24 * 60 * 60;
/// A package younger than this is one nobody has had time to report.
const NEW_PACKAGE: u64 = 30 * DAY;
/// An origin that came later than this was already there for others to see.
/// Recipes move their downloads now and then, so older moves are not asked.
const NEW_ORIGIN: u64 = 90 * DAY;
/// Checksums that nobody can meet with another file.
const STRONG: [&str; 5] = ["sha224", "sha256", "sha384", "sha512", "b2"];

pub struct Origin {
    pub runner: Rc<dyn Runner>,
    pub rpc: Rc<AurRpc>,
    pub records: Rc<dyn Records>,
    pub releases: Releases,
    /// Seconds since the epoch.
    pub now: u64,
}

/// What the recipe would fetch, and how far that can be told.
struct Reading {
    declared: Declared,
    /// Why the PKGBUILD does not say; `declared` is then what `.SRCINFO` shows.
    unreadable: Option<String>,
    /// What `.SRCINFO` shows, if there is one.
    shown: Option<Declared>,
}

impl RecipeCheck for Origin {
    fn name(&self) -> &'static str {
        "download origin"
    }

    fn check(&self, recipe: &Recipe<'_>) -> Result<Report, CheckError> {
        let reading = self.read(recipe).map_err(CheckError)?;
        let base = recipe.package_base;
        let prebuilt = |declared| download::is_prebuilt(base, declared);
        if !prebuilt(&reading.declared) && !reading.shown.as_ref().is_some_and(prebuilt) {
            return Ok(Report::default());
        }
        let fetched = judged(&reading.declared.sources);
        let identity = self
            .identity(recipe, &reading.declared, &fetched)
            .map_err(CheckError)?;
        Ok(self.report(&reading, &identity, &fetched))
    }
}

impl Origin {
    fn read(&self, recipe: &Recipe<'_>) -> Result<Reading, String> {
        // One that cannot be read is the package name check's to report.
        let text = srcinfo::read(recipe.clone_dir).ok().flatten();
        let shown = text.map(|text| pkgbuild::from_srcinfo(&text, ARCH));
        let (declared, unreadable) =
            match pkgbuild::read(recipe.clone_dir, self.runner.as_ref(), ARCH) {
                Ok(declared) => (declared, None),
                Err(Failure::Unreadable(why)) => (shown.clone().unwrap_or_default(), Some(why)),
                Err(Failure::Failed(why)) => return Err(why),
            };
        Ok(Reading {
            declared,
            unreadable,
            shown,
        })
    }

    fn identity(
        &self,
        recipe: &Recipe<'_>,
        declared: &Declared,
        fetched: &[Download],
    ) -> Result<Identity, String> {
        // A record that cannot be read accepts nothing.
        let record = self.records.load(recipe.package_base).unwrap_or_default();
        let home = declared.url.as_deref().and_then(url::parse);
        let mut identity = Identity {
            programs: places(fetched),
            keys: declared.keys.iter().cloned().collect(),
            accepted: record.origins.into_iter().collect(),
            home: home.map(|home| home.place()),
            ..Identity::default()
        };
        if identity.accepted.is_empty() && !identity.programs.is_empty() {
            self.look_for_evidence(recipe, &mut identity)?;
        }
        Ok(identity)
    }

    fn look_for_evidence(
        &self,
        recipe: &Recipe<'_>,
        identity: &mut Identity,
    ) -> Result<(), String> {
        let (runner, base) = (self.runner.as_ref(), recipe.package_base);
        identity.arch = arch::lookup(runner, base)?;
        let versions = history::past(runner, recipe.clone_dir, ARCH)?;
        let since = self.now.saturating_sub(NEW_ORIGIN);
        let added = |place: &&Place| history::added_since(&versions, place, since);
        identity.added = identity.programs.iter().filter(added).cloned().collect();
        // Without an answer the AUR information check has already failed.
        let found = self.rpc.base(base, &[base]).unwrap_or_default();
        let first = found.iter().map(|package| package.first_submitted).min();
        identity.recent = first.is_some_and(|at| self.now.saturating_sub(at) < NEW_PACKAGE);
        Ok(())
    }

    fn report(&self, reading: &Reading, identity: &Identity, fetched: &[Download]) -> Report {
        let mut report = Report {
            findings: flaws(fetched),
            origins: identity.origins(),
            ..Report::default()
        };
        match &reading.unreadable {
            // Nothing is said about files that may not be the ones fetched.
            Some(why) => report.findings.push(unreadable(why, identity)),
            None => self.about_files(reading, identity, fetched, &mut report),
        }
        report.findings.extend(identity.doubts());
        report
    }

    fn about_files(
        &self,
        reading: &Reading,
        identity: &Identity,
        fetched: &[Download],
        report: &mut Report,
    ) {
        let shown = reading.shown.as_ref();
        report
            .findings
            .extend(shown.and_then(|shown| unshown(shown, fetched)));
        if identity.doubts().is_empty() {
            report.notices.extend(origin_note(identity));
        }
        self.hashes(fetched, report);
        report.notices.extend(commits(fetched));
        report.notices.extend(data_elsewhere(fetched));
        report.notices.extend(signatures(fetched, identity));
    }

    fn hashes(&self, fetched: &[Download], report: &mut Report) {
        // Files that fare alike share one note.
        let mut notes: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        let programs = fetched
            .iter()
            .filter(|d| d.kind == Kind::Program && !d.url.vcs);
        for program in programs {
            if let Some(line) = self.compared(program, report) {
                notes.entry(line).or_default().push(program.file.as_str());
            }
        }
        let lines = notes.into_iter();
        let shared = lines.map(|(line, files)| note(format!("{}: {line}", files.join(", "))));
        report.notices.extend(shared);
        report.findings.dedup();
    }

    /// What one file's comparison adds to the report, and the note it shares.
    fn compared(&self, program: &Download, report: &mut Report) -> Option<String> {
        match compare(program, &self.releases) {
            Comparison::Same { repo, late } => {
                let file = program.file.as_str();
                report.notices.extend(late.then(|| replaced(file, &repo)));
                Some(same_as(&repo))
            }
            Comparison::Nothing(why) => Some(format!("not compared with a published hash: {why}")),
            problem => {
                let found = hash_finding(&program.file, problem);
                report.findings.extend(found);
                None
            }
        }
    }
}

fn origin_note(identity: &Identity) -> Option<Notice> {
    (!identity.programs.is_empty()).then(|| {
        let from = joined(&identity.programs);
        note(format!(
            "prebuilt download from {from}: {}",
            identity.basis()
        ))
    })
}

fn same_as(repo: &str) -> String {
    format!(
        "same SHA-256 as github.com/{repo} publishes: the published file, \
         which does not make it safe"
    )
}

fn joined(places: &BTreeSet<Place>) -> String {
    let shown: Vec<String> = places.iter().map(ToString::to_string).collect();
    shown.join(", ")
}

fn unreadable(why: &str, identity: &Identity) -> Finding {
    let message = format!("cannot tell from the PKGBUILD what it downloads: {why}");
    let shown = joined(&identity.programs);
    let detail = (!shown.is_empty()).then(|| format!(".SRCINFO shows {shown}"));
    suspicious("origin-unreadable", message, detail)
}

/// makepkg follows the PKGBUILD; the AUR page shows `.SRCINFO`.
fn unshown(shown: &Declared, fetched: &[Download]) -> Option<Finding> {
    let all =
        |list: &[Download]| -> BTreeSet<Place> { list.iter().map(|d| d.url.place()).collect() };
    let listed = all(&downloads(&shown.sources));
    let missing: BTreeSet<Place> = all(fetched).difference(&listed).cloned().collect();
    (!missing.is_empty()).then(|| {
        let message = format!(
            "the PKGBUILD downloads from {}, which .SRCINFO does not show",
            joined(&missing)
        );
        let detail = format!(".SRCINFO shows {}", joined(&listed));
        suspicious("origin-srcinfo", message, Some(detail))
    })
}

fn flaws(fetched: &[Download]) -> Vec<Finding> {
    let found: BTreeSet<(Flaw, Place)> = fetched
        .iter()
        .flat_map(|download| {
            let pinned = download.sums.iter().any(|(alg, _)| STRONG.contains(alg));
            let flaws = download.url.flaws().into_iter();
            // A strong checksum protects what an unencrypted line cannot.
            flaws
                .filter(move |flaw| *flaw != Flaw::Unencrypted || !pinned)
                .map(|flaw| (flaw, download.url.place()))
        })
        .collect();
    found
        .into_iter()
        .map(|(flaw, place)| flawed(flaw, &place))
        .collect()
}

/// Finding id and what is said, in the order of `Flaw`.
const FLAWS: [(&str, &str); 8] = [
    (
        "origin-unencrypted",
        "comes unencrypted and no strong checksum pins it",
    ),
    ("origin-address", "comes from a bare IP address"),
    ("origin-shortener", "goes through a link shortener"),
    ("origin-anyone", "comes from a host where anyone can upload"),
    (
        "origin-upload",
        "is an attachment or a pull request, which anyone can add to that project",
    ),
    (
        "origin-temporary",
        "comes from a temporary or anonymous address",
    ),
    (
        "origin-punycode",
        "comes from a host written in look-alike characters",
    ),
    (
        "origin-odd",
        "has a URL written so that it can fetch something else",
    ),
];

fn flawed(flaw: Flaw, place: &Place) -> Finding {
    let (id, what) = FLAWS[flaw as usize];
    suspicious(id, format!("a download {what}: {place}"), None)
}

fn hash_finding(file: &str, problem: Comparison) -> Option<Finding> {
    match problem {
        Comparison::Differs {
            repo,
            tag,
            recipe,
            published,
        } => {
            let detail = format!("release {tag}: recipe {recipe}, published {published}");
            Some(differs(file, &repo, detail))
        }
        Comparison::Absent { repo, tag } => {
            let message = format!("github.com/{repo} publishes no {file} in release {tag}");
            Some(suspicious("hash-absent", message, None))
        }
        Comparison::Unchecked(why) => Some(unchecked(&why)),
        Comparison::Same { .. } | Comparison::Nothing(_) => None,
    }
}

fn differs(file: &str, repo: &str, detail: String) -> Finding {
    let message = format!(
        "{file} is not the file github.com/{repo} publishes: the recipe expects another SHA-256"
    );
    Finding {
        severity: Severity::Dangerous,
        ..suspicious("hash-differs", message, Some(detail))
    }
}

/// Saying yes to a missing answer must not silence the next one.
fn unchecked(why: &str) -> Finding {
    let message = format!("the published hash could not be checked: {why}");
    Finding {
        rememberable: false,
        ..suspicious("hash-unchecked", message, None)
    }
}

fn replaced(file: &str, repo: &str) -> Notice {
    note(format!(
        "{file} was added to the release of github.com/{repo} more than 7 days after it \
         was published"
    ))
}

/// A file called data can be anything, so a place that only those come from is
/// named too.
fn data_elsewhere(fetched: &[Download]) -> Vec<Notice> {
    let programs = places(fetched);
    let mut elsewhere: BTreeMap<Place, Vec<&str>> = BTreeMap::new();
    let data = |d: &&Download| d.kind == Kind::Data && !programs.contains(&d.url.place());
    for download in fetched.iter().filter(data) {
        let files = elsewhere.entry(download.url.place()).or_default();
        files.push(download.file.as_str());
    }
    let said = elsewhere.into_iter().map(|(place, files)| {
        note(format!(
            "also downloads data by name, from {place}, which no program \
             comes from: {}",
            files.join(", ")
        ))
    });
    said.collect()
}

/// A forge serves a fork's commits under the address of the project.
fn commits(fetched: &[Download]) -> Vec<Notice> {
    let mut named: BTreeMap<Place, Vec<&str>> = BTreeMap::new();
    let forks = |d: &&Download| d.kind == Kind::Program && author(&d.url) == Author::MaybeFork;
    for download in fetched.iter().filter(forks) {
        let files = named.entry(download.url.place()).or_default();
        files.push(download.file.as_str());
    }
    let said = named.into_iter().map(|(place, files)| {
        note(format!(
            "{}: named by a commit, which may come from anybody's fork of {place} or from a \
             pull request nobody merged; the address does not show whose",
            files.join(", ")
        ))
    });
    said.collect()
}

/// makepkg verifies these itself, against keys the recipe chose.
fn signatures(fetched: &[Download], identity: &Identity) -> Option<Notice> {
    let signed: Vec<&str> = fetched
        .iter()
        .filter(|program| program.kind == Kind::Program)
        .map(|program| program.file.as_str())
        .filter(|file| {
            fetched.iter().any(|other| {
                other.kind == Kind::Signature
                    && other
                        .file
                        .strip_prefix(file)
                        .is_some_and(|end| end.starts_with('.'))
            })
        })
        .collect();
    (!signed.is_empty() && !identity.keys.is_empty()).then(|| {
        note(format!(
            "{}: makepkg checks its signature against a key the recipe chose",
            signed.join(", ")
        ))
    })
}

#[cfg(test)]
mod tests;
