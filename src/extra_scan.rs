//! traur reads the PKGBUILD, `.install` and the files in `source`. Every other
//! recipe file, which the build can still run, goes through more traur scans.
//! We do not work out what the first scan read: a mistake there would hide a
//! file, so all of them are scanned and repeated findings dropped.

use std::env;
use std::path::{Path, PathBuf};

use crate::private_dir::PrivateDir;
use crate::recipe_files::{self, RecipeFiles};
use crate::runner::Runner;
use crate::synthetic::{self, TextFile};
use crate::unread_files::{self, Content};
use crate::verdict::{Finding, Notice, Report, Severity};

/// 8 batches hold at least 80 files; a real recipe has a handful.
const MAX_BATCHES: usize = 8;
/// traur reads this one itself. `.SRCINFO` is not read by it, and a build can
/// run it.
const OWN: &str = "PKGBUILD";
/// How many names a notice spells out.
const NAMED: usize = 3;

/// One traur scan of a directory.
pub type Scan<'a> = dyn Fn(&Path) -> Result<Report, String> + 'a;

#[derive(Default)]
struct Sorted {
    texts: Vec<TextFile>,
    findings: Vec<Finding>,
    media: Vec<String>,
    local: Vec<String>,
}

/// `first` is the report of the scan of `dir` itself.
pub fn extend(
    first: Report,
    dir: &Path,
    runner: &dyn Runner,
    scan: &Scan<'_>,
) -> Result<Report, String> {
    let root = dir
        .canonicalize()
        .map_err(|error| format!("{}: {error}", dir.display()))?;
    let mut sorted = sort(&root, &recipe_files::list(&root, runner)?);
    let mut extra = Vec::new();
    let batches = synthetic::batches(&sorted.texts);
    for batch in batches.iter().take(MAX_BATCHES) {
        extra.extend(scan_batch(batch, scan)?);
    }
    if let Some(beyond) = batches.get(MAX_BATCHES) {
        sorted.findings.push(over_limit(&beyond[0].path));
    }
    Ok(combine(first, extra, sorted))
}

/// Tracked files come first, so that local clutter cannot push them past the
/// limit.
fn sort(root: &Path, files: &RecipeFiles) -> Sorted {
    let all = files.all();
    let mut sorted = Sorted::default();
    let tracked = files.tracked.iter().map(|path| (path, true));
    let untracked = files.untracked.iter().map(|path| (path, false));
    for (path, shipped) in tracked.chain(untracked) {
        place(
            &mut sorted,
            path,
            shipped,
            unread_files::read(root, path, &all),
        );
    }
    sorted
}

/// An untracked file cannot come from an AUR push: it is an earlier download
/// or something made here. Unreadable ones are only mentioned, or every
/// upgrade of a cached package would ask about its old tarball.
fn place(sorted: &mut Sorted, path: &Path, shipped: bool, content: Content) {
    let name = path.display().to_string();
    let own = path == Path::new(OWN);
    match content {
        Content::Text { text } if !own => sorted.add_text(path, text),
        Content::Text { .. } | Content::ReadElsewhere => (),
        Content::Media { strings } => {
            sorted.media.push(name);
            sorted.add_text(path, strings);
        }
        // Only a link leaving the recipe matters for traur's own file.
        Content::Unreadable {
            covered_by_digest: true,
            ..
        } if own => (),
        Content::Unreadable { .. } if !shipped => sorted.local.push(name),
        Content::Unreadable {
            why,
            covered_by_digest,
        } => sorted.findings.push(unread(&name, &why, covered_by_digest)),
    }
}

impl Sorted {
    fn add_text(&mut self, path: &Path, text: String) {
        if !text.is_empty() {
            self.texts.push(TextFile {
                path: path.into(),
                text,
            });
        }
    }
}

fn scan_batch(batch: &[TextFile], scan: &Scan<'_>) -> Result<Vec<Finding>, String> {
    let failed = |error: std::io::Error| format!("cannot prepare the second scan: {error}");
    let private = PrivateDir::create(&env::temp_dir()).map_err(failed)?;
    // The name is part of traur's analysis, so it is a fixed, neutral one.
    let dir = private.path().join("recipe-files");
    std::fs::create_dir(&dir).map_err(failed)?;
    let names = synthetic::write(&dir, batch).map_err(failed)?;
    let report = scan(&dir)?;
    let findings = report.findings.into_iter();
    Ok(findings
        .map(|found| restore(found, &names, batch))
        .collect())
}

/// Puts the recipe's own names back. Install-script findings carry none, so
/// the file holding the matched line is named.
fn restore(mut finding: Finding, names: &[(String, PathBuf)], batch: &[TextFile]) -> Finding {
    let named = rename(&mut finding, names);
    let holder = finding
        .detail
        .as_deref()
        .and_then(|line| batch.iter().find(|file| file.text.contains(line)));
    if let Some(file) = holder.filter(|_| !named) {
        finding.message = format!(
            "{} (in recipe file {})",
            finding.message,
            file.path.display()
        );
    }
    finding
}

/// Says whether the message named one of the copies.
fn rename(finding: &mut Finding, names: &[(String, PathBuf)]) -> bool {
    let mut named = false;
    for (generated, path) in names {
        let real = path.display().to_string();
        named |= finding.message.contains(generated.as_str());
        finding.message = finding.message.replace(generated.as_str(), &real);
        if let Some(detail) = &mut finding.detail {
            *detail = detail.replace(generated.as_str(), &real);
        }
    }
    named
}

/// The rule without traur's prefix for where it was found.
fn rule(finding: &Finding) -> &str {
    let id = finding.id.as_str();
    id.strip_prefix("LS-")
        .or_else(|| id.strip_prefix("IS-"))
        .unwrap_or(id)
}

/// The first scan already showed this rule on this line, at least as severely.
fn repeats(found: &Finding, first: &[Finding]) -> bool {
    found.detail.is_some()
        && first.iter().any(|seen| {
            rule(seen) == rule(found)
                && seen.detail == found.detail
                && seen.severity >= found.severity
        })
}

fn combine(mut report: Report, extra: Vec<Finding>, sorted: Sorted) -> Report {
    let new: Vec<Finding> = extra
        .into_iter()
        .filter(|found| !repeats(found, &report.findings))
        .collect();
    report.findings.extend(new);
    report.findings.extend(sorted.findings);
    let notices = [
        (
            "media files analyzed only for the text in them",
            sorted.media,
        ),
        ("untracked files not analyzed", sorted.local),
    ];
    for (what, names) in notices {
        if !names.is_empty() {
            report.notices.push(mention(what, &names));
        }
    }
    report
}

fn mention(what: &str, names: &[String]) -> Notice {
    let shown = names.iter().take(NAMED).cloned().collect::<Vec<_>>();
    let more = if names.len() > NAMED { ", ..." } else { "" };
    Notice {
        id: "unread",
        message: format!("{} {what}: {}{more}", names.len(), shown.join(", ")),
    }
}

fn unread(name: &str, why: &str, rememberable: bool) -> Finding {
    Finding {
        id: "unread-file".into(),
        severity: Severity::Suspicious,
        message: format!("no scan can read {name}: {why}"),
        detail: None,
        rememberable,
    }
}

fn over_limit(first: &Path) -> Finding {
    Finding {
        id: "unread-limit".into(),
        severity: Severity::Suspicious,
        message: format!(
            "too many recipe files to scan: {} and those after it were not read",
            first.display()
        ),
        detail: None,
        rememberable: true,
    }
}

#[cfg(test)]
#[path = "extra_scan_tests.rs"]
mod tests;
