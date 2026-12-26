//! traur reads the PKGBUILD, `.install` and the files in `source`. Every other
//! recipe file, which the build can still run, goes through more traur scans.
//! We do not work out what the first scan read: a mistake there would hide a
//! file, so all of them are scanned and repeated findings dropped.

use std::env;
use std::path::Path;

use crate::matched_line::is_whole_command;
use crate::private_dir::PrivateDir;
use crate::recipe_files::{self, RecipeFiles};
use crate::runner::Runner;
use crate::shell_file;
use crate::synthetic::{self, TextFile};
use crate::traur_report::{Scanned, Seen};
use crate::unread_files::{self, Content};
use crate::verdict::{Finding, Notice, Report, Severity};

/// A real recipe has a handful; a scan takes some 70 ms.
const MAX_FILES: usize = 128;
/// traur reads this one itself. `.SRCINFO` is not read by it, and a build can
/// run it.
const OWN: &str = "PKGBUILD";
/// How many names a notice spells out.
const NAMED: usize = 3;

/// One traur scan of a directory.
pub type Scan<'a> = dyn Fn(&Path) -> Result<Scanned, String> + 'a;

#[derive(Default)]
struct Sorted {
    texts: Vec<TextFile>,
    findings: Vec<Finding>,
    media: Vec<String>,
    local: Vec<String>,
}

/// `first` is the report of the scan of `dir` itself.
pub fn extend(
    first: Scanned,
    dir: &Path,
    runner: &dyn Runner,
    scan: &Scan<'_>,
) -> Result<Report, String> {
    let root = dir
        .canonicalize()
        .map_err(|error| format!("{}: {error}", dir.display()))?;
    let mut sorted = sort(&root, &recipe_files::list(&root, runner)?);
    let mut extra = Vec::new();
    for file in sorted.texts.iter().take(MAX_FILES) {
        extra.extend(scan_file(file, scan)?);
    }
    if let Some(beyond) = sorted.texts.get(MAX_FILES) {
        sorted.findings.push(over_limit(&beyond.path));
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
    let exact_only = outside_answer(path, shipped);
    match content {
        Content::Text { text } if !own => {
            let shell = shell_file::is_shell(path, text.as_bytes());
            sorted.add_text(TextFile {
                path: path.into(),
                text,
                shell,
                exact_only,
            });
        }
        Content::Text { .. } | Content::ReadElsewhere => (),
        Content::Media { strings } => {
            sorted.media.push(name);
            // No shebang: the file starts as an image.
            sorted.add_text(TextFile {
                path: path.into(),
                text: strings,
                shell: shell_file::is_shell(path, b""),
                exact_only,
            });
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
        } => sorted
            .findings
            .push(mark(unread(&name, &why, covered_by_digest), exact_only)),
    }
}

impl Sorted {
    fn add_text(&mut self, file: TextFile) {
        if !file.text.is_empty() {
            self.texts.push(file);
        }
    }
}

/// What one file's scan says, still under the names of its copies.
pub struct Copies {
    pub findings: Vec<Finding>,
    pub names: Vec<String>,
}

fn scan_file(file: &TextFile, scan: &Scan<'_>) -> Result<Vec<Finding>, String> {
    let Copies { findings, names } = scan_copies(file, scan)?;
    Ok(findings
        .into_iter()
        .map(|found| restore(found, &names, &file.path))
        .map(|found| mark(found, file.exact_only))
        .collect())
}

/// One file per scan, so that each finding belongs to a known file and its
/// rating does not depend on the neighbours. Only a shell file keeps a
/// dangerous one.
pub fn scan_copies(file: &TextFile, scan: &Scan<'_>) -> Result<Copies, String> {
    let failed = |error: std::io::Error| format!("cannot prepare the second scan: {error}");
    let private = PrivateDir::create(&env::temp_dir()).map_err(failed)?;
    // The name is part of traur's analysis, so it is a fixed, neutral one.
    let dir = private.path().join("recipe-files");
    std::fs::create_dir(&dir).map_err(failed)?;
    let names = synthetic::write(&dir, file).map_err(failed)?;
    let findings = scan(&dir)?.report.findings.into_iter();
    Ok(Copies {
        findings: findings.map(|found| cap(found, file.shell)).collect(),
        names,
    })
}

/// What the answer digest leaves out must not be covered by it: `.SRCINFO` and
/// whatever git does not track.
fn outside_answer(path: &Path, shipped: bool) -> bool {
    !shipped || path == Path::new(".SRCINFO")
}

fn mark(mut finding: Finding, exact_only: bool) -> Finding {
    finding.exact_only = exact_only;
    finding
}

fn cap(mut finding: Finding, shell: bool) -> Finding {
    if !shell {
        finding.severity = Severity::Suspicious;
    }
    finding
}

/// Puts the recipe's own name back. Install-script findings carry none.
fn restore(mut finding: Finding, copies: &[String], path: &Path) -> Finding {
    let real = path.display().to_string();
    let mut named = false;
    for copy in copies {
        named |= finding.message.contains(copy.as_str());
        finding.message = finding.message.replace(copy.as_str(), &real);
        if let Some(detail) = &mut finding.detail {
            *detail = detail.replace(copy.as_str(), &real);
        }
    }
    if !named {
        finding.message = format!("{} (in recipe file {real})", finding.message);
    }
    finding
}

/// The first scan matched this rule on this very line, so it judged it with the
/// recipe around it.
fn repeats(found: &Finding, first: &[Seen]) -> bool {
    let Some(line) = found.detail.as_deref() else {
        return false;
    };
    is_whole_command(line)
        && first
            .iter()
            .any(|seen| seen.id == found.id && seen.line == line)
}

fn combine(first: Scanned, extra: Vec<Finding>, sorted: Sorted) -> Report {
    let Scanned { mut report, seen } = first;
    let new: Vec<Finding> = extra
        .into_iter()
        .filter(|found| !repeats(found, &seen))
        .collect();
    report.findings.extend(new);
    report.findings.extend(sorted.findings);
    let notices = [
        ("images, PDFs or keys not fully analyzed", sorted.media),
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
        exact_only: false,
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
        exact_only: false,
    }
}

#[cfg(test)]
#[path = "extra_scan_tests.rs"]
mod tests;
