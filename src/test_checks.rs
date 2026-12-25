//! Forced verdicts for the container tests. Compiled only with the
//! `test-checks` feature, so a release build has no way to steer the gate.
//!
//! SOSAUR_TEST_RECIPE and SOSAUR_TEST_ARCHIVE hold `base:kind` words, kind
//! being suspicious, dangerous, notice or error. SOSAUR_TEST_EVENTS, if set,
//! receives one line per check run.

use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::checks::{ArchiveCheck, CheckError, Checks, Recipe, RecipeCheck};
use crate::verdict::{Finding, Notice, Report, Severity};

struct Forced;

pub fn add(checks: &mut Checks) {
    checks.recipe.push(Box::new(Forced));
    checks.archive.push(Box::new(Forced));
}

impl RecipeCheck for Forced {
    fn name(&self) -> &'static str {
        "forced"
    }

    fn check(&self, recipe: &Recipe<'_>) -> Result<Report, CheckError> {
        forced("recipe", recipe.package_base)
    }
}

impl ArchiveCheck for Forced {
    fn name(&self) -> &'static str {
        "forced"
    }

    fn check(&self, archives: &[PathBuf]) -> Result<Report, CheckError> {
        let base = archives
            .first()
            .and_then(|path| package_name(path))
            .ok_or_else(|| CheckError(format!("{archives:?}: expected an archive path")))?;
        forced("archive", base)
    }
}

/// `name-version-release-arch.pkg.*`; the directory says nothing when
/// PKGDEST points into a local repository.
fn package_name(path: &Path) -> Option<&str> {
    path.file_name()?.to_str()?.rsplitn(4, '-').nth(3)
}

fn forced(stage: &str, base: &str) -> Result<Report, CheckError> {
    record(stage, base).map_err(|error| CheckError(error.to_string()))?;
    let variable = format!("SOSAUR_TEST_{}", stage.to_ascii_uppercase());
    let spec = env::var(variable).unwrap_or_default();
    report_for(&spec, base)
}

fn record(stage: &str, base: &str) -> std::io::Result<()> {
    let Some(path) = env::var_os("SOSAUR_TEST_EVENTS") else {
        return Ok(());
    };
    let mut file = OpenOptions::new().append(true).create(true).open(path)?;
    writeln!(file, "check {stage} {base}")
}

fn report_for(spec: &str, base: &str) -> Result<Report, CheckError> {
    let kind = spec
        .split_whitespace()
        .filter_map(|word| word.split_once(':'))
        .find_map(|(named, kind)| (named == base).then_some(kind));
    let message = format!("forced for {base}");
    let mut report = Report::default();
    match kind {
        None => (),
        Some("notice") => report.notices.push(Notice {
            id: "forced",
            message,
        }),
        Some("suspicious") => report.findings.push(finding(Severity::Suspicious, message)),
        Some("dangerous") => report.findings.push(finding(Severity::Dangerous, message)),
        Some(other) => return Err(CheckError(format!("forced kind {other}"))),
    }
    Ok(report)
}

fn finding(severity: Severity, message: String) -> Finding {
    Finding {
        id: "forced",
        severity,
        message,
        detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::Verdict;

    #[test]
    fn reads_the_name_from_an_archive_file() {
        let path = Path::new("/repo/my-tool-1.0-1-any.pkg.tar.zst");
        assert_eq!(package_name(path), Some("my-tool"));
        assert_eq!(package_name(Path::new("/repo/odd")), None);
    }

    #[test]
    fn each_base_gets_its_own_verdict() {
        let spec = "a:suspicious b:dangerous c:notice d:error";
        let verdict = |base| report_for(spec, base).map(|report| report.verdict());
        assert_eq!(verdict("a"), Ok(Verdict::Suspicious));
        assert_eq!(verdict("b"), Ok(Verdict::Dangerous));
        assert_eq!(verdict("c"), Ok(Verdict::Clean));
        assert!(verdict("d").is_err());
        assert_eq!(verdict("other"), Ok(Verdict::Clean));
    }
}
