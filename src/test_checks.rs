//! Forced verdicts for the container tests. Compiled only with the
//! `test-checks` feature, so a release build has no way to steer the gate.
//!
//! SOSAUR_TEST_RECIPE and SOSAUR_TEST_ARCHIVE hold `base:kind` words, kind
//! being suspicious, dangerous, notice or error. SOSAUR_TEST_EVENTS, if set,
//! receives one line per check run. SOSAUR_TEST_FORGE stands in for GitHub's
//! API and SOSAUR_TEST_LIST for the list `scan` reads, on this machine.

use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use crate::checks::{ArchiveCheck, Built, CheckError, Checks, Recipe, RecipeCheck};
use crate::isolation::bwrap::Bind;
use crate::listing::package_name;
use crate::verdict::{Finding, Notice, Report, Severity};

struct Forced;

pub fn forge_api() -> Option<String> {
    env::var("SOSAUR_TEST_FORGE").ok()
}

/// Stands in for the list of compromised packages, on this machine.
pub fn list_url() -> Option<String> {
    env::var("SOSAUR_TEST_LIST").ok()
}

/// Where the recipes of the container tests leave their markers, visible inside
/// the sandbox of a test build.
pub fn markers() -> Option<Bind> {
    let events = PathBuf::from(env::var_os("SOSAUR_TEST_EVENTS")?);
    events.parent().filter(|dir| dir.is_dir()).map(Bind::same)
}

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

    fn check(&self, built: &Built<'_>) -> Result<Report, CheckError> {
        let archives = built.archives;
        let base = archives
            .first()
            .and_then(|path| package_name(path))
            .ok_or_else(|| CheckError(format!("{archives:?}: expected an archive path")))?;
        forced("archive", base)
    }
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
        id: "forced".into(),
        severity,
        message,
        detail: None,
        rememberable: true,
        exact_only: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::Verdict;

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
