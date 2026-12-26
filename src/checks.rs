//! The interface checks plug into, and how their results are collected.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::origin::repeats;
use crate::verdict::{Finding, Report, Severity};
use crate::vetted::Vetted;

/// A recipe about to be handed to makepkg.
#[derive(Debug, Clone, Copy)]
pub struct Recipe<'a> {
    pub clone_dir: &'a Path,
    pub package_base: &'a str,
}

/// Why a check could not give an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckError(pub String);

impl fmt::Display for CheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for CheckError {}

/// Runs before the first makepkg call. Must read the recipe as text only.
pub trait RecipeCheck {
    fn name(&self) -> &'static str;
    fn check(&self, recipe: &Recipe<'_>) -> Result<Report, CheckError>;
}

/// The archives of one package base, about to be installed.
#[derive(Debug, Clone, Copy)]
pub struct Built<'a> {
    pub package_base: &'a str,
    /// The names `.SRCINFO` declared before any recipe code ran; empty without
    /// one.
    pub declared: &'a [String],
    pub archives: &'a [PathBuf],
    pub vetted: &'a Vetted,
}

/// Runs on built archives, before paru installs them.
pub trait ArchiveCheck {
    fn name(&self) -> &'static str;
    fn check(&self, built: &Built<'_>) -> Result<Report, CheckError>;
}

/// Every check the gate runs.
#[derive(Default)]
pub struct Checks {
    pub recipe: Vec<Box<dyn RecipeCheck>>,
    pub archive: Vec<Box<dyn ArchiveCheck>>,
}

impl Checks {
    pub fn recipe_report(&self, recipe: &Recipe<'_>) -> Report {
        let mut report = collect(
            self.recipe
                .iter()
                .map(|check| (check.name(), check.check(recipe))),
        );
        repeats::drop_repeated(&mut report);
        report
    }

    pub fn archive_report(&self, built: &Built<'_>) -> Report {
        collect(
            self.archive
                .iter()
                .map(|check| (check.name(), check.check(built))),
        )
    }
}

fn collect(results: impl Iterator<Item = (&'static str, Result<Report, CheckError>)>) -> Report {
    let mut report = Report::default();
    for (name, result) in results {
        report.merge(result.unwrap_or_else(|error| failed(name, &error)));
    }
    report
}

/// A check without an answer is never clean.
fn failed(name: &str, error: &CheckError) -> Report {
    let finding = Finding {
        id: "check-failed".into(),
        severity: Severity::Suspicious,
        message: format!("the {name} check failed"),
        detail: Some(error.0.clone()),
        // Saying yes to a missing answer must not silence the next one.
        rememberable: false,
        exact_only: false,
    };
    Report {
        findings: vec![finding],
        ..Report::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::Verdict;

    struct FakeCheck(Result<Report, CheckError>);

    impl RecipeCheck for FakeCheck {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn check(&self, _recipe: &Recipe<'_>) -> Result<Report, CheckError> {
            self.0.clone()
        }
    }

    impl ArchiveCheck for FakeCheck {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn check(&self, _built: &Built<'_>) -> Result<Report, CheckError> {
            self.0.clone()
        }
    }

    fn recipe() -> Recipe<'static> {
        Recipe {
            clone_dir: Path::new("/nowhere"),
            package_base: "base",
        }
    }

    #[test]
    fn a_failing_recipe_check_is_suspicious() {
        let checks = Checks {
            recipe: vec![Box::new(FakeCheck(Err(CheckError("no network".into()))))],
            archive: Vec::new(),
        };
        let report = checks.recipe_report(&recipe());
        assert_eq!(report.verdict(), Verdict::Suspicious);
        assert_eq!(report.findings[0].detail.as_deref(), Some("no network"));
    }

    #[test]
    fn a_failing_archive_check_does_not_hide_the_others() {
        let dangerous = Report {
            findings: vec![Finding {
                id: "bad".into(),
                severity: Severity::Dangerous,
                message: "m".into(),
                detail: None,
                rememberable: true,
                exact_only: false,
            }],
            ..Report::default()
        };
        let checks = Checks {
            recipe: Vec::new(),
            archive: vec![
                Box::new(FakeCheck(Err(CheckError("boom".into())))),
                Box::new(FakeCheck(Ok(dangerous))),
            ],
        };
        let report = checks.archive_report(&Built {
            package_base: "base",
            declared: &[],
            archives: &[],
            vetted: &Vetted::default(),
        });
        assert_eq!(report.verdict(), Verdict::Dangerous);
        assert_eq!(report.findings.len(), 2);
    }

    #[test]
    fn no_checks_is_clean() {
        let report = Checks::default().recipe_report(&recipe());
        assert_eq!(report, Report::default());
    }
}
