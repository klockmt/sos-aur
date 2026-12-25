//! .SRCINFO, read as text. The PKGBUILD is never sourced.

use std::fs;
use std::io;

use crate::checks::{CheckError, Recipe, RecipeCheck};
use crate::verdict::{Finding, Report, Severity};

/// Catches a recipe claiming to be another package than the one cloned.
pub struct SrcinfoName;

impl RecipeCheck for SrcinfoName {
    fn name(&self) -> &'static str {
        "package name"
    }

    fn check(&self, recipe: &Recipe<'_>) -> Result<Report, CheckError> {
        let path = recipe.clone_dir.join(".SRCINFO");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            // Recipes built from a local directory often ship none.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Report::default()),
            Err(error) => return Err(CheckError(format!("{}: {error}", path.display()))),
        };
        Ok(compare(package_base(&text), recipe.package_base))
    }
}

fn package_base(srcinfo: &str) -> Option<&str> {
    srcinfo.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "pkgbase").then(|| value.trim())
    })
}

fn compare(declared: Option<&str>, cloned: &str) -> Report {
    if declared == Some(cloned) {
        return Report::default();
    }
    let finding = Finding {
        id: "pkgbase-mismatch".into(),
        severity: Severity::Suspicious,
        message: format!(".SRCINFO does not name the package base {cloned}"),
        detail: declared.map(|name| format!("it declares {name}")),
        rememberable: true,
    };
    Report {
        findings: vec![finding],
        notices: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::private_dir::PrivateDir;
    use crate::verdict::Verdict;

    fn verdict_of(dir: &Path) -> Result<Verdict, CheckError> {
        let recipe = Recipe {
            clone_dir: dir,
            package_base: "good",
        };
        SrcinfoName.check(&recipe).map(|report| report.verdict())
    }

    #[test]
    fn accepts_the_matching_name_and_a_missing_file() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        assert_eq!(verdict_of(dir.path()), Ok(Verdict::Clean));
        let text = "pkgbase = good\n\tpkgver = 1\n\npkgname = other\n";
        fs::write(dir.path().join(".SRCINFO"), text).expect("write");
        assert_eq!(verdict_of(dir.path()), Ok(Verdict::Clean));
    }

    #[test]
    fn another_or_no_name_is_suspicious() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        for text in ["pkgbase = firefox\n", "pkgname = good\n"] {
            fs::write(dir.path().join(".SRCINFO"), text).expect("write");
            assert_eq!(verdict_of(dir.path()), Ok(Verdict::Suspicious), "{text}");
        }
    }

    #[test]
    fn an_unreadable_file_is_a_failed_check() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        fs::create_dir(dir.path().join(".SRCINFO")).expect("mkdir");
        assert!(verdict_of(dir.path()).is_err());
    }
}
