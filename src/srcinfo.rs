//! .SRCINFO, read as text. The PKGBUILD is never sourced.

use std::fs;
use std::io;
use std::path::Path;

use crate::checks::{CheckError, Recipe, RecipeCheck};
use crate::verdict::{Finding, Report, Severity};

/// Catches a recipe claiming to be another package than the one cloned.
pub struct SrcinfoName;

impl RecipeCheck for SrcinfoName {
    fn name(&self) -> &'static str {
        "package name"
    }

    fn check(&self, recipe: &Recipe<'_>) -> Result<Report, CheckError> {
        // Recipes built from a local directory often ship none.
        let Some(text) = read(recipe.clone_dir).map_err(CheckError)? else {
            return Ok(Report::default());
        };
        Ok(compare(package_base(&text), recipe.package_base))
    }
}

/// No real .SRCINFO comes near this.
const MAX_SIZE: u64 = 1 << 20;

/// The text of `dir/.SRCINFO`, `None` without one.
///
/// ```
/// let found = sos_aur::srcinfo::read(std::path::Path::new("/nonexistent"));
/// assert_eq!(found, Ok(None));
/// ```
pub fn read(dir: &Path) -> Result<Option<String>, String> {
    read_small(dir, ".SRCINFO")
}

/// A recipe file as text. A recipe may ship a link to an endless device, so
/// only a small regular file is opened.
pub(crate) fn read_small(dir: &Path, name: &str) -> Result<Option<String>, String> {
    let path = dir.join(name);
    let failed = |why: String| format!("{}: {why}", path.display());
    let found = match fs::symlink_metadata(&path) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(error.to_string())),
    };
    if !found.is_file() || found.len() > MAX_SIZE {
        return Err(failed(format!(
            "expected a file of at most {MAX_SIZE} bytes"
        )));
    }
    fs::read_to_string(&path)
        .map(Some)
        .map_err(|error| failed(error.to_string()))
}

pub(crate) fn values(srcinfo: &str) -> impl Iterator<Item = (&str, &str)> {
    srcinfo.lines().filter_map(|line| {
        let (key, value) = line.split_once('=')?;
        Some((key.trim(), value.trim()))
    })
}

fn package_base(srcinfo: &str) -> Option<&str> {
    values(srcinfo).find_map(|(key, value)| (key == "pkgbase").then_some(value))
}

/// Every source of every architecture.
pub fn sources(srcinfo: &str) -> impl Iterator<Item = &str> {
    values(srcinfo)
        .filter(|(key, _)| *key == "source" || key.starts_with("source_"))
        .map(|(_, value)| value)
}

/// The signing keys the recipe accepts.
pub fn valid_pgp_keys(srcinfo: &str) -> impl Iterator<Item = &str> {
    values(srcinfo)
        .filter(|(key, _)| *key == "validpgpkeys")
        .map(|(_, value)| value)
}

pub fn package_names(srcinfo: &str) -> impl Iterator<Item = &str> {
    values(srcinfo)
        .filter(|(key, _)| *key == "pkgname")
        .map(|(_, value)| value)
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
        // The answer digest leaves .SRCINFO out.
        exact_only: true,
    };
    Report {
        findings: vec![finding],
        ..Report::default()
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
    fn lists_sources_of_every_architecture_and_package_names() {
        let text = "pkgbase = a\n\tsource = x\n\tsource_x86_64 = y\n\tsourced = z\n\
                    pkgname = a\npkgname = a-doc\n";
        assert_eq!(sources(text).collect::<Vec<_>>(), ["x", "y"]);
        assert_eq!(package_names(text).collect::<Vec<_>>(), ["a", "a-doc"]);
    }

    #[test]
    fn a_link_or_a_huge_file_is_not_read() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let path = dir.path().join(".SRCINFO");
        std::os::unix::fs::symlink("/dev/zero", &path).expect("link");
        assert!(read(dir.path()).is_err());
        fs::remove_file(&path).expect("remove");
        fs::write(&path, vec![b'a'; MAX_SIZE as usize + 1]).expect("write");
        assert!(read(dir.path()).is_err());
    }

    #[test]
    fn an_unreadable_file_is_a_failed_check() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        fs::create_dir(dir.path().join(".SRCINFO")).expect("mkdir");
        assert!(verdict_of(dir.path()).is_err());
    }
}
