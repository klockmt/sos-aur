//! Recipe analysis by `traur scan --dir`, which reads the clone paru will
//! build: PKGBUILD, .install, committed sources and git history. It is the same
//! analysis `traur prebuild` runs, with JSON and without the allow list. The
//! files it does not read get further scans (`extra_scan`).
//!
//! traur gets an empty configuration directory: a signal or package the user
//! silenced there would otherwise look clean here.

use std::env;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use crate::checks::{CheckError, Recipe, RecipeCheck};
use crate::extra_scan;
use crate::private_dir::PrivateDir;
use crate::runner::{Call, Runner};
use crate::synthetic::TextFile;
use crate::traur_report::{self, Scanned};
use crate::verdict::{Finding, Report};

/// It may fetch its list of compromised packages, with a 10 s limit of its own.
const TIMEOUT: Duration = Duration::from_secs(60);

pub struct Traur {
    runner: Rc<dyn Runner>,
}

impl Traur {
    pub fn new(runner: Rc<dyn Runner>) -> Self {
        Self { runner }
    }

    /// What traur says about one file on its own, such as a script taken from a
    /// built archive, with `name` wherever traur named a copy of it.
    pub fn text_findings(&self, file: &TextFile, name: &str) -> Result<Vec<Finding>, String> {
        let config = empty_config()?;
        let scan = |dir: &Path| self.scan_dir(dir, config.path());
        let copies = extra_scan::scan_copies(file, &scan)?;
        let renamed = |text: String| {
            let names = copies.names.iter();
            names.fold(text, |text, copy| text.replace(copy, name))
        };
        let findings = copies.findings.into_iter().map(|mut finding| {
            finding.message = renamed(finding.message);
            finding.detail = finding.detail.map(renamed);
            finding
        });
        Ok(findings.collect())
    }

    fn scan(&self, recipe: &Recipe<'_>) -> Result<Report, String> {
        let config = empty_config()?;
        let scan = |dir: &Path| self.scan_dir(dir, config.path());
        let first = scan(recipe.clone_dir)?;
        extra_scan::extend(first, recipe.clone_dir, self.runner.as_ref(), &scan)
    }

    fn scan_dir(&self, dir: &Path, config: &Path) -> Result<Scanned, String> {
        let dir = dir.as_os_str();
        let args = ["scan".as_ref(), "--dir".as_ref(), dir, "--json".as_ref()];
        let mut call = Call::new("traur", args, TIMEOUT);
        call.env = vec![("XDG_CONFIG_HOME".into(), Some(config.into()))];
        let output = self.runner.run(&call)?;
        // 1 is how traur reports both a suspicious package and a failure.
        let report = match output.status {
            0 | 1 => traur_report::parse(&output.stdout),
            other => Err(format!("traur exited with {other}")),
        };
        report.map_err(|why| {
            let said = String::from_utf8_lossy(&output.stderr);
            format!("{why}; traur said: {}", said.trim())
        })
    }
}

fn empty_config() -> Result<PrivateDir, String> {
    PrivateDir::create(&env::temp_dir())
        .map_err(|error| format!("no empty configuration directory: {error}"))
}

impl RecipeCheck for Traur {
    fn name(&self) -> &'static str {
        "traur"
    }

    fn check(&self, recipe: &Recipe<'_>) -> Result<Report, CheckError> {
        self.scan(recipe).map_err(CheckError)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::runner::Output;
    use crate::test_fakes::FakeRunner;
    use crate::verdict::Verdict;

    const CLEAN: &str = r#"{"schema_version":2,"status":"complete","tier":"Ok","signals":[]}"#;

    fn clone_dir() -> PrivateDir {
        PrivateDir::create(&env::temp_dir()).expect("dir")
    }

    fn checked_in(dir: &Path, runner: &Rc<FakeRunner>) -> Result<Verdict, CheckError> {
        let recipe = Recipe {
            clone_dir: dir,
            package_base: "pkg",
        };
        Traur::new(runner.clone())
            .check(&recipe)
            .map(|report| report.verdict())
    }

    fn checked(runner: &Rc<FakeRunner>) -> Result<Verdict, CheckError> {
        checked_in(clone_dir().path(), runner)
    }

    #[test]
    fn scans_the_clone_with_an_empty_configuration() {
        let runner = Rc::new(FakeRunner::answering(0, CLEAN));
        let dir = clone_dir();
        assert_eq!(checked_in(dir.path(), &runner), Ok(Verdict::Clean));
        let call = &runner.calls()[0];
        assert_eq!(call.program, "traur");
        let at = dir.path().as_os_str();
        assert_eq!(
            call.args,
            ["scan".as_ref(), "--dir".as_ref(), at, "--json".as_ref()]
        );
        let (name, value) = &call.env[0];
        let config = value.as_ref().expect("set");
        assert_eq!(name, "XDG_CONFIG_HOME");
        assert!(!Path::new(config).exists(), "removed after the scan");
    }

    #[test]
    fn the_other_files_get_a_second_scan_that_can_fail_the_check() {
        let dir = clone_dir();
        std::fs::write(dir.path().join("helper.sh"), "x").expect("write");
        let ok = Output {
            status: 0,
            stdout: CLEAN.into(),
            stderr: Vec::new(),
        };
        let runner = Rc::new(FakeRunner::replying([Ok(ok.clone()), Ok(ok.clone())]));
        assert_eq!(checked_in(dir.path(), &runner), Ok(Verdict::Clean));
        let scanned = runner.calls()[1].args[2].clone();
        assert!(Path::new(&scanned).ends_with("recipe-files"));
        let failing = Rc::new(FakeRunner::replying([Ok(ok), Err("gone".into())]));
        assert!(checked_in(dir.path(), &failing).is_err());
    }

    #[test]
    fn a_single_file_is_scanned_under_copies() {
        let runner = Rc::new(FakeRunner::answering(0, CLEAN));
        let file = TextFile {
            path: "a.install".into(),
            text: "true\n".into(),
            shell: true,
            exact_only: false,
        };
        let findings = Traur::new(runner.clone()).text_findings(&file, "name");
        assert_eq!(findings, Ok(Vec::new()));
        assert!(Path::new(&runner.calls()[0].args[2]).ends_with("recipe-files"));
    }

    #[test]
    fn a_failure_reports_what_traur_said() {
        let failed = Output {
            status: 1,
            stdout: Vec::new(),
            stderr: b"Error reading x\n".to_vec(),
        };
        let runner = Rc::new(FakeRunner::replying([Ok(failed)]));
        let error = checked(&runner).expect_err("no JSON").0;
        assert!(error.contains("traur said: Error reading x"), "{error}");
    }

    #[test]
    fn a_missing_or_failing_traur_is_an_error() {
        let missing = FakeRunner::replying([Err("traur is not installed".into())]);
        for runner in [missing, FakeRunner::answering(101, CLEAN)] {
            assert!(checked(&Rc::new(runner)).is_err());
        }
    }
}
