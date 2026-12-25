//! Recipe analysis by `traur scan --dir`, which reads the clone paru will
//! build: PKGBUILD, .install, committed sources and git history. It is the same
//! analysis `traur prebuild` runs, with JSON and without the allow list.
//!
//! traur gets an empty configuration directory: a signal or package the user
//! silenced there would otherwise look clean here.

use std::env;
use std::rc::Rc;
use std::time::Duration;

use crate::checks::{CheckError, Recipe, RecipeCheck};
use crate::private_dir::PrivateDir;
use crate::runner::{Call, Runner};
use crate::traur_report;
use crate::verdict::Report;

/// It may fetch its list of compromised packages, with a 10 s limit of its own.
const TIMEOUT: Duration = Duration::from_secs(60);

pub struct Traur {
    runner: Rc<dyn Runner>,
}

impl Traur {
    pub fn new(runner: Rc<dyn Runner>) -> Self {
        Self { runner }
    }

    fn scan(&self, recipe: &Recipe<'_>) -> Result<Report, String> {
        let config = PrivateDir::create(&env::temp_dir())
            .map_err(|error| format!("no empty configuration directory: {error}"))?;
        let dir = recipe.clone_dir.as_os_str();
        let args = ["scan".as_ref(), "--dir".as_ref(), dir, "--json".as_ref()];
        let mut call = Call::new("traur", args, TIMEOUT);
        call.env = vec![("XDG_CONFIG_HOME".into(), Some(config.path().into()))];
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

    fn checked(runner: &Rc<FakeRunner>) -> Result<Verdict, CheckError> {
        let recipe = Recipe {
            clone_dir: Path::new("/clone/pkg"),
            package_base: "pkg",
        };
        Traur::new(runner.clone())
            .check(&recipe)
            .map(|report| report.verdict())
    }

    #[test]
    fn scans_the_clone_with_an_empty_configuration() {
        let runner = Rc::new(FakeRunner::answering(0, CLEAN));
        assert_eq!(checked(&runner), Ok(Verdict::Clean));
        let call = &runner.calls()[0];
        assert_eq!(call.program, "traur");
        assert_eq!(call.args, ["scan", "--dir", "/clone/pkg", "--json"]);
        let (name, value) = &call.env[0];
        let config = value.as_ref().expect("set");
        assert_eq!(name, "XDG_CONFIG_HOME");
        assert!(!Path::new(config).exists(), "removed after the scan");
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
