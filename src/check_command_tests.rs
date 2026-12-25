use std::cell::RefCell;
use std::fs;
use std::rc::Rc;

use super::*;
use crate::aur_rpc::AurRpc;
use crate::checks::{CheckError, RecipeCheck};
use crate::runner::{Call, Output, Runner};
use crate::test_fakes::{FakeRecords, report, rpc_reply};
use crate::verdict::Severity;

/// An AUR with one split package: curl answers for `part`, git clones `base`.
struct FakeAur {
    pkgbuild: bool,
    cloned: RefCell<Vec<String>>,
}

impl Runner for FakeAur {
    fn run(&self, call: &Call) -> Result<Output, String> {
        let last = call.args.last().expect("args").to_string_lossy();
        let mut output = Output::default();
        if call.program == "curl" {
            output.stdout = rpc_reply("part", "base", Some("m"), 1).into_bytes();
            return Ok(output);
        }
        let url = &call.args[call.args.len() - 2];
        self.cloned.borrow_mut().push(url.to_string_lossy().into());
        fs::create_dir(&*last).expect("clone");
        if self.pkgbuild {
            fs::write(format!("{last}/PKGBUILD"), "x").expect("write");
        }
        Ok(output)
    }
}

struct Forced(Option<Severity>);

impl RecipeCheck for Forced {
    fn name(&self) -> &'static str {
        "forced"
    }

    fn check(&self, recipe: &Recipe<'_>) -> Result<Report, CheckError> {
        assert!(recipe.clone_dir.join("PKGBUILD").exists());
        Ok(self
            .0
            .map_or_else(Report::default, |severity| report(severity, "odd\x1b")))
    }
}

struct Run {
    aur: Rc<FakeAur>,
    records: Rc<FakeRecords>,
}

impl Run {
    fn new(pkgbuild: bool) -> Self {
        Self {
            aur: Rc::new(FakeAur {
                pkgbuild,
                cloned: RefCell::default(),
            }),
            records: Rc::new(FakeRecords::default()),
        }
    }

    fn check(&self, name: &str, severity: Option<Severity>) -> Result<Checked, String> {
        let outside = Outside {
            runner: self.aur.clone(),
            rpc: Rc::new(AurRpc::new(self.aur.clone(), "https://aur/rpc".into())),
            records: self.records.clone(),
        };
        let checks = Checks {
            recipe: vec![Box::new(Forced(severity))],
            archive: Vec::new(),
        };
        check(name, "https://aur", &outside, &checks)
    }
}

#[test]
fn clones_the_base_of_a_split_package_and_records_only_a_block() {
    for (severity, verdict) in [
        (None, Verdict::Clean),
        (Some(Severity::Suspicious), Verdict::Suspicious),
        (Some(Severity::Dangerous), Verdict::Dangerous),
    ] {
        let run = Run::new(true);
        let checked = run.check("part", severity).expect("check");
        assert_eq!(checked.verdict, verdict);
        assert_eq!(*run.aur.cloned.borrow(), ["https://aur/base.git"]);
        let block = run.records.stored("base").and_then(|record| record.blocked);
        assert_eq!(block.is_some(), verdict == Verdict::Dangerous);
        let shown = checked.lines.join("\n");
        assert!(!shown.contains('\x1b'), "{shown}");
        assert_eq!(shown.contains("sos-aur allow base"), block.is_some());
    }
}

#[test]
fn hostile_names_reach_no_program_and_unknown_ones_are_not_cloned() {
    let run = Run::new(true);
    for name in ["--upload-pack=id", "../x", "a/b", ""] {
        assert!(run.check(name, None).is_err(), "{name}");
    }
    assert!(run.check("other", None).is_err(), "not what the RPC names");
    assert!(run.aur.cloned.borrow().is_empty());
}

#[test]
fn a_recipe_without_a_pkgbuild_is_an_error() {
    let error = Run::new(false).check("part", None).expect_err("empty");
    assert!(error.contains("no PKGBUILD"), "{error}");
}
