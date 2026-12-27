//! Everything about one package, put together.

use std::collections::BTreeMap;

use crate::approval::Memory;
use crate::store::Records;
use crate::verdict::{Finding, Report, Severity};

use super::elsewhere;
use super::foreign::Installed;
use super::listed::{self, List, Listed};
use super::local::{Checker, Local};
use super::old_download::Said;
use super::recipe::{Examined, Recipes};
use super::report::Package;
use super::sort::sort;

/// What the packages of a scan are checked against.
pub struct One<'a> {
    pub checker: Checker<'a>,
    pub recipes: Recipes<'a>,
    /// `None` when it could not be read; the scan says so.
    pub list: Option<&'a List>,
    /// Why, when it cannot be read.
    pub log: Result<String, String>,
    /// The base of each package the AUR has, or why it could not be asked.
    pub aur: &'a Result<BTreeMap<String, String>, String>,
    pub records: &'a dyn Records,
    /// By base, with the package it was first asked for.
    pub examined: BTreeMap<String, (Result<Examined, String>, String)>,
}

impl One<'_> {
    pub fn package(&mut self, installed: &Installed) -> Package {
        let mut package = Package {
            name: installed.name.clone(),
            version: installed.version.clone(),
            ..Package::default()
        };
        self.on_the_list(installed, &mut package);
        let local = self.checker.check(installed);
        let report = self.recipe(installed, local, &mut package);
        sort(report.findings, &mut package);
        package
    }

    fn on_the_list(&self, installed: &Installed, package: &mut Package) {
        let log = self.log.as_deref().unwrap_or_default();
        match self.list.map(|list| list.judge(installed, log)) {
            Some(Listed::During(why)) => package.findings.push(compromised(installed, &why)),
            Some(Listed::Named) => self.named_only(installed, package),
            Some(Listed::No) | None => {}
        }
    }

    /// Listed, with nothing showing that it went in during the attack. The log
    /// may be cut short, so this tells what is on record and no more.
    fn named_only(&self, installed: &Installed, package: &mut Package) {
        match &self.log {
            Err(why) if !listed::last_before_the_attack(installed) => {
                let why = format!(
                    "it is on the June 2026 list of compromised packages, and whether it was \
                     installed during the attack cannot be told without {why}"
                );
                package.unchecked.insert(why);
            }
            _ => {
                let heading = "on the June 2026 list of compromised packages, with no install \
                               on record during the attack";
                let about = installed.name.clone();
                package.noted.insert((heading.into(), about));
            }
        }
    }

    /// What the files showed joined with what the recipe shows, without what
    /// the user accepted before.
    fn recipe(&mut self, installed: &Installed, local: Local, package: &mut Package) -> Report {
        package.noted.extend(local.noted);
        package.unchecked.extend(local.unchecked);
        let mut report = local.report;
        let base = match self.base(installed, package) {
            Some(base) => base,
            None => return report,
        };
        let (examined, first) = self.examined(&base, installed);
        let examined = match examined {
            Ok(examined) => examined,
            Err(why) => {
                package.unchecked.insert(format!("its recipe: {why}"));
                return report;
            }
        };
        newer(installed, &examined, package);
        report.merge(of_recipe(installed, &first, &examined));
        said(&examined.old, package);
        self.accepted(&base, &examined, report, package)
    }

    fn base(&self, installed: &Installed, package: &mut Package) -> Option<String> {
        match self.aur {
            Err(why) => {
                let why = format!("the AUR could not be asked, so no recipe was checked: {why}");
                package.unchecked.insert(why);
                None
            }
            Ok(found) => {
                let base = found.get(&installed.name).cloned();
                if base.is_none() {
                    absent(installed, package);
                }
                base
            }
        }
    }

    /// Asked once for a base, whatever the number of packages it splits into.
    fn examined(
        &mut self,
        base: &str,
        installed: &Installed,
    ) -> (Result<Examined, String>, String) {
        let recipes = &self.recipes;
        let found = self.examined.entry(base.into()).or_insert_with(|| {
            let found = recipes.examine(base, &installed.version);
            (found, installed.name.clone())
        });
        found.clone()
    }

    /// An answer the gate was given holds here too, for this recipe.
    fn accepted(
        &self,
        base: &str,
        examined: &Examined,
        report: Report,
        package: &mut Package,
    ) -> Report {
        let Some(digests) = &examined.digests else {
            return report;
        };
        let memory = Memory {
            records: self.records,
            base,
            digests,
        };
        let (report, accepted) = memory.uncovered(report);
        if accepted > 0 {
            let heading = "findings you accepted earlier, not counted";
            let about = format!("{} ({accepted})", package.name);
            package.noted.insert((heading.into(), about));
        }
        report
    }
}

fn compromised(installed: &Installed, why: &str) -> Finding {
    Finding {
        id: "compromised".into(),
        severity: Severity::Dangerous,
        message: format!(
            "{}: its name is on the list of packages compromised in June 2026, and {why}",
            installed.name
        ),
        detail: None,
        rememberable: true,
        exact_only: false,
    }
}

fn newer(installed: &Installed, examined: &Examined, package: &mut Package) {
    let version = examined.version.as_deref();
    if let Some(now) = version.filter(|now| *now != installed.version) {
        let heading = "recipes that moved on since the install (the recipe checks are about the \
                       newer one)";
        let about = format!("{} ({} -> {now})", installed.name, installed.version);
        package.noted.insert((heading.into(), about));
    }
}

fn absent(installed: &Installed, package: &mut Package) {
    let why = "not in the AUR, so there is no recipe to check";
    package.unchecked.insert(why.into());
    let about = elsewhere::describe(installed);
    package.noted.insert(("not in the AUR".into(), about));
}

/// The recipe's findings for the package it was first asked for.
fn of_recipe(installed: &Installed, first: &str, examined: &Examined) -> Report {
    match first == installed.name {
        true => examined.report.clone(),
        false => shared(&installed.name, first, &examined.report),
    }
}

/// One line instead of the same findings again; what could not be looked at
/// counts for this package too.
fn shared(name: &str, first: &str, recipe: &Report) -> Report {
    let (looked, mut rest): (Vec<Finding>, Vec<Finding>) = recipe
        .findings
        .iter()
        .cloned()
        .partition(|f| f.rememberable);
    if let Some(worst) = looked.iter().map(|f| f.severity).max() {
        rest.push(Finding {
            id: "same-recipe".into(),
            severity: worst,
            message: format!("{name}: has the recipe of {first}, see there"),
            detail: None,
            rememberable: true,
            exact_only: false,
        });
    }
    Report {
        findings: rest,
        ..Report::default()
    }
}

fn said(old: &[Said], package: &mut Package) {
    for one in old {
        match one {
            Said::Differs(what) => package.findings.push(Finding {
                id: "old-hash-differs".into(),
                severity: Severity::Suspicious,
                message: format!("{}: {what}", package.name),
                detail: None,
                rememberable: true,
                exact_only: false,
            }),
            Said::Noted(what) => {
                let heading = "downloads of installed versions";
                package
                    .noted
                    .insert((heading.into(), format!("{}: {what}", package.name)));
            }
            Said::Unchecked(why) => drop(package.unchecked.insert(why.clone())),
        }
    }
}
