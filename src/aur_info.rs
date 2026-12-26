//! What the AUR says about a package base: whether it is there, who maintains
//! it, compared with the last admitted install, and how fresh it is.

use std::rc::Rc;

use crate::aur_rpc::{AurPackage, AurRpc};
use crate::checks::{CheckError, Recipe, RecipeCheck};
use crate::package_name;
use crate::srcinfo;
use crate::store::Records;
use crate::verdict::{Finding, Notice, Report, Severity};

const RECENT_SECONDS: u64 = 24 * 60 * 60;

pub struct AurInfo {
    pub rpc: Rc<AurRpc>,
    pub records: Rc<dyn Records>,
    /// Seconds since the epoch.
    pub now: u64,
}

impl RecipeCheck for AurInfo {
    fn name(&self) -> &'static str {
        "AUR information"
    }

    fn check(&self, recipe: &Recipe<'_>) -> Result<Report, CheckError> {
        let base = recipe.package_base;
        if !package_name::is_valid(base) {
            return Err(CheckError(format!("{base:?} is not a package name")));
        }
        // An unreadable .SRCINFO is the package name check's to report.
        let text = srcinfo::read(recipe.clone_dir)
            .ok()
            .flatten()
            .unwrap_or_default();
        let found = self
            .rpc
            .base(base, &names(base, &text))
            .map_err(CheckError)?;
        Ok(self.compare(base, &found))
    }
}

impl AurInfo {
    fn compare(&self, base: &str, found: &[AurPackage]) -> Report {
        let record = self.records.load(base);
        let recorded = record.as_ref().ok().and_then(|r| r.maintainer.clone());
        let mut report = assess(found, recorded.as_deref(), self.now);
        if let Err(why) = record {
            report
                .notices
                .push(notice(format!("nothing remembered counts: {why}")));
        }
        report
    }
}

/// The base and the packages .SRCINFO says it splits into.
fn names<'a>(base: &'a str, text: &'a str) -> Vec<&'a str> {
    let mut names = vec![base];
    for name in srcinfo::package_names(text) {
        if package_name::is_valid(name) && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

fn assess(found: &[AurPackage], recorded: Option<&str>, now: u64) -> Report {
    let Some(first) = found.first() else {
        let missing = "the AUR RPC does not know this package".into();
        return flagged("aur-missing", missing, None);
    };
    let mut report = maintainer(first.maintainer.as_deref(), recorded);
    let newest = found.iter().map(|package| package.last_modified).max();
    let age = now.saturating_sub(newest.unwrap_or_default());
    if age < RECENT_SECONDS {
        let hours = age / 3600;
        report.notices.push(notice(format!(
            "updated in the AUR less than 24 hours ago ({hours} h)"
        )));
    }
    report.maintainer = first.maintainer.clone();
    report
}

fn maintainer(current: Option<&str>, recorded: Option<&str>) -> Report {
    match (current, recorded) {
        (None, recorded) => flagged(
            "orphaned",
            "the package is orphaned: it has no maintainer".into(),
            recorded.map(|old| format!("last approved maintainer: {old}")),
        ),
        (Some(new), Some(old)) if new != old => flagged(
            "maintainer-changed",
            format!("maintainer changed from {old} to {new}"),
            None,
        ),
        (Some(new), None) => Report {
            notices: vec![notice(format!("no maintainer recorded yet; it is {new}"))],
            ..Report::default()
        },
        _ => Report::default(),
    }
}

fn flagged(id: &str, message: String, detail: Option<String>) -> Report {
    let finding = Finding {
        id: id.into(),
        severity: Severity::Suspicious,
        message,
        detail,
        rememberable: true,
        exact_only: false,
    };
    Report {
        findings: vec![finding],
        ..Report::default()
    }
}

fn notice(message: String) -> Notice {
    Notice { id: "aur", message }
}

#[cfg(test)]
#[path = "aur_info_tests.rs"]
mod tests;
