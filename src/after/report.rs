//! The text shown after the run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::advice::{Surroundings, shown};
use super::finding::Finding;
use super::item::{Content, Kind};
use super::pacman;
use super::places::Subject;
use super::snapshot::Snapshot;

/// Changes of one kind shown in full; the rest are counted, with where.
const SHOWN: usize = 10;

pub struct Report<'a> {
    pub surroundings: Surroundings,
    pub findings: &'a [Finding],
    /// Taken by snap-pac before the first install.
    pub snapshots: &'a [pacman::Snapshot],
    /// A transaction was still running.
    pub busy: bool,
    pub after: &'a Snapshot,
}

impl Report<'_> {
    pub fn text(&self) -> String {
        let mut lines = vec![self.headline()];
        lines.extend(self.changes());
        lines.extend(self.notes());
        format!("\n{}", lines.join("\n"))
    }

    fn headline(&self) -> String {
        match self.findings.is_empty() {
            true => "sos-aur: after the install, nothing unexplained changed in the \
                     places it watches."
                .into(),
            false => "sos-aur: after the install, these changed during the run (this does \
                      not say what made each change):"
                .into(),
        }
    }

    fn changes(&self) -> Vec<String> {
        let mut kinds: BTreeMap<Subject, Vec<&Finding>> = BTreeMap::new();
        for finding in self.findings {
            kinds.entry(finding.subject()).or_default().push(finding);
        }
        let mut lines = Vec::new();
        for findings in kinds.values() {
            findings
                .iter()
                .take(SHOWN)
                .for_each(|finding| self.one(finding, &mut lines));
            lines.extend(rest(findings));
        }
        lines
    }

    fn one(&self, finding: &Finding, lines: &mut Vec<String>) {
        let advice = self.surroundings.advise(finding);
        lines.push(format!("  {}", advice.what));
        lines.extend(advice.see.map(|see| format!("    see:  {see}")));
        lines.extend(advice.undo.map(|undo| format!("    undo: {undo}")));
    }

    fn notes(&self) -> Vec<String> {
        let mut notes: Vec<String> = self.snapshots.iter().map(snapshot).collect();
        if self.busy {
            notes.push("pacman is still running: what it does next is not compared.".into());
        }
        let unchecked = self.after.unchecked.iter();
        notes.extend(
            unchecked
                .take(SHOWN)
                .map(|what| format!("Not checked: {what}")),
        );
        notes.extend(self.sealed());
        notes.iter().map(|note| format!("  {note}")).collect()
    }

    /// One line, whatever the system keeps from this user.
    fn sealed(&self) -> Option<String> {
        let sealed: BTreeSet<&PathBuf> = self
            .after
            .items
            .iter()
            .filter(|(_, item)| {
                matches!(item.kind, Kind::Closed(_) | Kind::File(Content::Sealed(_)))
            })
            .map(|(path, _)| path)
            .collect();
        let names: Vec<String> = sealed.iter().map(|path| shown(path)).collect();
        (!names.is_empty()).then(|| {
            format!(
                "Not read without root, only whether they changed: {}.",
                names.join(", ")
            )
        })
    }
}

fn rest(findings: &[&Finding]) -> Option<String> {
    let hidden = findings.get(SHOWN..).filter(|hidden| !hidden.is_empty())?;
    let dirs: BTreeSet<String> = hidden
        .iter()
        .filter_map(|finding| match finding {
            Finding::Entry { change, .. } => change.path.parent().map(shown),
            _ => None,
        })
        .collect();
    let dirs: Vec<String> = dirs.into_iter().take(SHOWN).collect();
    let at = match dirs.is_empty() {
        true => String::new(),
        false => format!(", in {}", dirs.join(", ")),
    };
    Some(format!(
        "  and {} more of this kind{at}: look at them all.",
        hidden.len()
    ))
}

fn snapshot(taken: &pacman::Snapshot) -> String {
    let (config, number) = (&taken.config, taken.number);
    format!(
        "snap-pac took {config} snapshot #{number} before the first install; \
         `sudo snapper -c {config} status {number}..0` lists what changed since."
    )
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
