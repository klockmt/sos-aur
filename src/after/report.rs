//! The text shown after the run.

use std::collections::{BTreeMap, BTreeSet};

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
        notes.extend(self.unchecked());
        notes.extend(self.sealed());
        notes.iter().map(|note| format!("  {note}")).collect()
    }

    fn unchecked(&self) -> Vec<String> {
        let all = &self.after.unchecked;
        let named = all.iter().take(SHOWN);
        let mut lines: Vec<String> = named.map(|what| format!("Not checked: {what}")).collect();
        let more = all.len().saturating_sub(SHOWN);
        if more > 0 {
            lines.push(format!("Not checked: {more} more like these."));
        }
        lines
    }

    /// One line, whatever the system keeps from this user.
    fn sealed(&self) -> Option<String> {
        let named = |wanted: fn(&Kind) -> bool| {
            let items = self.after.items.iter();
            let names = items.filter(|(_, item)| wanted(&item.kind));
            names.map(|(path, _)| shown(path)).collect::<Vec<_>>()
        };
        let files = named(|kind| matches!(kind, Kind::File(Content::Sealed(_))));
        let dirs = named(|kind| matches!(kind, Kind::Closed(_)));
        let files = (!files.is_empty())
            .then(|| format!("{} (only whether they changed)", files.join(", ")));
        let dirs = (!dirs.is_empty()).then(|| {
            let dirs = dirs.join(", ");
            format!("inside {dirs} (only what is added or removed directly there)")
        });
        let parts: Vec<String> = files.into_iter().chain(dirs).collect();
        (!parts.is_empty()).then(|| format!("Not read without root: {}.", parts.join("; ")))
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
