//! What gate decisions leave in the store, and what that lets through. Every
//! acceptance holds for one recipe digest and names each finding by id,
//! message and detail.

use crate::record::{Approval, Record};
use crate::store::Records;
use crate::verdict::{Finding, Report, Severity};

/// What is remembered for one package base and one recipe.
pub struct Memory<'a> {
    pub records: &'a dyn Records,
    pub base: &'a str,
    pub digest: &'a str,
}

impl Memory<'_> {
    /// The report without what was accepted before, and how much that was.
    pub fn uncovered(&self, mut report: Report) -> (Report, usize) {
        // An unreadable record approves nothing.
        let record = self.records.load(self.base).unwrap_or_default();
        let total = report.findings.len();
        report
            .findings
            .retain(|finding| !self.covers(&record, finding));
        let accepted = total - report.findings.len();
        (report, accepted)
    }

    fn covers(&self, record: &Record, finding: &Finding) -> bool {
        let holds = |approval: &Option<Approval>| {
            approval.as_ref().is_some_and(|approval| {
                approval.digest == self.digest
                    && approval.findings.iter().any(|past| same(past, finding))
            })
        };
        // A yes to a question never covers something dangerous.
        let answered = finding.severity == Severity::Suspicious && holds(&record.answered);
        finding.rememberable && (answered || holds(&record.allowed))
    }

    /// Keeps a yes. Dangerous findings are never accepted from an answer.
    pub fn answered(&self, report: &Report) -> Result<(), String> {
        let mut record = self.records.load(self.base).unwrap_or_default();
        let accepted = report
            .findings
            .iter()
            .filter(|finding| finding.rememberable && finding.severity == Severity::Suspicious);
        record.answered = Some(merge(record.answered.take(), self.digest, accepted));
        self.records.save(self.base, &record)
    }

    /// Keeps what was shown with a block, for `allow`.
    pub fn blocked(&self, report: &Report) -> Result<(), String> {
        let mut record = self.records.load(self.base).unwrap_or_default();
        record.blocked = Some(Approval {
            digest: self.digest.into(),
            findings: report.findings.clone(),
        });
        self.records.save(self.base, &record)
    }
}

fn same(past: &Finding, now: &Finding) -> bool {
    past.id == now.id && past.message == now.message && past.detail == now.detail
}

/// `new` added to what `old` holds for the same digest; another digest is
/// forgotten.
fn merge<'a>(
    old: Option<Approval>,
    digest: &str,
    new: impl Iterator<Item = &'a Finding>,
) -> Approval {
    let mut findings = old
        .filter(|approval| approval.digest == digest)
        .map_or_else(Vec::new, |approval| approval.findings);
    for finding in new {
        if !findings.iter().any(|past| same(past, finding)) {
            findings.push(finding.clone());
        }
    }
    Approval {
        digest: digest.into(),
        findings,
    }
}

/// Turns the recorded block into an allowance for its digest and returns what
/// had been shown; `None` when nothing is blocked. Failed checks stay
/// unrememberable and are asked about again.
pub fn allow(records: &dyn Records, base: &str) -> Result<Option<Approval>, String> {
    let mut record = records.load(base)?;
    let Some(block) = record.blocked.take() else {
        return Ok(None);
    };
    let lasting = block.findings.iter().filter(|finding| finding.rememberable);
    record.allowed = Some(merge(record.allowed.take(), &block.digest, lasting));
    records.save(base, &record)?;
    Ok(Some(block))
}

/// Once a package is admitted for good, its maintainer is the one to compare
/// the next version with.
pub fn admitted(
    records: &dyn Records,
    base: &str,
    maintainer: Option<String>,
) -> Result<(), String> {
    let mut record = records.load(base).unwrap_or_default();
    record.maintainer = maintainer.or(record.maintainer);
    record.blocked = None;
    records.save(base, &record)
}

#[cfg(test)]
#[path = "approval_tests.rs"]
mod tests;
