//! Collects what the checks of one package's archive found. Notices of one kind
//! share a line, and a flood of one kind of finding is folded into one.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::archive::{Entry, hex};
use crate::verdict::{Finding, Notice, Report, Severity};

/// How many findings of one kind are listed one by one.
const LISTED: usize = 20;
/// How many names a notice spells out.
const NAMED: usize = 3;
/// How much of a name or line a finding shows; its hash tells the rest apart.
const SHOWN: usize = 160;

/// What a route or a rule wants said.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Notice,
    Suspicious,
    Dangerous,
}

/// The findings about one archive, under its package's name.
#[derive(Debug, Default)]
pub struct Found {
    pub package: String,
    findings: Vec<Finding>,
    notices: BTreeMap<(&'static str, &'static str), Vec<String>>,
}

impl Found {
    pub fn new(package: &str) -> Self {
        Self {
            package: package.into(),
            ..Self::default()
        }
    }

    /// `what` says in words why `path` matters; `evidence` is what an accepted
    /// finding is bound to, besides the path.
    pub fn add(
        &mut self,
        level: Level,
        id: &'static str,
        what: &'static str,
        path: &str,
        evidence: &str,
    ) {
        let severity = match level {
            Level::Notice => return self.notice(id, what, path),
            Level::Suspicious => Severity::Suspicious,
            Level::Dangerous => Severity::Dangerous,
        };
        self.push(Finding {
            id: id.into(),
            severity,
            message: format!("{}: {what}: {}", self.package, short(path)),
            detail: (!evidence.is_empty()).then(|| evidence.into()),
            rememberable: true,
            exact_only: false,
        });
    }

    pub fn notice(&mut self, id: &'static str, what: &'static str, path: &str) {
        self.notices
            .entry((id, what))
            .or_default()
            .push(short(path));
    }

    pub fn push(&mut self, finding: Finding) {
        if !self.findings.contains(&finding) {
            self.findings.push(finding);
        }
    }

    pub fn report(self) -> Report {
        let package = self.package;
        let notices = self.notices.into_iter().map(|((id, what), paths)| {
            let shown = paths.iter().take(NAMED).cloned().collect::<Vec<_>>();
            let more = paths.len().saturating_sub(NAMED);
            let more = match more {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            let message = format!("{package}: {what}: {}{more}", shown.join(", "));
            Notice { id, message }
        });
        Report {
            notices: notices.collect(),
            findings: folded(&package, self.findings),
            ..Report::default()
        }
    }
}

type KindKey = (String, Severity);

/// Past `LISTED`, one finding stands for the rest, bound to all of them.
fn folded(package: &str, findings: Vec<Finding>) -> Vec<Finding> {
    let mut kept = Vec::new();
    let mut counts: BTreeMap<KindKey, usize> = BTreeMap::new();
    let mut rest: BTreeMap<KindKey, (usize, Sha256)> = BTreeMap::new();
    for finding in findings {
        let kind = (finding.id.clone(), finding.severity);
        let count = counts.entry(kind.clone()).or_default();
        *count += 1;
        if *count <= LISTED {
            kept.push(finding);
            continue;
        }
        let (more, hasher) = rest.entry(kind).or_default();
        *more += 1;
        bind(hasher, &finding);
    }
    let summed = rest.into_iter();
    kept.extend(summed.map(|(kind, (more, hasher))| summary(package, kind, more, hasher)));
    kept
}

fn bind(hasher: &mut Sha256, finding: &Finding) {
    for part in [Some(&finding.message), finding.detail.as_ref()] {
        hasher.update(part.map_or("", |part| part));
        hasher.update([0]);
    }
}

fn summary(package: &str, (id, severity): KindKey, more: usize, hasher: Sha256) -> Finding {
    Finding {
        message: format!("{package}: {more} more findings like [{id}]"),
        detail: Some(format!("sha256 of them all {}", hex(&hasher.finalize()))),
        id,
        severity,
        rememberable: true,
        exact_only: false,
    }
}

/// Enough of the content's hash that no other content can be made to match.
pub fn content(entry: &Entry) -> String {
    match entry.hash.is_empty() {
        true => format!("-> {}", short(&entry.link)),
        false => format!("sha256 {}", &entry.hash[..32]),
    }
}

/// A name or line cut for display, with a hash of the whole when cut.
pub fn short(text: &str) -> String {
    if text.len() <= SHOWN {
        return text.into();
    }
    let end = (0..=SHOWN).rev().find(|at| text.is_char_boundary(*at));
    let hash = hex(&Sha256::digest(text.as_bytes()));
    format!("{}... (sha256 {})", &text[..end.unwrap_or(0)], &hash[..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_of_a_kind_share_a_line_and_floods_are_folded() {
        let mut found = Found::new("pkg");
        for number in 0..30 {
            let path = format!("etc/{number}");
            found.add(Level::Notice, "n", "startup", &path, "");
            found.add(Level::Suspicious, "s", "hook", &path, &format!("e{number}"));
        }
        found.add(Level::Suspicious, "s", "hook", "etc/0", "e0");
        let report = found.report();
        assert_eq!(report.notices.len(), 1);
        assert_eq!(
            report.notices[0].message,
            "pkg: startup: etc/0, etc/1, etc/2 and 27 more"
        );
        assert_eq!(report.findings.len(), LISTED + 1);
        assert!(report.findings[LISTED].message.contains("10 more"));
    }

    #[test]
    fn the_folded_finding_depends_on_every_one_of_them() {
        let detail = |last: &str| {
            let mut found = Found::new("pkg");
            for number in 0..=LISTED {
                let evidence = if number == LISTED { last } else { "same" };
                found.add(
                    Level::Suspicious,
                    "s",
                    "hook",
                    &number.to_string(),
                    evidence,
                );
            }
            found
                .report()
                .findings
                .pop()
                .and_then(|finding| finding.detail)
        };
        assert_ne!(detail("one"), detail("two"));
    }

    #[test]
    fn long_text_is_cut_and_still_told_apart() {
        let long = "é".repeat(200);
        let cut = short(&long);
        assert!(cut.len() < long.len());
        assert_ne!(cut, short(&format!("{long}x")));
        assert_eq!(short("short"), "short");
    }
}
