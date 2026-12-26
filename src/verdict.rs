//! What a check reports, and how reports combine.

/// Ordered: the later variant is the worse one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Clean,
    Suspicious,
    Dangerous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Suspicious,
    Dangerous,
}

/// Something that must be confirmed or blocks the package. An approval names
/// it by id, message and detail together: an id alone says nothing about what
/// was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub message: String,
    pub detail: Option<String>,
    /// False when the finding says a check could not look.
    pub rememberable: bool,
    /// An answer to it holds only for the exact recipe: it is about `.SRCINFO`,
    /// which the answer digest leaves out.
    pub exact_only: bool,
}

/// Something the user should read that never asks a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub id: &'static str,
    pub message: String,
}

/// The result of one or more checks.
///
/// ```
/// use sos_aur::verdict::{Report, Verdict};
/// assert_eq!(Report::default().verdict(), Verdict::Clean);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub notices: Vec<Notice>,
    /// The AUR maintainer seen, to remember once the package is admitted.
    pub maintainer: Option<String>,
    /// Where its programs come from and their signing keys, to remember too.
    pub origins: Vec<String>,
}

impl Report {
    /// The worst verdict among the findings; notices do not count.
    pub fn verdict(&self) -> Verdict {
        let worst = self.findings.iter().map(|finding| finding.severity).max();
        match worst {
            None => Verdict::Clean,
            Some(Severity::Suspicious) => Verdict::Suspicious,
            Some(Severity::Dangerous) => Verdict::Dangerous,
        }
    }

    pub fn merge(&mut self, other: Report) {
        self.findings.extend(other.findings);
        self.notices.extend(other.notices);
        self.maintainer = other.maintainer.or(self.maintainer.take());
        self.origins.extend(other.origins);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: Severity) -> Report {
        let finding = Finding {
            id: "fixture".into(),
            severity,
            message: "m".into(),
            detail: None,
            rememberable: true,
            exact_only: false,
        };
        Report {
            findings: vec![finding],
            ..Report::default()
        }
    }

    #[test]
    fn combining_takes_the_worst_in_either_order() {
        for (first, second) in [
            (Severity::Suspicious, Severity::Dangerous),
            (Severity::Dangerous, Severity::Suspicious),
        ] {
            let mut report = finding(first);
            report.merge(finding(second));
            assert_eq!(report.verdict(), Verdict::Dangerous);
        }
    }

    #[test]
    fn notices_alone_stay_clean() {
        let report = Report {
            findings: Vec::new(),
            notices: vec![Notice {
                id: "fixture",
                message: "m".into(),
            }],
            ..Report::default()
        };
        assert_eq!(report.verdict(), Verdict::Clean);
    }

    #[test]
    fn one_suspicious_finding_is_suspicious() {
        assert_eq!(finding(Severity::Suspicious).verdict(), Verdict::Suspicious);
    }
}
