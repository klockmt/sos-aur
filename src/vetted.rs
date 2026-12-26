//! What the recipe stage said about recipe files, so that the built archive does
//! not ask the same again about an install script that is one of them.

use crate::verdict::Finding;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vetted {
    /// Name and SHA-256 of each recipe file before any recipe code ran.
    pub files: Vec<(String, String)>,
    /// What the recipe stage found.
    pub said: Vec<Finding>,
}

/// Whether traur gives this signal to install scripts only: no PKGBUILD or
/// source file of another kind gets these ids.
fn about_install_scripts(finding: &Finding) -> bool {
    ["P-INSTALL-", "IS-"]
        .iter()
        .any(|start| finding.id.starts_with(start))
}

impl Vetted {
    /// Whether the script with `hash` is a recipe file and the recipe stage
    /// reported `finding` for it, as severe or worse, on the same line.
    pub fn repeats(&self, hash: &str, finding: &Finding) -> bool {
        let same: Vec<&str> = self
            .files
            .iter()
            .filter(|(_, file)| file == hash)
            .map(|(name, _)| name.as_str())
            .collect();
        let mut past = self.said.iter().filter(|past| {
            past.id == finding.id
                && past.detail == finding.detail
                && past.severity >= finding.severity
        });
        !same.is_empty() && past.any(|past| about(past, &same))
    }
}

/// An install signal names no file; the others end with the file they are about,
/// as `(in local source file a.install)` does.
fn about(past: &Finding, names: &[&str]) -> bool {
    let named = |name: &&str| past.message.contains(&format!("file {name})"));
    about_install_scripts(past) || names.iter().any(named)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::Severity;

    fn finding(id: &str, severity: Severity, line: &str, message: &str) -> Finding {
        Finding {
            id: id.into(),
            severity,
            message: message.into(),
            detail: Some(line.into()),
            rememberable: true,
            exact_only: false,
        }
    }

    #[test]
    fn only_the_same_signal_and_line_of_an_unchanged_file_is_repeated() {
        use Severity::{Dangerous, Suspicious};
        let said = vec![
            finding("P-INSTALL-X", Suspicious, "a", "m"),
            finding(
                "LS-Y",
                Suspicious,
                "a",
                "m (in local source file a.install)",
            ),
            finding("P-Z", Suspicious, "a", "m"),
            finding("G-W", Suspicious, "a", "m (in recipe file other)"),
        ];
        let vetted = Vetted {
            files: vec![
                ("a.install".into(), "h".into()),
                ("other".into(), "o".into()),
            ],
            said,
        };
        let new = |id: &str, severity| finding(id, severity, "a", "built");
        assert!(vetted.repeats("h", &new("P-INSTALL-X", Suspicious)));
        assert!(vetted.repeats("h", &new("LS-Y", Suspicious)));
        assert!(vetted.repeats("o", &new("G-W", Suspicious)));
        for (hash, id, severity) in [
            ("changed", "P-INSTALL-X", Suspicious),
            ("h", "P-INSTALL-X", Dangerous),
            ("h", "P-INSTALL-NEW", Suspicious),
            // Said of the PKGBUILD, or of another file.
            ("h", "P-Z", Suspicious),
            ("h", "G-W", Suspicious),
            ("o", "LS-Y", Suspicious),
        ] {
            assert!(!vetted.repeats(hash, &new(id, severity)), "{hash} {id}");
        }
        let other_line = finding("P-INSTALL-X", Suspicious, "b", "built");
        assert!(!vetted.repeats("h", &other_line));
    }
}
