//! What the shim prints after paru, since paru's own message names only the
//! step that failed.

use crate::session::Skip;

const ORPHANS: &str = "Packages that need a skipped one may have been left out too.
Repository dependencies of skipped packages may already be installed. List
orphans with `pacman -Qtdq` and remove the ones you do not want with
`sudo pacman -Rns <name>`.";

/// `None` when nothing was skipped.
pub fn summary(skips: &[Skip]) -> Option<String> {
    if skips.is_empty() {
        return None;
    }
    let lines: String = skips
        .iter()
        .map(|skip| format!("  {}: {}\n", skip.package_base, skip.reason))
        .collect();
    Some(format!("\nsos-aur skipped:\n{lines}{ORPHANS}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_when_nothing_was_skipped() {
        assert_eq!(summary(&[]), None);
    }

    #[test]
    fn lists_each_package_with_its_reason_and_the_orphan_hint() {
        let skip = |base: &str, reason: &str| Skip {
            package_base: base.into(),
            reason: reason.into(),
        };
        let text = summary(&[skip("a", "declined"), skip("b", "dangerous")]).expect("text");
        assert!(text.contains("  a: declined\n  b: dangerous\n"), "{text}");
        assert!(text.contains("pacman -Qtdq"));
    }
}
