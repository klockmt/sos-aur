//! Keeps one thing from being said twice: traur already reports some hosts and
//! addresses, when its rating of the recipe shows them.

use crate::verdict::Report;

/// A finding of the origin check, and traur signals that say the same.
const SAME: [(&str, &[&str]); 6] = [
    ("origin-address", &["P-RAW-IP-URL"]),
    ("origin-shortener", &["P-URL-SHORTENER"]),
    (
        "origin-anyone",
        &["P-PASTEBIN", "P-FILEHOST-SOURCE", "P-MEGA-SOURCE"],
    ),
    (
        "origin-temporary",
        &["P-DYNAMIC-DNS", "P-TUNNEL-SERVICE", "P-ONION-SOURCE"],
    ),
    ("origin-unencrypted", &["P-HTTP-SOURCE"]),
    ("origin-added", &["T-DIFF-SOURCE-DOMAIN-CHANGED"]),
];

pub fn drop_repeated(report: &mut Report) {
    let said: Vec<String> = report.findings.iter().map(|f| f.id.clone()).collect();
    report.findings.retain(|finding| {
        let repeated = SAME.iter().any(|(ours, theirs)| {
            finding.id == *ours && said.iter().any(|id| theirs.contains(&id.as_str()))
        });
        !repeated
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin::finding::suspicious;

    fn ids(found: &[&str]) -> Vec<String> {
        let mut report = Report {
            findings: found
                .iter()
                .map(|id| suspicious(id, "m".into(), None))
                .collect(),
            ..Report::default()
        };
        drop_repeated(&mut report);
        report.findings.into_iter().map(|f| f.id).collect()
    }

    #[test]
    fn drops_only_what_traur_already_said() {
        let both = ids(&["P-RAW-IP-URL", "origin-address", "origin-outside-home"]);
        assert_eq!(both, ["P-RAW-IP-URL", "origin-outside-home"]);
        assert_eq!(ids(&["origin-address"]), ["origin-address"]);
    }
}
