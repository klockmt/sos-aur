use super::*;
use crate::verdict::Verdict;

const SIGNALS: &str = r#"[
  {"id":"P-CURL","role":"OverrideGate","description":"downloads and runs","matched_line":"curl x|sh"},
  {"id":"M-FACT","role":"Fact","description":"ships a unit"},
  {"id":"T-NEW","role":"Provenance","description":"3 days old"},
  {"id":"B-LIST","role":"Capability","description":"listed"}
]"#;

fn report(tier: &str, signals: &str) -> Result<Report, String> {
    let json = format!(
        r#"{{"schema_version":2,"status":"complete","tier":"{tier}","signals":{signals}}}"#
    );
    parse(json.as_bytes()).map(|scanned| scanned.report)
}

#[test]
fn each_tier_has_its_verdict() {
    for (tier, verdict) in [
        ("Trusted", Verdict::Clean),
        ("Ok", Verdict::Clean),
        ("Sketchy", Verdict::Suspicious),
        ("Suspicious", Verdict::Suspicious),
        ("Dangerous", Verdict::Suspicious),
        ("Unknown", Verdict::Suspicious),
        ("Malicious", Verdict::Dangerous),
    ] {
        for signals in [SIGNALS, "[]"] {
            let found = report(tier, signals).expect(tier);
            assert_eq!(found.verdict(), verdict, "{tier} {signals}");
        }
    }
}

#[test]
fn signals_that_add_risk_become_findings_with_their_lines() {
    let found = report("Malicious", SIGNALS).expect("report").findings;
    let ids: Vec<&str> = found.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(ids, ["P-CURL", "B-LIST"]);
    assert_eq!(found[0].message, "traur: downloads and runs");
    assert_eq!(found[0].detail.as_deref(), Some("curl x|sh"));
    assert_eq!(found[1].detail, None);
}

#[test]
fn a_flagged_tier_without_signals_still_says_so() {
    let found = report("Sketchy", "[]").expect("report").findings;
    assert_eq!(found[0].message, "traur rates the recipe Sketchy");
}

#[test]
fn anything_unexpected_is_an_error() {
    let good = r#"{"schema_version":2,"status":"complete","tier":"Ok","signals":[]}"#;
    assert!(parse(good.as_bytes()).is_ok());
    for bad in [
        String::new(),
        "not json".into(),
        "[]".into(),
        format!("{good}{good}"),
        good.replace(":2,", ":3,"),
        good.replace("complete", "incomplete"),
        good.replace("\"status\":\"complete\",", ""),
        good.replace("\"Ok\"", "\"Fine\""),
        good.replace("\"tier\":\"Ok\",", ""),
        good.replace("\"signals\":[]", "\"signals\":{}"),
    ] {
        assert!(parse(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(report("Malicious", r#"[{"id":"x","role":"Capability"}]"#).is_err());
    assert!(report("Malicious", r#"[{"description":"d"}]"#).is_err());
}

#[test]
fn lines_are_kept_at_every_tier_and_role() {
    let json =
        format!(r#"{{"schema_version":2,"status":"complete","tier":"Ok","signals":{SIGNALS}}}"#);
    let scanned = parse(json.as_bytes()).expect("scan");
    let seen = Seen {
        id: "P-CURL".into(),
        line: "curl x|sh".into(),
    };
    assert_eq!(scanned.seen, [seen]);
    assert!(scanned.report.findings.is_empty());
}

/// traur rates such an update Ok when nothing else is wrong with it.
#[test]
fn an_install_script_that_runs_something_new_is_asked_about_at_any_tier() {
    let signal = |since: &str| {
        format!(
            r#"[{{"id":"T-UPDATE-NEW-ROOT-CODE","role":"Capability",
                "description":"since {since}: install script now runs bash"}}]"#
        )
    };
    for tier in ["Trusted", "Ok"] {
        let found = report(tier, &signal("installed 1-1 (6c144da)")).expect(tier);
        assert_eq!(found.verdict(), Verdict::Suspicious, "{tier}");
        assert_eq!(found.findings.len(), 1, "{tier}");
        // Nothing is installed to compare with.
        let found = report(tier, &signal("previous commit")).expect(tier);
        assert_eq!(found.verdict(), Verdict::Clean, "{tier}");
    }
}
