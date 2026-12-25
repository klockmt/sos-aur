use super::*;
use crate::test_fakes::{FakeTerminal, report};
use crate::verdict::Severity;

fn judged(
    severity: Severity,
    no_confirm: bool,
    answer: Option<bool>,
) -> (Option<String>, FakeTerminal) {
    let mut terminal = FakeTerminal {
        answer,
        ..FakeTerminal::default()
    };
    let result = judge("pkg", &report(severity, "odd"), no_confirm, &mut terminal);
    (result.err(), terminal)
}

#[test]
fn suspicious_goes_on_only_with_a_yes() {
    let (skip, terminal) = judged(Severity::Suspicious, false, Some(true));
    assert_eq!(skip, None);
    assert_eq!(terminal.asked, ["sos-aur: proceed with pkg?"]);
    let (skip, _) = judged(Severity::Suspicious, false, Some(false));
    assert_eq!(skip.as_deref(), Some("suspicious: odd, declined"));
    let (skip, _) = judged(Severity::Suspicious, false, None);
    assert_eq!(
        skip.as_deref(),
        Some("suspicious: odd, no terminal to ask on")
    );
}

#[test]
fn noconfirm_skips_without_asking() {
    let (skip, terminal) = judged(Severity::Suspicious, true, Some(true));
    assert!(skip.expect("skipped").ends_with("--noconfirm"));
    assert!(terminal.asked.is_empty());
}

#[test]
fn dangerous_is_blocked_without_asking() {
    let (skip, terminal) = judged(Severity::Dangerous, false, Some(true));
    assert_eq!(skip.as_deref(), Some("dangerous: odd"));
    assert!(terminal.asked.is_empty());
}

#[test]
fn shows_notices_findings_and_details() {
    let (_, terminal) = judged(Severity::Suspicious, true, None);
    assert_eq!(terminal.told[0], "sos-aur: pkg: note: noted");
    assert!(terminal.told[1].contains("[fixture] odd\n      detail of odd"));
}

#[test]
fn a_clean_report_asks_nothing() {
    let mut terminal = FakeTerminal::default();
    assert_eq!(
        judge("pkg", &Report::default(), false, &mut terminal),
        Ok(Admitted::Clean)
    );
    assert!(terminal.told.is_empty() && terminal.asked.is_empty());
}

#[test]
fn package_text_cannot_redraw_the_terminal() {
    let mut terminal = FakeTerminal::default();
    let hostile = report(Severity::Dangerous, "x\x1b[2J\ny");
    let _ = judge("p\rkg", &hostile, false, &mut terminal);
    let shown = terminal.told.join("|");
    assert!(!shown.contains('\x1b') && !shown.contains('\r'), "{shown}");
    assert!(shown.contains("x\\u{1b}[2J\\u{a}y"));
}
