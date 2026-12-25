//! Turns a report into "go on" or the reason to skip the package.

use crate::sanitize::printable;
use crate::terminal::Terminal;
use crate::verdict::{Report, Verdict};

/// How a package got through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitted {
    Clean,
    /// The user said yes to its findings.
    Confirmed,
}

/// `Err` carries why the package is skipped.
pub fn judge(
    package_base: &str,
    report: &Report,
    no_confirm: bool,
    terminal: &mut dyn Terminal,
) -> Result<Admitted, String> {
    let name = printable(package_base);
    show_notices(&name, report, terminal);
    match report.verdict() {
        Verdict::Clean => Ok(Admitted::Clean),
        Verdict::Dangerous => {
            terminal.tell(&describe(&name, "dangerous", report));
            Err(reason("dangerous", report))
        }
        Verdict::Suspicious => confirm(&name, report, no_confirm, terminal)
            .map(|()| Admitted::Confirmed)
            .map_err(|why| format!("{}, {why}", reason("suspicious", report))),
    }
}

fn show_notices(name: &str, report: &Report, terminal: &mut dyn Terminal) {
    for notice in &report.notices {
        let message = printable(&notice.message);
        terminal.tell(&format!("sos-aur: {name}: note: {message}"));
    }
}

fn confirm(
    name: &str,
    report: &Report,
    no_confirm: bool,
    terminal: &mut dyn Terminal,
) -> Result<(), &'static str> {
    terminal.tell(&describe(name, "suspicious", report));
    if no_confirm {
        return Err("not asked because of --noconfirm");
    }
    match terminal.ask(&format!("sos-aur: proceed with {name}?")) {
        Some(true) => Ok(()),
        Some(false) => Err("declined"),
        None => Err("no terminal to ask on"),
    }
}

pub fn describe(name: &str, verdict: &str, report: &Report) -> String {
    let mut text = format!("sos-aur: {name} is {verdict}:");
    for finding in &report.findings {
        let message = printable(&finding.message);
        let id = printable(&finding.id);
        text.push_str(&format!("\n  [{id}] {message}"));
        if let Some(detail) = &finding.detail {
            text.push_str(&format!("\n      {}", printable(detail)));
        }
    }
    text
}

fn reason(verdict: &str, report: &Report) -> String {
    let messages: Vec<&str> = report
        .findings
        .iter()
        .map(|finding| finding.message.as_str())
        .collect();
    format!("{verdict}: {}", messages.join("; "))
}

#[cfg(test)]
#[path = "judge_tests.rs"]
mod tests;
