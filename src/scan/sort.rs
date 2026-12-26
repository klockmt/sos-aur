//! Where each finding of the reused checks goes in an audit. What was already
//! installed and accepted is weighed differently from what is about to be: a
//! fact that many honest packages share is only noted.

use crate::verdict::{Finding, Severity};

use super::report::Package;

/// Rights and ways to run that the user accepted by installing the package and
/// that honest packages have: by finding id, and how they are headed. What the
/// files they run do is still judged by the other checks.
const ORDINARY: [(&str, &str); 13] = [
    ("setuid", "have setuid files"),
    ("setgid", "have setgid files"),
    ("capability", "set file capabilities"),
    ("enabled-unit", "enable a service by themselves"),
    ("preset", "enable services by preset"),
    ("pacman-hook", "add a pacman hook"),
    ("dkms", "build a kernel module with DKMS"),
    ("kernel-module", "ship kernel modules"),
    ("udev-command", "run a command when a device appears"),
    ("boot-script", "run something at boot, sleep or shutdown"),
    ("network-script", "run something as root on network changes"),
    (
        "build-hook",
        "run something when boot files or packages are built",
    ),
    ("cron", "run something on a schedule"),
];
/// A line naming one of these is not ordinary, wherever it stands.
const WRITABLE: [&str; 4] = ["/tmp/", "/dev/shm/", "/home/", "/run/user/"];

pub fn sort(findings: impl IntoIterator<Item = Finding>, package: &mut Package) {
    for finding in findings {
        if !finding.rememberable {
            let reason = reason(&finding, &package.name);
            package.unchecked.insert(reason);
        } else if let Some(heading) = ordinary(&finding) {
            let about = format!("{} ({})", package.name, subject(&finding));
            package.noted.insert((heading.into(), about));
        } else if !package.findings.contains(&finding) {
            package.findings.push(finding);
        }
    }
}

fn ordinary(finding: &Finding) -> Option<&'static str> {
    let found = ORDINARY.iter().find(|(id, _)| finding.id == *id);
    let line = finding.detail.as_deref().unwrap_or_default();
    let odd = WRITABLE.iter().any(|dir| line.contains(dir));
    found
        .filter(|_| finding.severity == Severity::Suspicious && !odd)
        .map(|(_, heading)| *heading)
}

/// What a finding is about: the last part of its message.
fn subject(finding: &Finding) -> &str {
    let message = finding.message.as_str();
    message.rsplit_once(": ").map_or(message, |(_, path)| path)
}

/// Without the package's name, and for a check that failed without the file it
/// was on either, so that one missing tool is one line.
fn reason(finding: &Finding, name: &str) -> String {
    let message = finding.message.strip_prefix(&format!("{name}: "));
    let message = match finding.id.as_str() {
        "check-failed" => subject(finding),
        _ => message.unwrap_or(&finding.message),
    };
    match &finding.detail {
        Some(detail) => format!("{message}: {detail}"),
        None => message.into(),
    }
}

#[cfg(test)]
#[path = "sort_tests.rs"]
mod tests;
