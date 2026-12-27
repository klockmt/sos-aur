//! Code the package will run: `.INSTALL`, and the files in places that run.
//! traur reads each as it reads recipe files; for `.INSTALL` two things traur
//! rates as nothing are looked for too.

use std::path::{Path, PathBuf};

use super::commands::{self, Act};
use super::exec;
use super::finding::{Found, Level, content, short};
use super::installed::Installed;
use super::place;
use crate::archive::{Entry, Kind};
use crate::shell_file;
use crate::synthetic::TextFile;
use crate::traur::Traur;
use crate::verdict::{Finding, Severity};
use crate::vetted::Vetted;

/// A scan takes some 70 ms; pacman itself ships about a hundred scripts.
const MAX_SCANS: usize = 256;
/// traur reads 1 MiB per scan and is given up to three copies.
const MAX_SCRIPT: usize = 256 << 10;

/// When a script runs, which decides how much of traur's verdict counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    /// As root while pacman installs: traur's verdict stands.
    Installing,
    /// Later, from a place that is asked about or noted already: only what
    /// traur calls malicious adds to it, as a question.
    Later,
}

pub struct Scripts<'a> {
    pub traur: &'a Traur,
    pub installed: &'a dyn Installed,
    pub scans: usize,
}

impl<'a> Scripts<'a> {
    pub fn new(traur: &'a Traur, installed: &'a dyn Installed) -> Self {
        Self {
            traur,
            installed,
            scans: 0,
        }
    }

    /// `.INSTALL`, which pacman runs as root. What the recipe stage said about
    /// this very file is not said again.
    pub fn install(&mut self, entry: &Entry, vetted: &Vetted, found: &mut Found) {
        let Some(text) = text_of(entry) else {
            return unreadable(entry, found);
        };
        for act in commands::acts(&text) {
            self.act(&act, entry, found);
        }
        // The name picks traur's rules: this one gets the install script's.
        let file = text_file("package.install".into(), text);
        let said = |finding: &Finding| vetted.repeats(&entry.hash, finding);
        self.scan(entry, file, When::Installing, &said, found);
    }

    fn act(&self, act: &Act, entry: &Entry, found: &mut Found) {
        let (id, what, line) = match act {
            Act::Enables(line) => ("enabled-unit", "the install script enables a service", line),
            Act::Capability(_, file) if self.had(act, file, &found.package) => {
                let kept = "sets file capabilities as the installed version does";
                return found.notice("capability", kept, file);
            }
            Act::Capability(line, _) => (
                "capability",
                "the install script sets file capabilities",
                line,
            ),
        };
        let evidence = format!("{}, {}", short(line), content(entry));
        found.add(Level::Suspicious, id, what, &entry.path, &evidence);
    }

    /// The installed script runs the same command and the file has
    /// capabilities now.
    fn had(&self, act: &Act, file: &str, package: &str) -> bool {
        let script = self.installed.install_script(package);
        let same = script.is_some_and(|script| commands::acts(&script).contains(act));
        same && self.installed.capability(Path::new(file)).is_some()
    }

    /// A file found in a place that runs it, or named by one that does.
    pub fn file(&mut self, entry: &Entry, when: When, found: &mut Found) {
        let Some(text) = text_of(entry) else {
            return unreadable(entry, found);
        };
        if let Some(file) = for_traur(&entry.path, text) {
            self.scan(entry, file, when, &|_| false, found);
        }
    }

    fn scan(
        &mut self,
        entry: &Entry,
        file: TextFile,
        when: When,
        said: &dyn Fn(&Finding) -> bool,
        found: &mut Found,
    ) {
        if self.scans >= MAX_SCANS || file.text.len() > MAX_SCRIPT {
            return over_limit(entry, found);
        }
        self.scans += 1;
        match self.traur.text_findings(&file, &short(&entry.path)) {
            Ok(findings) => {
                let new = findings.into_iter().filter(|finding| !said(finding));
                for finding in new.filter_map(|f| counted(f, when)) {
                    found.push(renamed(finding, entry, &found.package.clone()));
                }
            }
            Err(why) => found.push(failed(entry, &found.package, why)),
        }
    }
}

/// The file at `path` below the root as traur is to read it; `None` when it
/// holds no command worth reading.
pub fn for_traur(path: &str, text: String) -> Option<TextFile> {
    let path = place::resolved(path);
    let file = match script_name(&path, &text) {
        Some(name) => text_file(name.into(), text),
        None => text_file("commands.sh".into(), exec::script(&path, &text)),
    };
    (!file.text.is_empty()).then_some(file)
}

fn over_limit(entry: &Entry, found: &mut Found) {
    let what = "has more script than is read, from";
    let evidence = content(entry);
    found.add(
        Level::Suspicious,
        "unread-limit",
        what,
        &entry.path,
        &evidence,
    );
}

/// A script that is too large or holds a NUL would otherwise pass unread. A
/// compiled program is not a script.
fn unreadable(entry: &Entry, found: &mut Found) {
    if entry.kind != Kind::File || entry.is_binary() {
        return;
    }
    let what = "has a script that cannot be read";
    let evidence = content(entry);
    found.add(
        Level::Suspicious,
        "unread-script",
        what,
        &entry.path,
        &evidence,
    );
}

fn counted(mut finding: Finding, when: When) -> Option<Finding> {
    if when == When::Installing {
        return Some(finding);
    }
    let malicious = finding.severity == Severity::Dangerous;
    finding.severity = Severity::Suspicious;
    malicious.then_some(finding)
}

/// The name a script goes to traur under, never the member's own: its ending
/// picks traur's rules, and `.install` would be taken for pacman's. `None` for
/// a file that only holds commands.
fn script_name(path: &str, text: &str) -> Option<&'static str> {
    if path.ends_with(".py") {
        return Some("script.py");
    }
    let shell = shell_file::is_shell(Path::new(path), text.as_bytes());
    let script = text.starts_with("#!") || (shell && !path.ends_with(".hook"));
    (script || !exec::holds_commands(path)).then_some("script.sh")
}

fn text_file(path: PathBuf, text: String) -> TextFile {
    TextFile {
        shell: shell_file::is_shell(&path, text.as_bytes()) || path.ends_with("script.py"),
        path,
        text,
        exact_only: false,
    }
}

/// `None` for what no shell would run as text.
fn text_of(entry: &Entry) -> Option<String> {
    let text = entry.text.as_deref()?;
    (!text.contains(&0)).then(|| String::from_utf8_lossy(text).into_owned())
}

/// Names the package and the member, and binds the answer to the content.
fn renamed(mut finding: Finding, entry: &Entry, package: &str) -> Finding {
    finding.message = format!("{package}: {}: {}", short(&entry.path), finding.message);
    let line = finding.detail.take().unwrap_or_default();
    finding.detail = Some(format!("{}, {}", short(&line), content(entry)));
    finding
}

fn failed(entry: &Entry, package: &str, why: String) -> Finding {
    Finding {
        id: "check-failed".into(),
        severity: Severity::Suspicious,
        message: format!("{package}: {}: the traur check failed", short(&entry.path)),
        detail: Some(why),
        rememberable: false,
        exact_only: false,
    }
}

#[cfg(test)]
#[path = "script_tests.rs"]
mod tests;
