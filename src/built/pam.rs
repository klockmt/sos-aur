//! Login settings read as libpam reads them (`pam_line.c`, `pam_misc.c`), and
//! the modules that go with them.

use std::collections::BTreeSet;
use std::mem;
use std::path::Path;

use super::files;
use super::finding::Level::Suspicious;
use super::finding::{Found, content, short};
use super::installed::Installed;
use crate::archive::{Entry, Kind};

const MODULES: &str = "usr/lib/security/";
const BLANKS: [char; 2] = [' ', '\t'];
/// Stacks that many programs, or the ones that give root, go through.
const SHARED: [&str; 11] = [
    "system-auth",
    "system-login",
    "system-local-login",
    "system-remote-login",
    "system-services",
    "su",
    "sudo",
    "login",
    "sshd",
    "passwd",
    "other",
];

pub fn is_settings(path: &str) -> bool {
    path.starts_with("etc/pam.d/") || path.starts_with("usr/lib/pam.d/")
}

pub fn judge(resolved: &[(String, &Entry)], installed: &dyn Installed, found: &mut Found) {
    let files = resolved.iter().filter(|(_, e)| e.kind != Kind::Directory);
    let shipped = files.clone().map(|(path, _)| path.as_str()).collect();
    let logins = Logins { installed, shipped };
    for (path, entry) in files {
        if is_settings(path) {
            logins.settings(path, entry, found);
        } else if path.starts_with(MODULES) && path.ends_with(".so") {
            logins.module(path, entry, found);
        }
    }
}

struct Logins<'a> {
    installed: &'a dyn Installed,
    /// Resolved paths of what the archive ships.
    shipped: BTreeSet<&'a str>,
}

impl Logins<'_> {
    fn settings(&self, path: &str, entry: &Entry, found: &mut Found) {
        // libpam reads a NUL as the end of a line that may still go on, which
        // can hide from it a later line that would be read here.
        let cut = entry.text.as_deref().is_some_and(|text| text.contains(&0));
        let cut = cut.then_some("holds a NUL byte, which changes what is read");
        if let Some(what) = self.overrides(&found.package, path).or(cut) {
            return found.add(Suspicious, "pam", what, path, &content(entry));
        }
        let Some(text) = entry.text.as_deref() else {
            return files::unread_setting(path, entry, found);
        };
        let lines = lines(&String::from_utf8_lossy(text));
        if let Some((what, line)) = self.risk(&lines) {
            let evidence = format!("{}, {}", short(&line.text), content(entry));
            found.add(Suspicious, "pam", what, path, &evidence);
        } else if !lines.is_empty() {
            found.notice("pam", "changes how logins are checked", path);
        }
    }

    /// Why `path` takes the place of settings that others rely on.
    fn overrides(&self, package: &str, path: &str) -> Option<&'static str> {
        let name = path.strip_prefix("etc/pam.d/")?;
        let owns = |path: &str| self.installed.owns(package, Path::new(path));
        if owns(&format!("/{path}")) {
            return None;
        }
        if SHARED.contains(&name) {
            return Some("replaces a login stack that programs share");
        }
        let vendor = format!("/usr/lib/pam.d/{name}");
        let another = self.installed.exists(Path::new(&vendor)) && !owns(&vendor);
        another.then_some("overrides the login settings of another package")
    }

    /// The first line that opens a login or brings code from elsewhere.
    fn risk<'a>(&self, lines: &'a [Line]) -> Option<(&'static str, &'a Line)> {
        let firm = decided(lines);
        lines
            .iter()
            .find_map(|line| Some((self.why(line, firm)?, line)))
    }

    fn why(&self, line: &Line, firm: bool) -> Option<&'static str> {
        if matches!(line.control.as_str(), "include" | "substack") {
            let elsewhere = line.module.contains('/');
            return elsewhere.then_some("takes login settings from another place");
        }
        if line.text.contains("pam_exec") {
            return Some("runs a program at login");
        }
        if line.module.is_empty() {
            return None;
        }
        self.loads(line, firm)
    }

    fn loads(&self, line: &Line, firm: bool) -> Option<&'static str> {
        let Some(path) = module_path(&line.module) else {
            return Some("loads a login module from an unusual place");
        };
        // A link on the way, to a directory too, is the package's as well.
        let mut way = Path::new(&path).ancestors().filter_map(Path::to_str);
        if way.any(|part| self.shipped.contains(part)) {
            return Some("loads a login module that the package ships");
        }
        opens(line, &path, firm).then_some("may let a login in without a password")
    }

    /// A module does nothing until settings name it. Installed ones may name
    /// a module that is not there, as `-auth optional` lines often do.
    fn module(&self, path: &str, entry: &Entry, found: &mut Found) {
        let absolute = format!("/{path}");
        let absolute = Path::new(&absolute);
        if self.installed.owns(&found.package, absolute) {
            return;
        }
        if !self.installed.exists(absolute) && self.named(path) {
            let what = "ships a login module that installed settings already load";
            return found.add(Suspicious, "pam-module", what, path, &content(entry));
        }
        found.notice("pam-module", "adds a login module", path);
    }

    fn named(&self, path: &str) -> bool {
        let settings = self.installed.login_files();
        settings
            .iter()
            .flat_map(|text| lines(text))
            .any(|line| module_path(&line.module).as_deref() == Some(path))
    }
}

/// Whether `line` alone can satisfy the `auth` stack with no password.
fn opens(line: &Line, module: &str, firm: bool) -> bool {
    let permit = line.kind == "auth" && module.ends_with("/pam_permit.so");
    permit && !(line.control == "optional" && firm)
}

struct Line {
    /// `auth`, `account`, `password` or `session`, in small letters.
    kind: String,
    control: String,
    /// The module, or the file that `include` and `substack` name.
    module: String,
    text: String,
}

impl Line {
    fn of(text: &str) -> Self {
        let mut rest = text;
        let kind = word(&mut rest);
        let kind = kind.strip_prefix('-').unwrap_or(&kind).to_ascii_lowercase();
        Self {
            kind,
            control: word(&mut rest).to_ascii_lowercase(),
            module: word(&mut rest),
            text: text.trim_matches(BLANKS).into(),
        }
    }
}

fn lines(text: &str) -> Vec<Line> {
    let joined = joined(text);
    let live = joined
        .iter()
        .filter(|line| !line.trim_matches(BLANKS).is_empty());
    live.map(|line| Line::of(line)).collect()
}

/// Lines as libpam joins them: `#` ends a line wherever it stands, and a
/// backslash continues only a line without one.
fn joined(text: &str) -> Vec<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut joined = Vec::new();
    let mut pending = String::new();
    for written in text.split('\n') {
        let (code, comment) = match written.split_once('#') {
            Some((code, _)) => (code, true),
            None => (written, false),
        };
        let open = code.trim_end_matches(BLANKS).strip_suffix('\\');
        if let Some(start) = open.filter(|_| !comment) {
            pending.push_str(start);
            pending.push(' ');
            continue;
        }
        pending.push_str(code);
        joined.push(mem::take(&mut pending));
    }
    joined.push(pending);
    joined
}

/// The next word of `rest`. `[...]` is one word whatever it holds, with `\]`
/// for a `]` inside, and needs no blank after it.
fn word(rest: &mut &str) -> String {
    let text = rest.trim_start_matches(BLANKS);
    let Some(inside) = text.strip_prefix('[') else {
        let (word, after) = text.split_at(text.find(BLANKS).unwrap_or(text.len()));
        *rest = after;
        return word.into();
    };
    let mut word = String::new();
    let mut characters = inside.char_indices().peekable();
    while let Some((at, character)) = characters.next() {
        if character == ']' {
            *rest = &inside[at + 1..];
            return word;
        }
        let escaped = character == '\\' && characters.next_if(|(_, c)| *c == ']').is_some();
        word.push(if escaped { ']' } else { character });
    }
    *rest = "";
    word
}

/// Whether a line that must succeed is reached whatever the others say, so
/// that no `optional` line can decide the `auth` stack. Jumps and included
/// files may skip it.
fn decided(lines: &[Line]) -> bool {
    for line in lines.iter().filter(|line| line.kind == "auth") {
        match line.control.as_str() {
            "required" | "requisite" if !line.module.ends_with("pam_permit.so") => return true,
            "required" | "requisite" | "optional" | "sufficient" => (),
            _ => return false,
        }
    }
    false
}

/// Where libpam loads `module` from, when that is under its own directory.
fn module_path(module: &str) -> Option<String> {
    // libpam puts `.` for `$ISA`; the loader expands other `$` names.
    let module = module.replace("$ISA", ".");
    if module.contains('$') {
        return None;
    }
    let path = match module.starts_with('/') {
        true => files::target("", &module)?,
        false if module.contains('/') => return None,
        false => format!("{MODULES}{module}"),
    };
    path.starts_with(MODULES).then_some(path)
}

#[cfg(test)]
#[path = "pam_tests.rs"]
mod tests;
