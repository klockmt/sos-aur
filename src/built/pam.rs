//! Login settings read as libpam reads them (`pam_line.c`, `pam_misc.c`), and
//! the modules that go with them.

use std::collections::BTreeMap;
use std::mem;
use std::path::{Path, PathBuf};

use super::files;
use super::finding::Level::Suspicious;
use super::finding::{Found, content, short};
use super::installed::Installed;
use crate::archive::{Entry, Kind};

const MODULES: &str = "usr/lib/security/";
const BLANKS: [char; 2] = [' ', '\t'];
/// Modules whose success means someone was checked and whose failure is a
/// refusal: `pam_unix` checks the password, `pam_deny` refuses all, `pam_rootok`
/// lets only uid 0 by, `pam_systemd_home` always asks the password and
/// `pam_fprintd` wants a verified finger. None of them returns "ignore" in
/// `auth`; most others, as `pam_env` or `pam_faillock preauth`, check nobody.
const DECIDES: [&str; 5] = [
    "pam_unix.so",
    "pam_deny.so",
    "pam_rootok.so",
    "pam_systemd_home.so",
    "pam_fprintd.so",
];
const NO_PASSWORD: &str = "may let a login in without a password";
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
    let shipped = files
        .clone()
        .map(|(path, e)| (path.as_str(), e.kind))
        .collect();
    let logins = Logins {
        installed,
        package: found.package.clone(),
        shipped,
    };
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
    package: String,
    /// What the archive ships, by resolved path.
    shipped: BTreeMap<&'a str, Kind>,
}

impl Logins<'_> {
    fn settings(&self, path: &str, entry: &Entry, found: &mut Found) {
        // libpam reads a NUL as the end of a line that may still go on, which
        // can hide from it a later line that would be read here.
        let cut = entry.text.as_deref().is_some_and(|text| text.contains(&0));
        let cut = cut.then_some("holds a NUL byte, which changes what is read");
        if let Some(what) = self.overrides(path).or(cut) {
            return found.add(Suspicious, "pam", what, path, &content(entry));
        }
        let Some(text) = entry.text.as_deref() else {
            return files::unread_setting(path, entry, found);
        };
        let lines = lines(&String::from_utf8_lossy(text));
        if let Some((what, line)) = self.risk(&lines, &self.known(path)) {
            let evidence = format!("{}, {}", short(&line.text), content(entry));
            found.add(Suspicious, "pam", what, path, &evidence);
        } else if !lines.is_empty() {
            found.notice("pam", "changes how logins are checked", path);
        }
    }

    /// Why `path` takes the place of settings that others rely on.
    fn overrides(&self, path: &str) -> Option<&'static str> {
        let name = path.strip_prefix("etc/pam.d/")?;
        if self.owns(path) {
            return None;
        }
        if SHARED.contains(&name) {
            return Some("replaces a login stack that programs share");
        }
        let vendor = format!("/usr/lib/pam.d/{name}");
        let another = self.installed.exists(Path::new(&vendor))
            && !self.installed.owns(&self.package, Path::new(&vendor));
        another.then_some("overrides the login settings of another package")
    }

    fn owns(&self, path: &str) -> bool {
        let path = Path::new("/").join(path);
        self.installed.owns(&self.package, &path)
    }

    /// The lines of `path` as the installed version of this package has them.
    fn known(&self, path: &str) -> Vec<Line> {
        let absolute = PathBuf::from("/").join(path);
        let text = self.owns(path).then(|| self.installed.text(&absolute));
        // With a NUL, libpam may not see all that would be read here.
        let text = text.flatten().filter(|text| !text.contains('\0'));
        text.map(|text| lines(&text)).unwrap_or_default()
    }

    /// The first line that opens a login or brings code from elsewhere.
    fn risk<'a>(&self, lines: &'a [Line], known: &[Line]) -> Option<(&'static str, &'a Line)> {
        let firm = decided(lines);
        let by_line = lines.iter().find_map(|line| {
            let what = self.why(line, firm, unchanged(lines, known, &line.kind))?;
            Some((what, line))
        });
        by_line.or_else(|| Some((NO_PASSWORD, unchecked(lines)?)))
    }

    fn why(&self, line: &Line, firm: bool, known: bool) -> Option<&'static str> {
        if line.includes() {
            let elsewhere = line.module.contains('/');
            return elsewhere.then_some("takes login settings from another place");
        }
        if line.text.contains("pam_exec") {
            return Some("runs a program at login");
        }
        if line.module.is_empty() {
            return None;
        }
        self.loads(line, firm, known)
    }

    /// `known` says that the installed version has this line, with the same
    /// others of its type around it.
    fn loads(&self, line: &Line, firm: bool, known: bool) -> Option<&'static str> {
        let Some(path) = module_path(&line.module) else {
            return Some("loads a login module from an unusual place");
        };
        if self.brings(&path) && !(known && self.keeps(&path)) {
            return Some("loads a login module that the package ships");
        }
        opens(line, &path, firm).then_some(NO_PASSWORD)
    }

    /// Whether the archive holds `module`, or a link on the way to it.
    fn brings(&self, module: &str) -> bool {
        let mut way = Path::new(module).ancestors().filter_map(Path::to_str);
        way.any(|part| self.shipped.contains_key(part))
    }

    /// Whether `module` replaces a file of the installed version. A link could
    /// lead anywhere, so it does not count.
    fn keeps(&self, module: &str) -> bool {
        let stored = self.shipped.get(module);
        stored.is_some_and(|kind| *kind != Kind::Symlink) && self.owns(module)
    }

    /// A module does nothing until settings name it. Installed ones may name
    /// a module that is not there, as `-auth optional` lines often do.
    fn module(&self, path: &str, entry: &Entry, found: &mut Found) {
        if self.owns(path) {
            return;
        }
        let absolute = Path::new("/").join(path);
        if !self.installed.exists(&absolute) && self.named(path) {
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
    arguments: Vec<String>,
    text: String,
}

impl Line {
    fn of(text: &str) -> Self {
        let mut rest = text;
        let kind = word(&mut rest);
        let kind = kind.strip_prefix('-').unwrap_or(&kind).to_ascii_lowercase();
        let control = word(&mut rest).to_ascii_lowercase();
        let module = word(&mut rest);
        let mut arguments = Vec::new();
        while !rest.trim_start_matches(BLANKS).is_empty() {
            arguments.push(word(&mut rest));
        }
        Self {
            kind,
            control,
            module,
            arguments,
            text: text.trim_matches(BLANKS).into(),
        }
    }

    fn includes(&self) -> bool {
        matches!(self.control.as_str(), "include" | "substack")
    }

    /// Only the actions of a `[...]` control have digits.
    fn jumps(&self) -> bool {
        self.control
            .contains(|character: char| character.is_ascii_digit())
    }

    fn decides(&self) -> bool {
        let name = self.module.rsplit('/').next().unwrap_or_default();
        DECIDES.contains(&name)
    }

    /// What libpam acts on, however the line is written.
    fn parts(&self) -> (&str, &str, &[String]) {
        (&self.control, &self.module, &self.arguments)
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

/// Whether both files have the same lines of `kind`, in the same order.
fn unchanged(new: &[Line], installed: &[Line], kind: &str) -> bool {
    fn stack<'a>(lines: &'a [Line], kind: &str) -> impl Iterator<Item = &'a Line> {
        lines.iter().filter(move |line| line.kind == kind)
    }
    let new = stack(new, kind).map(Line::parts);
    new.eq(stack(installed, kind).map(Line::parts))
}

fn auth(lines: &[Line]) -> impl Iterator<Item = &Line> {
    lines.iter().filter(|line| line.kind == "auth")
}

/// Whether a deciding module, whose refusal is final, is reached whatever the
/// lines before it say, so that no `optional` line can decide the `auth` stack.
/// Only a jump that such a module takes on success may precede it.
fn decided(lines: &[Line]) -> bool {
    for line in auth(lines) {
        let decides = line.decides();
        match line.control.as_str() {
            "required" | "requisite" if decides => return true,
            "required" | "requisite" | "optional" | "sufficient" => (),
            control => match otherwise(control) {
                Some("bad" | "die") if decides => return true,
                Some("ignore") if decides => (),
                _ => return false,
            },
        }
    }
    false
}

/// What a `[...]` control does on every result but success, when it names no
/// other.
fn otherwise(control: &str) -> Option<&str> {
    let mut action = None;
    for pair in control.split_ascii_whitespace() {
        match pair.split_once('=')? {
            ("success" | "new_authtok_reqd", _) => (),
            ("default", named) => action = Some(named),
            _ => return None,
        }
    }
    action
}

/// The first `auth` line of a stack that can succeed with nobody checked: it
/// has no deciding module, and nothing brings in or skips lines.
fn unchecked(lines: &[Line]) -> Option<&Line> {
    let open = |line: &Line| !line.decides() && !line.includes() && !line.jumps();
    auth(lines).all(open).then(|| auth(lines).next()).flatten()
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
