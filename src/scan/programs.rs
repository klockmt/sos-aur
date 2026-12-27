//! The programs a unit, hook, cron table or settings file would run, read as
//! text. Every absolute path on a command line counts: telling which are only
//! arguments takes the program itself.

use std::path::Path;

/// Programs that run what a file argument says, executable or not.
const INTERPRETERS: [&str; 12] = [
    "sh", "bash", "dash", "zsh", "fish", "env", "python", "python3", "perl", "ruby", "node", "bun",
];
const SEPARATORS: [char; 13] = [
    ' ', '\t', '"', '\'', ';', '&', '|', '(', ')', '<', '>', '=', '`',
];

/// One command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Command {
    /// Whether it starts with a program that reads scripts.
    pub interpreted: bool,
    /// The absolute paths on it; the first is usually the program.
    pub paths: Vec<String>,
}

/// The command lines of the file at `path`. `home` stands for `%h`.
pub fn commands(path: &Path, text: &str, home: Option<&Path>) -> Vec<Command> {
    let kind = Kind::of(path);
    let lines = joined(text, kind == Kind::Keyed);
    let values = lines.iter().flat_map(|line| kind.values(line));
    let values = values.map(|value| specified(path, value));
    let commands = values.map(|value| command(&value, home));
    commands
        .filter(|command| !command.paths.is_empty())
        .collect()
}

/// The values of `Restart=` that bring a program back after it stops or is
/// killed.
const RESTARTS: [&str; 5] = [
    "always",
    "on-success",
    "on-failure",
    "on-abnormal",
    "on-abort",
];
/// The other values systemd knows; anything else it ignores.
const STAYS: [&str; 2] = ["no", "on-watchdog"];

/// The `Restart=` systemd acts on in a unit, if it brings the program back.
pub fn restart(text: &str) -> Option<&'static str> {
    let mut service = false;
    let mut last = "no";
    for line in joined(text, true) {
        if line.starts_with('[') {
            service = line == "[Service]";
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !service || key.trim_end() != "Restart" {
            continue;
        }
        let mut known = RESTARTS.iter().chain(&STAYS);
        last = known.find(|one| **one == value.trim()).unwrap_or(&last);
    }
    RESTARTS.contains(&last).then_some(last)
}

/// The lines, each with what continues it, and no comments. systemd lets a
/// comment sit inside a continued line; to a shell it is part of that line, and
/// may not be a comment there.
fn joined(text: &str, systemd: bool) -> Vec<String> {
    let glue = if systemd { " " } else { "" };
    let mut lines = Vec::new();
    let mut pending = String::new();
    for line in text.lines() {
        let inside = !systemd && !pending.is_empty();
        if !inside && line.trim_start().starts_with(['#', ';']) {
            continue;
        }
        let slashes = line.len() - line.trim_end_matches('\\').len();
        if slashes % 2 == 1 {
            pending.push_str(&line[..line.len() - 1]);
            pending.push_str(glue);
            continue;
        }
        pending.push_str(line);
        lines.push(std::mem::take(&mut pending).trim().to_string());
    }
    lines.extend((!pending.is_empty()).then(|| pending.trim().to_string()));
    lines
}

/// `value` with systemd's specifiers for temporary and runtime directories
/// filled in, in a file systemd reads.
fn specified(path: &Path, value: String) -> String {
    let path = path.to_string_lossy();
    if !path.contains("systemd/") || !value.contains('%') {
        return value;
    }
    let runtime = match path.contains("systemd/user") {
        true => format!("/run/user/{}", rustix::process::getuid().as_raw()),
        false => "/run".into(),
    };
    let parts = value.split("%%").map(|part| {
        let part = part.replace("%T", "/tmp").replace("%V", "/var/tmp");
        part.replace("%t", &runtime)
    });
    parts.collect::<Vec<_>>().join("%%")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `Exec…=` lines: units, hooks, desktop entries and D-Bus services.
    Keyed,
    /// `RUN+="…"`, `PROGRAM=="…"` and `IMPORT{program}="…"`.
    Udev,
    /// `install module command`.
    Modprobe,
    /// Cron tables, shell files and window manager settings.
    Lines,
}

impl Kind {
    fn of(path: &Path) -> Self {
        let text = path.to_string_lossy();
        let ends = |end: &str| text.ends_with(end);
        if ends(".rules") && text.contains("udev") {
            return Self::Udev;
        }
        if text.contains("modprobe.d/") {
            return Self::Modprobe;
        }
        let units = [".service", ".socket", ".timer", ".path", ".mount", ".swap"];
        let keyed = [".hook", ".desktop"];
        let drop_in = ends(".conf") && text.contains("systemd/");
        match drop_in || units.iter().chain(&keyed).any(|end| ends(end)) {
            true => Self::Keyed,
            false => Self::Lines,
        }
    }

    fn values(self, line: &str) -> Vec<String> {
        match self {
            Self::Keyed => keyed(line).into_iter().collect(),
            Self::Udev => quoted_after(line, &["RUN", "PROGRAM", "IMPORT{program}"]),
            Self::Modprobe => modprobe(line).into_iter().collect(),
            Self::Lines => vec![line.into()],
        }
    }
}

fn keyed(line: &str) -> Option<String> {
    let (key, value) = line.split_once('=')?;
    let value = value
        .trim_start()
        .trim_start_matches(['-', '@', '+', '!', ':', '|']);
    key.trim_end().starts_with("Exec").then(|| value.into())
}

/// The quoted value of each match that sets one of `keys`.
fn quoted_after(line: &str, keys: &[&str]) -> Vec<String> {
    let parts = line.split(',').map(str::trim);
    let set = parts.filter(|part| keys.iter().any(|key| part.starts_with(key)));
    let values = set.filter_map(|part| part.split_once('"'));
    values
        .map(|(_, value)| value.trim_end_matches('"').into())
        .collect()
}

fn modprobe(line: &str) -> Option<String> {
    let mut words = line.split_whitespace();
    let runs = matches!(words.next(), Some("install" | "remove"));
    runs.then(|| words.skip(1).collect::<Vec<_>>().join(" "))
}

fn command(value: &str, home: Option<&Path>) -> Command {
    let mut words = value.split(SEPARATORS).filter(|word| !word.is_empty());
    let first = words.clone().next().unwrap_or_default();
    let name = first.rsplit('/').next().unwrap_or_default();
    let paths = words.by_ref().filter_map(|word| absolute(word, home));
    Command {
        interpreted: INTERPRETERS.contains(&name),
        paths: paths.collect(),
    }
}

fn absolute(word: &str, home: Option<&Path>) -> Option<String> {
    const HOME: [&str; 4] = ["%h/", "~/", "$HOME/", "${HOME}/"];
    if let Some(rest) = HOME.iter().find_map(|name| word.strip_prefix(name)) {
        return Some(home?.join(rest).to_string_lossy().into_owned());
    }
    (word.starts_with('/') && word.len() > 1).then(|| word.into())
}

#[cfg(test)]
#[path = "programs_tests.rs"]
mod tests;
