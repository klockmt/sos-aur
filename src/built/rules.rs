//! Places where only what a file says decides whether it matters. Each rule
//! reads the lines the program reading the file would act on.

use super::finding::Level;
use super::finding::Level::{Notice, Suspicious};
use super::lines::readings;
use super::units;

/// What a rule found: the line that shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub level: Level,
    pub line: String,
}

/// How a rule's file is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// Lines, `#` starting a comment.
    Lines,
    Xml,
}

pub struct Rule {
    format: Format,
    pub id: &'static str,
    pub what: &'static str,
    /// Whether what the file holds is run, so traur should read it.
    pub runs: bool,
    applies: fn(&str) -> bool,
    judge: fn(&str) -> Option<Hit>,
}

impl Rule {
    pub fn judge(&self, text: &str) -> Option<Hit> {
        match self.format {
            Format::Lines => (self.judge)(&readings(text, &['#']).join("\n")),
            Format::Xml => (self.judge)(text),
        }
    }
}

macro_rules! rule {
    ($id:literal, $what:literal, $runs:literal, $applies:expr, $judge:expr) => {
        rule!(Format::Lines, $id, $what, $runs, $applies, $judge)
    };
    ($format:expr, $id:literal, $what:literal, $runs:literal, $applies:expr, $judge:expr) => {
        Rule {
            format: $format,
            id: $id,
            what: $what,
            runs: $runs,
            applies: $applies,
            judge: $judge,
        }
    };
}

const RULES: [Rule; 10] = [
    rule!(
        "udev-command",
        "runs a command when a device appears",
        true,
        |path| in_etc_or_lib(path, "udev/rules.d/") && path.ends_with(".rules"),
        udev
    ),
    rule!(
        "preset",
        "enables services by preset",
        false,
        preset_file,
        preset
    ),
    rule!(
        "tmpfiles",
        "creates sensitive files at boot",
        false,
        |path| in_etc_or_lib(path, "tmpfiles.d/"),
        tmpfiles
    ),
    rule!(
        "sysusers",
        "gives an account administrator rights",
        false,
        |path| in_etc_or_lib(path, "sysusers.d/"),
        sysusers
    ),
    rule!(
        "modprobe",
        "runs a command when a kernel module loads",
        true,
        |path| in_etc_or_lib(path, "modprobe.d/"),
        modprobe
    ),
    rule!(
        "sysctl",
        "makes the kernel run a program",
        false,
        |path| in_etc_or_lib(path, "sysctl.d/") || path == "etc/sysctl.conf",
        sysctl
    ),
    rule!(
        "library-path",
        "adds a directory every program loads libraries from",
        false,
        |path| path == "etc/ld.so.conf" || path.starts_with("etc/ld.so.conf.d/"),
        library_path
    ),
    rule!(
        "environment",
        "makes programs load a library",
        false,
        environment_file,
        preload_variable
    ),
    rule!(
        Format::Xml,
        "polkit-action",
        "lets an action run without asking for a password",
        false,
        |path| path.starts_with("usr/share/polkit-1/actions/"),
        polkit_action
    ),
    rule!(
        "pam",
        "changes how logins are checked",
        false,
        |path| path.starts_with("etc/pam.d/") || path.starts_with("usr/lib/pam.d/"),
        pam
    ),
];

pub fn rule_of(path: &str) -> Option<&'static Rule> {
    RULES.iter().find(|rule| (rule.applies)(path))
}

fn in_etc_or_lib(path: &str, directory: &str) -> bool {
    let rest = path
        .strip_prefix("etc/")
        .or_else(|| path.strip_prefix("usr/lib/"));
    rest.is_some_and(|rest| rest.starts_with(directory))
}

fn preset_file(path: &str) -> bool {
    let preset = |kind| in_etc_or_lib(path, kind);
    preset("systemd/system-preset/") || preset("systemd/user-preset/")
}

fn environment_file(path: &str) -> bool {
    in_etc_or_lib(path, "environment.d/")
        || path == "etc/environment"
        || (units::in_systemd(path) && path.ends_with(".conf") && path.contains(".conf.d/"))
}

fn first(text: &str, level: Level, found: impl Fn(&str) -> bool) -> Option<Hit> {
    let line = text.lines().map(str::trim).find(|line| found(line))?;
    Some(Hit {
        level,
        line: line.into(),
    })
}

/// `RUN{builtin}` runs inside udev; everything else here starts a program or a
/// unit.
fn udev(text: &str) -> Option<Hit> {
    const STARTS: [&str; 9] = [
        "RUN=",
        "RUN+=",
        "RUN:=",
        "RUN{program}",
        "PROGRAM=",
        "PROGRAM!=",
        "IMPORT{program}",
        "SYSTEMD_WANTS",
        "SYSTEMD_USER_WANTS",
    ];
    first(text, Suspicious, |line| {
        // udev allows blanks around its operators.
        let packed: String = line.split_whitespace().collect();
        STARTS.iter().any(|start| packed.contains(start))
    })
}

fn preset(text: &str) -> Option<Hit> {
    first(text, Suspicious, |line| {
        line.split_whitespace().next() == Some("enable")
    })
}

/// Files that grant access or run code, and modes that set the privilege bits.
fn tmpfiles(text: &str) -> Option<Hit> {
    first(text, Suspicious, |line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [kind, path, rest @ ..] = &fields[..] else {
            return false;
        };
        let privileged = rest.first().is_some_and(|mode| privileged_mode(kind, mode));
        privileged || (kind.starts_with(WRITING) && sensitive(path))
    })
}

/// The tmpfiles types that put something at a path.
const WRITING: [char; 7] = ['f', 'F', 'w', 'L', 'C', 'c', 'p'];

fn sensitive(path: &str) -> bool {
    const SENSITIVE: [&str; 14] = [
        "/etc/ld.so",
        "/etc/sudoers",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/profile",
        "/etc/systemd",
        "/etc/cron",
        "/etc/pam.d",
        "/etc/ssh",
        "/etc/polkit-1",
        "/etc/udev",
        "/root",
        "/home",
    ];
    SENSITIVE.iter().any(|place| path.starts_with(place))
}

/// Four digits starting with setuid or setgid, on a type that makes or changes
/// a file rather than a directory.
fn privileged_mode(kind: &str, mode: &str) -> bool {
    let mode = mode.trim_start_matches(['~', ':']);
    let bits = mode.len() == 4 && mode.starts_with(['2', '4', '6']);
    bits && kind.starts_with(['f', 'F', 'z', 'Z', 'C'])
}

/// A second root account, or an account added to a group that amounts to root.
fn sysusers(text: &str) -> Option<Hit> {
    const PRIVILEGED: [&str; 6] = ["root", "wheel", "sudo", "docker", "disk", "kmem"];
    first(text, Suspicious, |line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields[..] {
            ["m", _, group, ..] => PRIVILEGED.contains(&group),
            [kind, name, id, ..] if kind.starts_with('u') => {
                name != "root" && (id == "0" || id.starts_with("0:") || id.ends_with(":0"))
            }
            _ => false,
        }
    })
}

fn modprobe(text: &str) -> Option<Hit> {
    first(text, Suspicious, |line| {
        matches!(line.split_whitespace().next(), Some("install" | "remove"))
    })
}

fn sysctl(text: &str) -> Option<Hit> {
    first(text, Suspicious, |line| {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        let key = key.trim().trim_start_matches('-').replace('/', ".");
        let pipes = key == "kernel.core_pattern" && value.trim().starts_with('|');
        pipes || matches!(key.as_str(), "kernel.modprobe" | "kernel.hotplug")
    })
}

/// Libraries from a directory anyone can write to are worth a question.
fn library_path(text: &str) -> Option<Hit> {
    let odd = first(text, Suspicious, |line| {
        let system = ["/usr/", "/opt/", "include "];
        let writable = line.contains("..");
        !line.is_empty() && (writable || !system.iter().any(|start| line.starts_with(start)))
    });
    odd.or_else(|| first(text, Notice, |line| !line.is_empty()))
}

fn preload_variable(text: &str) -> Option<Hit> {
    const VARIABLES: [&str; 3] = ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"];
    first(text, Suspicious, |line| {
        VARIABLES.iter().any(|variable| line.contains(variable))
    })
}

/// Only `no` and the `auth_` answers ask for something. polkit keeps the last
/// piece of text an element holds, so a comment, a child or a CDATA section in
/// it changes the answer: only an element written out plainly is believed, and
/// an entity or another encoding could hide one.
fn polkit_action(text: &str) -> Option<Hit> {
    let hidden = ["<!ENTITY", "\0"].iter().any(|mark| text.contains(mark));
    let hidden = hidden.then(|| "cannot be read as written".to_string());
    let grant = || text.split("<allow_").skip(1).find_map(granted);
    hidden.or_else(grant).map(|line| Hit {
        level: Suspicious,
        line,
    })
}

/// What `element`, the text after `<allow_`, grants.
fn granted(element: &str) -> Option<String> {
    const ASKS: [&str; 5] = [
        "no",
        "auth_self",
        "auth_admin",
        "auth_self_keep",
        "auth_admin_keep",
    ];
    let plain = element.split_once('>').is_some_and(|(name, rest)| {
        ASKS.iter().any(|answer| {
            let written = rest.strip_prefix(answer);
            let closed = written.and_then(|rest| rest.strip_prefix("</allow_"));
            closed.is_some_and(|rest| rest.strip_prefix(name).is_some_and(|r| r.starts_with('>')))
        })
    });
    let shown = element.split_once("</").map_or(element, |(start, _)| start);
    (!plain).then(|| format!("allow_{}", shown.trim()))
}

fn pam(text: &str) -> Option<Hit> {
    let runs = first(text, Suspicious, |line| line.contains("pam_exec"));
    runs.or_else(|| first(text, Notice, |line| !line.is_empty()))
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
