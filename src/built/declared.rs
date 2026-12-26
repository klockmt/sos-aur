//! tmpfiles.d and sysusers.d: lines of fields that systemd creates files and
//! accounts from. Fields are split as systemd splits them; what is not decoded
//! here is asked about.

use super::place;

/// One field, with its quotes removed.
#[derive(Debug, PartialEq, Eq)]
struct Field {
    text: String,
    /// Without a backslash, which systemd may decode into anything.
    plain: bool,
}

impl Field {
    fn empty() -> Self {
        Self {
            text: String::new(),
            plain: true,
        }
    }
}

/// Blanks separate, and quotes may stand anywhere in a field.
fn split(line: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut current: Option<Field> = None;
    let mut quote = None;
    for character in line.chars() {
        if quote == Some(character) {
            quote = None;
            continue;
        }
        if quote.is_none() && character.is_whitespace() {
            fields.extend(current.take());
            continue;
        }
        let field = current.get_or_insert_with(Field::empty);
        if quote.is_none() && matches!(character, '"' | '\'') {
            quote = Some(character);
            continue;
        }
        field.plain &= character != '\\';
        field.text.push(character);
    }
    fields.extend(current);
    fields
}

/// Whether a tmpfiles line creates, changes or removes something that matters.
pub fn tmpfiles(line: &str) -> bool {
    let fields = split(line);
    let [kind, path, rest @ ..] = &fields[..] else {
        return false;
    };
    let rest = |at: usize| rest.get(at).map_or("-", |field| field.text.as_str());
    let kind_letter = kind.text.chars().next().unwrap_or_default();
    let mode = u32::from_str_radix(rest(0).trim_start_matches(['~', ':']), 8).ok();
    // On a file, or on what is already there.
    let privileged = mode.is_some_and(|mode| mode & 0o6000 != 0) && "fFzZC".contains(kind_letter);
    if !kind.plain || !path.plain || privileged {
        return true;
    }
    let Some(path) = installed_at(&path.text) else {
        return true;
    };
    sensitive(&path) && harms(kind_letter, mode, rest(1))
}

/// The path without the slashes and specifiers that spell it differently,
/// `None` when it cannot be told.
fn installed_at(path: &str) -> Option<String> {
    let path = expanded(path)?;
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    if parts.contains(&"..") {
        return None;
    }
    Some(place::resolved(&parts.join("/")))
}

/// The specifiers of the system's tmpfiles. Those that are one name, such as
/// the machine id, cannot lead elsewhere and stand as `x`.
fn expanded(path: &str) -> Option<String> {
    let mut expanded = String::new();
    let mut characters = path.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            expanded.push(character);
            continue;
        }
        expanded.push_str(specifier(characters.next()?)?);
    }
    Some(expanded)
}

fn specifier(letter: char) -> Option<&'static str> {
    Some(match letter {
        '%' => "%",
        'h' => "/root",
        'S' => "/var/lib",
        'C' => "/var/cache",
        'L' => "/var/log",
        't' => "/run",
        'T' => "/tmp",
        'V' => "/var/tmp",
        'u' | 'g' => "root",
        'm' | 'b' | 'H' | 'l' | 'v' | 'a' => "x",
        _ => return None,
    })
}

/// What the packages' files are judged by, and what identifies users and hosts
/// or runs on the system.
fn sensitive(path: &str) -> bool {
    const ALSO: [&str; 17] = [
        "etc/ld.so",
        "etc/passwd",
        "etc/shadow",
        "etc/gshadow",
        "etc/group",
        "etc/profile",
        "etc/systemd",
        "etc/cron",
        "etc/ssh",
        "etc/polkit-1",
        "etc/udev",
        "root",
        "home",
        "proc/sys/kernel",
        "sys/kernel/uevent_helper",
        "usr/bin",
        "usr/lib",
    ];
    place::concerns(path) || ALSO.iter().any(|start| path.starts_with(start))
}

/// A directory is only a risk when others may write it; `x` only keeps.
fn harms(kind: char, mode: Option<u32>, user: &str) -> bool {
    match kind {
        'x' | 'X' => false,
        'd' | 'D' | 'e' | 'v' | 'q' | 'Q' => {
            let open = mode.is_some_and(|mode| mode & 0o6022 != 0);
            open || !matches!(user.trim_start_matches(':'), "-" | "root" | "0")
        }
        _ => true,
    }
}

/// A second root account, or an account added to a group that amounts to root.
pub fn sysusers(line: &str) -> bool {
    let fields = split(line);
    let [kind, name, id, ..] = &fields[..] else {
        return false;
    };
    let decoded = |field: &Field| field.plain && !field.text.contains('%');
    if !["m", "u", "u!", "g"].contains(&kind.text.as_str()) {
        return !kind.plain;
    }
    if !decoded(name) || !decoded(id) {
        return true;
    }
    match kind.text.as_str() {
        "m" => privileged(&id.text),
        "g" => false,
        _ => name.text != "root" && root_account(&id.text),
    }
}

fn privileged(group: &str) -> bool {
    const PRIVILEGED: [&str; 7] = ["root", "wheel", "sudo", "docker", "disk", "kmem", "shadow"];
    PRIVILEGED.contains(&group)
}

/// Whether a user with this id field has root's id or a group that amounts to
/// it. A path never does: systemd takes its owner's ids only when they are free
/// system ids, so neither 0 nor a group that exists.
fn root_account(id: &str) -> bool {
    let (uid, group) = id.split_once(':').unwrap_or((id, ""));
    uid == "0" || group == "0" || privileged(group)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_at_blanks_outside_quotes() {
        let fields = split("f\t\"/a b\"c  'd'\\x \"\"");
        let texts: Vec<(&str, bool)> = fields.iter().map(|f| (f.text.as_str(), f.plain)).collect();
        let expected = [("f", true), ("/a bc", true), ("d\\x", false), ("", true)];
        assert_eq!(texts, expected);
    }
}
