//! Every member against the places, rules and rights that matter, and which of
//! them hold code traur should read.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use super::finding::{Found, Level, content, short};
use super::installed;
use super::links::{Followed, is_link};
use super::pam;
use super::place::{self, Route};
use super::privilege::Privilege;
use super::rules::{self, Rule};
use super::units::{self, Unit};
use crate::archive::{Entry, Kind, hex};

/// What is left to read once every member has been judged.
#[derive(Default)]
pub struct Run<'a> {
    /// Members that hold code which will run.
    pub scripts: Vec<&'a Entry>,
    /// Paths that code is run from, which other places point to.
    pub referenced: BTreeSet<String>,
}

/// Rights come from the members as stored; what runs, from what `followed`
/// says programs see.
pub fn judge<'a>(
    entries: &'a [Entry],
    followed: &'a Followed,
    privilege: &Privilege<'_>,
    found: &mut Found,
) -> Run<'a> {
    let resolved = seen(entries, followed);
    privileges(entries, privilege, found);
    not_followed(followed, found);
    let package = found.package.clone();
    let unchanged =
        |path: &str| installed::has_unchanged(privilege.installed, &package, entries, path);
    let run = places(&resolved, &unchanged, found);
    pam::judge(&resolved, privilege.installed, found);
    modules(&resolved, found);
    dkms(&resolved, found);
    run
}

fn places<'a>(
    resolved: &[(String, &'a Entry)],
    unchanged: &dyn Fn(&str) -> bool,
    found: &mut Found,
) -> Run<'a> {
    let own = units::shipped(resolved.iter().map(|(path, _)| path.as_str()));
    let mut run = Run::default();
    for (path, entry) in resolved {
        // Metadata is not installed, and a directory holds nothing to judge.
        if entry.kind == Kind::Directory || entry.path.starts_with('.') {
            continue;
        }
        let runs = member(path, entry, found);
        let unit = Unit { path, entry };
        if units::judge(&unit, &own, resolved, unchanged, found) || runs {
            take(path, entry, &mut run);
        }
    }
    run
}

/// Every member and copy under the path programs see it at, without the links
/// that copies stand for.
fn seen<'a>(entries: &'a [Entry], followed: &'a Followed) -> Vec<(String, &'a Entry)> {
    let all = entries.iter().chain(&followed.copies);
    all.map(|entry| (place::resolved(&entry.path), entry))
        .filter(|(path, entry)| !(is_link(entry) && followed.replaced.contains(path)))
        .collect()
}

/// A hard link gives its rights to the file it names.
fn privileges(entries: &[Entry], privilege: &Privilege<'_>, found: &mut Found) {
    let stored: BTreeMap<&[u8], &Entry> = entries
        .iter()
        .filter(|entry| entry.kind == Kind::File)
        .map(|entry| (entry.raw.as_slice(), entry))
        .collect();
    for entry in entries {
        let named = stored.get(entry.link_raw.as_slice());
        let data = named.filter(|_| entry.kind == Kind::Hardlink);
        privilege.judge(entry, data.copied().unwrap_or(entry), found);
    }
}

fn not_followed(followed: &Followed, found: &mut Found) {
    for (path, link) in &followed.leaving {
        let what = "links a place that is read to something outside the package";
        let evidence = format!("-> {}", short(link));
        found.add(Level::Suspicious, "link-outside", what, path, &evidence);
    }
    if let Some(path) = &followed.cut {
        let what = "has more linked files than are read, from";
        found.add(Level::Suspicious, "unread-limit", what, path, "");
    }
}

/// Where one file is and what it says. Returns whether traur should read it.
fn member(path: &str, entry: &Entry, found: &mut Found) -> bool {
    if let Some(why) = place::unusual(&entry.path) {
        let evidence = content(entry);
        found.add(
            Level::Suspicious,
            "unusual-place",
            why,
            &entry.path,
            &evidence,
        );
    }
    let routed = place::route_of(path).is_some_and(|route| placed(&route, path, entry, found));
    let ruled = rules::rule_of(path).is_some_and(|rule| read(rule, path, entry, found));
    routed || ruled || is_dkms(path)
}

/// Returns whether traur should read the file.
fn placed(route: &Route, path: &str, entry: &Entry, found: &mut Found) -> bool {
    let mut evidence = content(entry);
    if route.id == "pacman-hook" {
        evidence = format!("{}, {evidence}", short(&exec_lines(entry)));
    }
    found.add(route.level, route.id, route.what, path, &evidence);
    route.runs
}

fn exec_lines(entry: &Entry) -> String {
    let text = String::from_utf8_lossy(entry.text.as_deref().unwrap_or_default()).into_owned();
    let lines = text.lines().map(str::trim);
    let exec: Vec<&str> = lines.filter(|line| line.starts_with("Exec")).collect();
    match exec.is_empty() {
        true => "no Exec line".into(),
        false => exec.join("; "),
    }
}

fn read(rule: &Rule, path: &str, entry: &Entry, found: &mut Found) -> bool {
    let Some(text) = entry.text.as_deref() else {
        unread_setting(path, entry, found);
        return false;
    };
    let Some(hit) = rule.judge(&String::from_utf8_lossy(text)) else {
        return false;
    };
    let evidence = format!("{}, {}", short(&hit.line), content(entry));
    found.add(hit.level, rule.id, rule.what, path, &evidence);
    rule.runs
}

pub fn unread_setting(path: &str, entry: &Entry, found: &mut Found) {
    // A link to nothing turns a file of this name off.
    if entry.link == "/dev/null" {
        return;
    }
    let what = "holds settings that cannot be read";
    let evidence = content(entry);
    found.add(Level::Suspicious, "unread-setting", what, path, &evidence);
}

/// A file is read itself; a link is followed to what it names.
fn take<'a>(path: &str, entry: &'a Entry, run: &mut Run<'a>) {
    match entry.kind {
        Kind::Symlink => {
            run.referenced.extend(target(path, &entry.link));
        }
        _ => run.scripts.push(entry),
    }
}

/// Where a link at `path` leads, when that stays inside the root.
pub fn target(path: &str, link: &str) -> Option<String> {
    let mut parts: Vec<&str> = match link.starts_with('/') {
        true => Vec::new(),
        false => path.split('/').collect(),
    };
    parts.pop();
    for part in link.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(place::resolved(&parts.join("/")))
}

fn is_module(path: &str) -> bool {
    let name = path.strip_prefix("usr/lib/modules/");
    let endings = [".ko", ".ko.zst", ".ko.xz", ".ko.gz", ".ko.lz4"];
    name.is_some_and(|name| endings.iter().any(|end| name.ends_with(end)))
}

/// Modules are rebuilt for every release and kernel, so they are named, not
/// hashed, and the kernel version is left out of the name.
fn modules(resolved: &[(String, &Entry)], found: &mut Found) {
    let names: BTreeSet<String> = resolved
        .iter()
        .filter(|(path, _)| is_module(path))
        .map(|(path, _)| {
            let inside = path.split('/').skip(4).collect::<Vec<_>>().join("/");
            format!("usr/lib/modules/*/{inside}")
        })
        .collect();
    let Some(first) = names.first() else {
        return;
    };
    let all = names.iter().cloned().collect::<Vec<_>>().join("\n");
    let digest = hex(&Sha256::digest(all.as_bytes()));
    let evidence = format!("{} modules, names sha256 {}", names.len(), &digest[..32]);
    let what = "ships kernel modules";
    found.add(Level::Suspicious, "kernel-module", what, first, &evidence);
}

/// The directory name of `usr/src/<name>-<version>/dkms.conf` without version.
fn dkms_name(path: &str) -> Option<&str> {
    let directory = path.strip_prefix("usr/src/")?.strip_suffix("/dkms.conf")?;
    let name = directory
        .rsplit_once('-')
        .map_or(directory, |(name, _)| name);
    (!directory.contains('/')).then_some(name)
}

pub fn is_dkms(path: &str) -> bool {
    dkms_name(path).is_some()
}

/// dkms runs `dkms.conf` as a script. Its hash leaves a literal version out, so
/// that an answer survives an update that changes nothing else.
fn dkms(resolved: &[(String, &Entry)], found: &mut Found) {
    for (path, entry) in resolved {
        let Some(name) = dkms_name(path) else {
            continue;
        };
        let shown = format!("usr/src/{name}-*/dkms.conf");
        let evidence = match &entry.text {
            Some(text) => {
                let digest = hex(&Sha256::digest(without_version(text)));
                format!("sha256 {}", &digest[..32])
            }
            None => content(entry),
        };
        let what = "builds a kernel module with DKMS";
        found.add(Level::Suspicious, "dkms", what, &shown, &evidence);
    }
}

fn without_version(text: &[u8]) -> Vec<u8> {
    let literal = |value: &[u8]| {
        let value = value
            .strip_prefix(b"\"")
            .and_then(|v| v.strip_suffix(b"\""))
            .unwrap_or(value);
        value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+:-".contains(byte))
    };
    let lines = text.split(|byte| *byte == b'\n').map(|line| {
        match line.strip_prefix(b"PACKAGE_VERSION=") {
            Some(value) if literal(value) => &line[..16],
            _ => line,
        }
    });
    lines.collect::<Vec<_>>().join(&b'\n')
}

#[cfg(test)]
#[path = "files_tests.rs"]
mod tests;
