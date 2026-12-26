//! systemd units: links that enable them, drop-ins that change units of other
//! packages, and units put where the administrator's go.

use std::collections::BTreeSet;

use super::finding::{Found, Level, content, short};
use crate::archive::{Entry, Kind};

/// Where systemd loads units from, as `systemd-analyze unit-paths` lists them;
/// those under usr/local are a place of their own.
const DIRECTORIES: [&str; 7] = [
    "usr/lib/systemd/system/",
    "usr/lib/systemd/user/",
    "usr/share/systemd/user/",
    "etc/systemd/system/",
    "etc/systemd/system.control/",
    "etc/systemd/system.attached/",
    "etc/systemd/user/",
];
/// Directory suffixes whose members start with what the directory is named for.
const ENABLING: [&str; 3] = [".wants", ".requires", ".upholds"];

pub fn in_systemd(path: &str) -> bool {
    let rest = path
        .strip_prefix("etc/")
        .or_else(|| path.strip_prefix("usr/lib/"));
    rest.is_some_and(|rest| rest.starts_with("systemd/")) || below(path).is_some()
}

/// What is left of `path` below a unit directory.
pub fn below(path: &str) -> Option<&str> {
    DIRECTORIES.iter().find_map(|dir| path.strip_prefix(dir))
}

/// Whether a link at `path` pulls its unit in by being there.
pub fn enables(path: &str) -> bool {
    let parent = below(path).and_then(|rest| rest.rsplit_once('/'));
    parent.is_some_and(|(directory, _)| ENABLING.iter().any(|end| directory.ends_with(end)))
}

/// Whether `path` is named as a directory whose members act on a unit.
pub fn holds_units(path: &str) -> bool {
    let ends = ENABLING.iter().chain(&[".d"]);
    below(path).is_some() && ends.copied().any(|end| path.ends_with(end))
}

/// The names of the units a package ships.
pub fn shipped<'a>(paths: impl Iterator<Item = &'a str>) -> BTreeSet<&'a str> {
    paths
        .filter_map(below)
        .filter(|rest| !rest.contains('/'))
        .collect()
}

pub struct Unit<'a> {
    /// Where the file ends up.
    pub path: &'a str,
    pub entry: &'a Entry,
}

/// Whether the file is read by traur: a unit that will run without being asked.
/// `unchanged` says whether the installed version has a path as it comes.
pub fn judge(
    unit: &Unit<'_>,
    own: &BTreeSet<&str>,
    all: &[(String, &Entry)],
    unchanged: &dyn Fn(&str) -> bool,
    found: &mut Found,
) -> bool {
    let Some(rest) = below(unit.path).filter(|_| unit.entry.kind != Kind::Directory) else {
        return false;
    };
    let (directory, file) = rest.rsplit_once('/').unwrap_or(("", rest));
    if ENABLING.iter().any(|suffix| directory.ends_with(suffix)) {
        enabled(unit, all, found);
        return true;
    }
    match directory.strip_suffix(".d") {
        Some(changed) if file.ends_with(".conf") => drop_in(unit, changed, own, found),
        _ => overriding(unit, found) || wanted(unit, rest, unchanged, found),
    }
}

/// Names systemd's own units want, or D-Bus activates, while no unit of that
/// name is installed: whatever takes one starts without being enabled.
fn already_wanted(unit: &Unit<'_>, name: &str) -> bool {
    let alias = name.starts_with("dbus-org.") && name.ends_with(".service");
    // A file in a subdirectory is no unit of that name.
    let activated = alias && !name.contains('/');
    let pulled = matches!(name, "display-manager.service" | "plymouth-start.service");
    let system = unit.path.starts_with("usr/lib/systemd/system/");
    system && (activated || pulled) && unit.entry.link != "/dev/null"
}

/// A name the package already has as it is was taken when it was installed.
fn wanted(
    unit: &Unit<'_>,
    name: &str,
    unchanged: &dyn Fn(&str) -> bool,
    found: &mut Found,
) -> bool {
    if !already_wanted(unit, name) {
        return false;
    }
    let what = "ships a unit under a name that starts without being enabled";
    let evidence = content(unit.entry);
    let kept = unchanged(unit.path);
    let level = if kept {
        Level::Notice
    } else {
        Level::Suspicious
    };
    found.add(level, "wanted-name", what, unit.path, &evidence);
    true
}

/// `/etc` is the administrator's: a unit there wins over the packaged one.
fn overriding(unit: &Unit<'_>, found: &mut Found) -> bool {
    if !unit.path.starts_with("etc/") {
        return false;
    }
    let what = "puts a unit where the administrator's override the packages'";
    let evidence = content(unit.entry);
    found.add(Level::Suspicious, "unit-in-etc", what, unit.path, &evidence);
    true
}

fn enabled(unit: &Unit<'_>, all: &[(String, &Entry)], found: &mut Found) {
    let name = unit.entry.link.rsplit('/').next().unwrap_or_default();
    let target = all
        .iter()
        .find(|(path, entry)| entry.kind == Kind::File && below(path) == Some(name));
    let mut evidence = content(unit.entry);
    if let Some((_, target)) = target {
        evidence = format!("{evidence}, unit {}", content(target));
    }
    let what = "enables a service by itself";
    found.add(
        Level::Suspicious,
        "enabled-unit",
        what,
        unit.path,
        &evidence,
    );
}

fn drop_in(unit: &Unit<'_>, changed: &str, own: &BTreeSet<&str>, found: &mut Found) -> bool {
    let ours = own.contains(changed);
    if ours && !unit.path.starts_with("etc/") {
        return false;
    }
    let what = "changes a service that it does not ship";
    let evidence = format!("{} {}", short(changed), content(unit.entry));
    found.add(
        Level::Suspicious,
        "unit-drop-in",
        what,
        unit.path,
        &evidence,
    );
    true
}

#[cfg(test)]
#[path = "units_tests.rs"]
mod tests;
