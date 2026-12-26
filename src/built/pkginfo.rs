//! `.PKGINFO`, read the way libalpm reads it: `key = value` lines, comments
//! aside, and the last name wins.

use super::finding::{Found, Level};
use crate::archive::Entry;

/// Packages the system stands on. A package of another name that claims one of
/// them can take its place.
const CORE: [&str; 30] = [
    "archlinux-keyring",
    "bash",
    "ca-certificates",
    "coreutils",
    "curl",
    "dbus",
    "filesystem",
    "findutils",
    "gcc-libs",
    "glibc",
    "gnupg",
    "grep",
    "gzip",
    "iproute2",
    "iptables",
    "linux",
    "linux-firmware",
    "mkinitcpio",
    "nftables",
    "openssh",
    "openssl",
    "pacman",
    "pam",
    "polkit",
    "sed",
    "shadow",
    "sudo",
    "systemd",
    "systemd-libs",
    "util-linux",
];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PkgInfo {
    pub names: Vec<String>,
    /// `provides`, `conflicts` and `replaces`, as `key = value`.
    pub claims: Vec<(String, String)>,
}

impl PkgInfo {
    /// Every `.PKGINFO` member counts, as libalpm parses each it meets.
    pub fn of(entries: &[Entry]) -> Self {
        let mut info = Self::default();
        let members = entries.iter().filter(|entry| entry.path == ".PKGINFO");
        for text in members.filter_map(|entry| entry.text.as_deref()) {
            info.read(&String::from_utf8_lossy(text));
        }
        info
    }

    fn read(&mut self, text: &str) {
        for line in text.split('\n').filter(|line| !line.starts_with('#')) {
            let Some((key, rest)) = line.split_once(' ') else {
                continue;
            };
            let Some(value) = rest.strip_prefix("= ") else {
                continue;
            };
            // libalpm compares C strings.
            let (key, value) = (before_nul(key), before_nul(value));
            match key {
                "pkgname" => self.names.push(value.into()),
                "provides" | "conflict" | "replaces" => {
                    self.claims.push((key.into(), value.into()));
                }
                _ => (),
            }
        }
    }
}

fn before_nul(text: &str) -> &str {
    text.split_once('\0').map_or(text, |(start, _)| start)
}

/// What the recipe said the package base builds, as it was before the build.
pub struct Declared<'a> {
    pub base: &'a str,
    /// Empty without a `.SRCINFO`.
    pub names: &'a [String],
}

impl Declared<'_> {
    fn holds(&self, name: &str) -> bool {
        let debug = name.strip_suffix("-debug") == Some(self.base);
        self.names.is_empty() || debug || self.names.iter().any(|declared| declared == name)
    }
}

/// `listed` is the name in the archive's file name, which paru goes by.
pub fn faults(info: &PkgInfo, listed: Option<&str>) -> Option<String> {
    match info.names.as_slice() {
        [name] if Some(name.as_str()) == listed => None,
        [name] => Some(format!(
            "it installs as {name:?} under a file name for {:?}",
            listed.unwrap_or_default()
        )),
        names => Some(format!("it has {} names, expected one", names.len())),
    }
}

pub fn judge(info: &PkgInfo, declared: &Declared<'_>, found: &mut Found) {
    let Some(name) = info.names.last() else {
        return;
    };
    if !declared.holds(name) {
        undeclared(name, declared, found);
    }
    claims(info, name, found);
}

fn undeclared(name: &str, declared: &Declared<'_>, found: &mut Found) {
    let what = "installs under a name the recipe does not declare";
    let evidence = format!("declared: {}", declared.names.join(" "));
    let mut fresh = Found::new(&found.package);
    fresh.add(Level::Suspicious, "package-name", what, name, &evidence);
    for mut finding in fresh.report().findings {
        // The answer digest leaves .SRCINFO, where the names are, out.
        finding.exact_only = true;
        found.push(finding);
    }
}

/// `foo` and `foo-git` may both stand for `foo`; others are asked about.
fn claims(info: &PkgInfo, name: &str, found: &mut Found) {
    let claimed: Vec<String> = info
        .claims
        .iter()
        .filter(|(_, value)| takes_place(name, value))
        .map(|(key, value)| format!("{key} = {value}"))
        .collect();
    if claimed.is_empty() {
        return;
    }
    let what = "claims the place of a system package";
    let evidence = claimed.join(", ");
    found.add(
        Level::Suspicious,
        "claims-system-package",
        what,
        name,
        &evidence,
    );
}

fn takes_place(name: &str, value: &str) -> bool {
    let target = value.split(['<', '>', '=', ':']).next().unwrap_or_default();
    let variant = name == target || name.starts_with(&format!("{target}-"));
    CORE.contains(&target) && !variant
}

#[cfg(test)]
#[path = "pkginfo_tests.rs"]
mod tests;
