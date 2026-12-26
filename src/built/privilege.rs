//! Files that give whoever runs them more rights. One the installed version of
//! the package already has in the same way is only mentioned.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::finding::{Found, Level, content};
use super::installed::Installed;
use crate::archive::{Entry, Kind, hex};

const SETUID: u32 = 0o4000;
const SETGID: u32 = 0o2000;
/// Ids of the people on a system, as opposed to its services.
const PEOPLE: std::ops::Range<u64> = 1000..65534;

pub struct Privilege<'a> {
    pub installed: &'a dyn Installed,
}

impl Privilege<'_> {
    /// `data` is the file the entry gives its mode to: itself, or what a hard
    /// link names.
    pub fn judge(&self, entry: &Entry, data: &Entry, found: &mut Found) {
        owner(entry, data, found);
        match entry.kind {
            Kind::File | Kind::Hardlink => {
                self.bits(entry, data, found);
                self.attributes(entry, data, found);
                writable(entry, data, found);
            }
            Kind::Directory => open_directory(entry, found),
            Kind::Symlink => (),
        }
    }

    fn bits(&self, entry: &Entry, data: &Entry, found: &mut Found) {
        let special = entry.mode & (SETUID | SETGID);
        if special == 0 {
            return;
        }
        let (id, what) = match special & SETUID {
            0 => ("setgid", "runs with its group's rights (setgid)"),
            _ => ("setuid", "runs with its owner's rights (setuid)"),
        };
        if self.had_bits(&found.package, entry, special) {
            let kept = "keeps a setuid or setgid file of the installed version";
            return found.notice(id, kept, &entry.path);
        }
        let (mode, uid, gid) = (entry.mode, entry.uid, entry.gid);
        let evidence = format!("mode {mode:o}, owner {uid}:{gid}, {}", content(data));
        found.add(Level::Suspicious, id, what, &entry.path, &evidence);
    }

    /// Whether the installed file already grants all the new one would.
    fn had_bits(&self, package: &str, entry: &Entry, special: u32) -> bool {
        let path = on_system(entry);
        if !self.installed.owns(package, &path) {
            return false;
        }
        let Some(old) = self.installed.status(&path) else {
            return false;
        };
        let same_user = special & SETUID == 0 || old.uid == entry.uid;
        let same_group = special & SETGID == 0 || old.gid == entry.gid;
        entry.mode & !old.mode == 0 && same_user && same_group
    }

    fn attributes(&self, entry: &Entry, data: &Entry, found: &mut Found) {
        let capabilities: Vec<&[u8]> = entry
            .xattrs
            .iter()
            .filter(|(name, _)| name == "security.capability")
            .map(|(_, value)| value.as_slice())
            .collect();
        if !capabilities.is_empty() {
            self.capability(entry, data, &capabilities, found);
        }
        for (name, value) in &entry.xattrs {
            if name != "security.capability" && !name.starts_with("user.") {
                let evidence = format!(
                    "{} = {}",
                    crate::archive::shown(name.as_bytes()),
                    hex(value)
                );
                let what = "carries an attribute that changes access";
                found.add(Level::Suspicious, "attribute", what, &entry.path, &evidence);
            }
        }
    }

    fn capability(&self, entry: &Entry, data: &Entry, values: &[&[u8]], found: &mut Found) {
        let path = on_system(entry);
        let old = self.installed.capability(&path);
        let kept = self.installed.owns(&found.package, &path)
            && old.is_some_and(|old| values.iter().all(|value| *value == old));
        if kept {
            let what = "keeps file capabilities of the installed version";
            return found.notice("capability", what, &entry.path);
        }
        let values: Vec<String> = values.iter().map(|value| hex(value)).collect();
        let evidence = format!("{}, {}", values.join(" "), content(data));
        let what = "gets file capabilities";
        found.add(
            Level::Suspicious,
            "capability",
            what,
            &entry.path,
            &evidence,
        );
    }
}

/// The absolute path the member is installed at.
fn on_system(entry: &Entry) -> PathBuf {
    let name = entry.raw.strip_suffix(b"/").unwrap_or(&entry.raw);
    Path::new("/").join(OsStr::from_bytes(name))
}

fn owner(entry: &Entry, data: &Entry, found: &mut Found) {
    if PEOPLE.contains(&entry.uid) || PEOPLE.contains(&entry.gid) {
        let evidence = format!("owner {}:{}, {}", entry.uid, entry.gid, content(data));
        let what = "belongs to a user account, not to the system";
        found.add(Level::Suspicious, "owner", what, &entry.path, &evidence);
    }
}

fn writable(entry: &Entry, data: &Entry, found: &mut Found) {
    if entry.mode & 0o002 != 0 {
        let what = "can be changed by any user";
        found.add(
            Level::Suspicious,
            "world-writable",
            what,
            &entry.path,
            &content(data),
        );
    }
}

fn open_directory(entry: &Entry, found: &mut Found) {
    if entry.mode & 0o1002 == 0o002 {
        found.notice(
            "open-directory",
            "lets any user add and remove files in",
            &entry.path,
        );
    }
}

#[cfg(test)]
#[path = "privilege_tests.rs"]
mod tests;
