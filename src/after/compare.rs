//! Everything that differs between the two snapshots: entries, users, keys and
//! sos-aur's own records.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::accounts::AccountChange;
use super::attribute::{Comparison, States};
use super::finding::Finding;
use super::pacman::name_of;
use super::snapshot::{Stored, grants};
use crate::record::Record;

/// Users and memberships declared by `sysusers.d` files, with the package.
#[derive(Debug, Default)]
struct Declared {
    users: BTreeMap<String, String>,
    members: BTreeMap<(String, String), String>,
}

/// In the order of the report.
pub fn findings(comparison: &Comparison<'_>) -> Vec<Finding> {
    let mut found = keys(comparison);
    found.extend(entries_beside(comparison, &found));
    add_accounts(comparison, &mut found);
    found.extend(stored(comparison));
    found.sort_by_key(Finding::subject);
    found
}

/// The entries, except the files already told for their new keys.
fn entries_beside(comparison: &Comparison<'_>, keys: &[Finding]) -> Vec<Finding> {
    let with_keys: BTreeSet<_> = keys
        .iter()
        .filter_map(|finding| match finding {
            Finding::Keys { path, .. } => Some(path),
            _ => None,
        })
        .collect();
    let entries = comparison.entries().into_iter();
    entries
        .filter(|finding| {
            !matches!(finding, Finding::Entry { change, .. } if with_keys.contains(&change.path))
        })
        .collect()
}

/// Told accounts, and no password lines that a declared user explains:
/// sysusers sets no password, any other change to users may hide one.
fn add_accounts(comparison: &Comparison<'_>, found: &mut Vec<Finding>) {
    let accounts = accounts(comparison);
    let declared = accounts.iter().all(
        |finding| matches!(finding, Finding::Account { declared_by, .. } if declared_by.is_some()),
    );
    let explained = declared && comparison.before.accounts != comparison.after.accounts;
    found.retain(|finding| !(explained && matches!(finding, Finding::PasswordFile(_))));
    found.extend(accounts);
}

/// The files that gained a key; other changes to them are told as entries.
fn keys(comparison: &Comparison<'_>) -> Vec<Finding> {
    let (before, after) = (&comparison.before.keys, &comparison.after.keys);
    after
        .iter()
        .filter_map(|(path, keys)| {
            let old = before.get(path).map(|keys| &keys.fingerprints);
            let added: Vec<String> = keys
                .fingerprints
                .iter()
                .filter(|print| old.is_none_or(|old| !old.contains(*print)))
                .cloned()
                .collect();
            (!added.is_empty()).then(|| Finding::Keys {
                path: path.clone(),
                added,
            })
        })
        .collect()
}

/// A repository package's own users are expected; an AUR package's are told.
fn accounts(comparison: &Comparison<'_>) -> Vec<Finding> {
    let declared = declared(comparison);
    let (before, after) = (&comparison.before.accounts, &comparison.after.accounts);
    let changes = before.changes(after);
    changes
        .into_iter()
        .filter_map(|change| {
            let declared_by = match declared.package(&change) {
                Some(name) if comparison.run.aur.contains(name) => Some(name.clone()),
                Some(_) => return None,
                None => None,
            };
            Some(Finding::Account {
                change,
                declared_by,
            })
        })
        .collect()
}

impl Declared {
    /// The package that declares a new user or membership. A user with root's
    /// rights is nobody's to declare.
    fn package(&self, change: &AccountChange) -> Option<&String> {
        match change {
            AccountChange::NewUser(user) if user.uid != 0 => self.users.get(&user.name),
            AccountChange::NewMember { group, user } => {
                self.members.get(&(group.clone(), user.clone()))
            }
            _ => None,
        }
    }
}

fn declared(comparison: &Comparison<'_>) -> Declared {
    let mut declared = Declared::default();
    let pacman = comparison.pacman();
    let dir = pacman.root.join("usr/lib/sysusers.d");
    for entry in &comparison.fresh {
        let files = pacman.listed(entry);
        for file in files.iter().filter(|file| file.parent() == Some(&*dir)) {
            declare(&mut declared, name_of(entry), file);
        }
    }
    declared
}

fn declare(declared: &mut Declared, package: &str, file: &Path) {
    // One that cannot be read declares nothing, so its users are told.
    let text = fs::read_to_string(file).unwrap_or_default();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words[..] {
            ["u" | "u!", user, ..] => {
                declared.users.insert(user.into(), package.into());
            }
            ["m", user, group, ..] => {
                let member = (group.into(), user.into());
                declared.members.insert(member, package.into());
            }
            _ => {}
        }
    }
}

/// Admitting a package writes what it is compared with, and grants nothing.
fn is_told(
    before: Option<&Stored>,
    after: Option<&Stored>,
    decided: bool,
    answered: Option<&States>,
) -> bool {
    // A yes given at our own question in this run is no news.
    let ours = |old, new| {
        answered.is_some_and(|states| states.last() == Some(&new) && states.contains(&old))
    };
    let unexplained = |old, new| old != new && !ours(old, new);
    match (before, after) {
        (Some(old), Some(new)) => {
            unexplained(old.grants, new.grants) || (!decided && old.trust != new.trust)
        }
        (None, Some(new)) => !decided || unexplained(grants(&Record::default()), new.grants),
        (Some(_), None) => true,
        (None, None) => false,
    }
}

/// An answer or an `allow` that appeared and was not given to this run, or a
/// record that was changed for a package this run did not decide on.
fn stored(comparison: &Comparison<'_>) -> Vec<Finding> {
    let Some(dir) = comparison.sources.records() else {
        return Vec::new();
    };
    let (before, after) = (&comparison.before.stored, &comparison.after.stored);
    let bases: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    bases
        .into_iter()
        .filter(|base| {
            let decided = comparison.run.decided.contains(*base);
            let answered = comparison.run.answered.get(*base);
            is_told(before.get(*base), after.get(*base), decided, answered)
        })
        .map(|base| Finding::Stored {
            base: base.clone(),
            path: dir.join(format!("{base}.json")),
        })
        .collect()
}

#[cfg(test)]
#[path = "compare_tests.rs"]
mod tests;
