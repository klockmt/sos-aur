//! The entries that differ between two snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::item::{Item, Kind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: PathBuf,
    pub before: Option<Item>,
    pub after: Option<Item>,
}

pub fn changes(before: &BTreeMap<PathBuf, Item>, after: &BTreeMap<PathBuf, Item>) -> Vec<Change> {
    let paths: BTreeSet<&PathBuf> = before.keys().chain(after.keys()).collect();
    let mut barriers: Vec<PathBuf> = Vec::new();
    let mut changes = Vec::new();
    // In path order a directory or link comes before what is read below it.
    for path in paths {
        let (old, new) = (before.get(path), after.get(path));
        if old == new || is_plain_dir(old, new) || below(&barriers, path) {
            continue;
        }
        if closed(new) && !closed(old) {
            barriers.push(path.clone());
        }
        changes.push(Change {
            path: path.clone(),
            before: old.cloned(),
            after: new.cloned(),
        });
    }
    changes
}

/// A directory that only appeared or went does nothing; its files are told.
fn is_plain_dir(old: Option<&Item>, new: Option<&Item>) -> bool {
    matches!(
        (old.map(|item| &item.kind), new.map(|item| &item.kind)),
        (None, Some(Kind::Dir)) | (Some(Kind::Dir), None)
    )
}

impl Change {
    /// A link that appeared, went or points elsewhere.
    pub fn moves_a_link(&self) -> bool {
        target(self.before.as_ref()) != target(self.after.as_ref())
    }
}

fn target(item: Option<&Item>) -> Option<&Path> {
    match &item?.kind {
        Kind::Link { to, .. } => Some(to),
        _ => None,
    }
}

fn closed(item: Option<&Item>) -> bool {
    matches!(item.map(|item| &item.kind), Some(Kind::Closed(_)))
}

/// A directory that closed speaks for what it held.
fn below(barriers: &[PathBuf], path: &Path) -> bool {
    barriers.iter().any(|barrier| path.starts_with(barrier))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::after::item::Content;

    fn item(kind: Kind) -> Item {
        Item {
            kind,
            mode: 0o644,
            uid: 0,
            gid: 0,
        }
    }

    fn file(byte: u8) -> Item {
        item(Kind::File(Content::Hash([byte; 32])))
    }

    fn link(to: &str) -> Item {
        item(Kind::Link {
            to: to.into(),
            file: None,
        })
    }

    fn items(list: &[(&str, Item)]) -> BTreeMap<PathBuf, Item> {
        list.iter()
            .map(|(path, item)| (path.into(), item.clone()))
            .collect()
    }

    fn differing(old: &[(&str, Item)], new: &[(&str, Item)]) -> Vec<String> {
        changes(&items(old), &items(new))
            .iter()
            .map(|change| change.path.display().to_string())
            .collect()
    }

    #[test]
    fn new_changed_and_removed_entries_differ_and_the_same_do_not() {
        let old = [("/a", file(1)), ("/b", file(1)), ("/c", file(1))];
        let new = [("/a", file(1)), ("/b", file(2)), ("/d", file(1))];
        assert_eq!(differing(&old, &new), ["/b", "/c", "/d"]);
    }

    #[test]
    fn a_mode_change_differs() {
        let mut setuid = file(1);
        setuid.mode = 0o4755;
        assert_eq!(differing(&[("/a", file(1))], &[("/a", setuid)]), ["/a"]);
        let mut open = item(Kind::Dir);
        open.mode = 0o777;
        assert_eq!(
            differing(&[("/d", item(Kind::Dir))], &[("/d", open)]),
            ["/d"]
        );
    }

    #[test]
    fn a_directory_alone_is_silent() {
        assert!(differing(&[], &[("/d", item(Kind::Dir))]).is_empty());
        assert!(differing(&[("/d", item(Kind::Dir))], &[]).is_empty());
    }

    #[test]
    fn a_directory_that_closed_stands_for_what_it_held() {
        let stamp = crate::after::item::Stamp {
            size: 0,
            inode: 0,
            modified: (0, 0),
            changed: (0, 0),
        };
        let old = [("/d", item(Kind::Dir)), ("/d/one", file(1))];
        let new = [("/d", item(Kind::Closed(stamp)))];
        assert_eq!(differing(&old, &new), ["/d"]);
    }

    #[test]
    fn a_link_moves_when_it_appears_goes_or_points_elsewhere() {
        let moved = |before: Option<Item>, after: Option<Item>| {
            let path = "/l".into();
            Change {
                path,
                before,
                after,
            }
            .moves_a_link()
        };
        assert!(moved(None, Some(link("/a"))) && moved(Some(link("/a")), None));
        assert!(moved(Some(link("/a")), Some(link("/b"))));
        assert!(!moved(Some(link("/a")), Some(link("/a"))));
        assert!(!moved(Some(file(1)), Some(file(2))));
    }
}
