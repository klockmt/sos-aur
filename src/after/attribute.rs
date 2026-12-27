//! Which changed entries are told. One is left out only when pacman's records
//! show that it is what a package installed during the run shipped. Code
//! running as root can forge those records.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::diff::{self, Change};
use super::finding::{Finding, Owner};
use super::item::{Content, Item, Kind};
use super::mtree::{self, Shipped};
use super::pacman::{Pacman, name_of};
use super::places::{Subject, subject_of};
use super::snapshot::{Snapshot, Sources, real_name};
use super::traur_hook;
use super::walk;
use crate::runner::Runner;

/// What the gate knows of the run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Run {
    /// Names of the AUR packages it let paru install.
    pub aur: BTreeSet<String>,
    /// Package bases it decided on.
    pub decided: BTreeSet<String>,
    /// Package bases whose record it stored a yes in.
    pub answered: BTreeMap<String, States>,
}

/// What a record let through, oldest first: before the run's first yes in it,
/// then after each one.
pub type States = Vec<[u8; 32]>;

/// The two snapshots, and pacman's records to explain their differences with.
pub struct Comparison<'a> {
    pub sources: &'a Sources,
    pub runner: &'a dyn Runner,
    pub before: &'a Snapshot,
    pub after: &'a Snapshot,
    pub run: &'a Run,
    /// Database entries installed, upgraded or reinstalled in between.
    pub fresh: BTreeSet<String>,
    manifests: RefCell<BTreeMap<String, Rc<BTreeMap<PathBuf, Shipped>>>>,
}

impl<'a> Comparison<'a> {
    pub fn new(
        sources: &'a Sources,
        runner: &'a dyn Runner,
        before: &'a Snapshot,
        after: &'a Snapshot,
        run: &'a Run,
    ) -> Self {
        let fresh = changed_entries(before, after);
        Self {
            sources,
            runner,
            before,
            after,
            run,
            fresh,
            manifests: RefCell::default(),
        }
    }

    pub fn pacman(&self) -> &Pacman {
        &self.sources.pacman
    }

    pub fn entries(&self) -> Vec<Finding> {
        let records = self.sources.records();
        let changes: Vec<Change> = diff::changes(&self.before.items, &self.after.items)
            .into_iter()
            // Stored answers are compared by what they let through.
            .filter(|change| !is_record(records.as_deref(), &change.path))
            .collect();
        let listed = self.still_listed(&changes);
        self.told(changes, &listed)
    }

    /// A link that is told speaks for what is behind it. A silent one does
    /// not: a script can write there. In path order the link comes first.
    fn told(&self, changes: Vec<Change>, listed: &BTreeMap<PathBuf, String>) -> Vec<Finding> {
        let mut links: Vec<PathBuf> = Vec::new();
        let mut told = Vec::new();
        for change in changes {
            if links.iter().any(|link| change.path.starts_with(link)) {
                continue;
            }
            let link = change.moves_a_link().then(|| change.path.clone());
            if let Some(finding) = self.entry(change, listed) {
                links.extend(link);
                told.push(finding);
            }
        }
        told
    }

    /// The owners of the paths that are gone.
    fn still_listed(&self, changes: &[Change]) -> BTreeMap<PathBuf, String> {
        let gone = changes
            .iter()
            .filter(|change| change.after.is_none())
            .map(|change| change.path.clone())
            .collect();
        // An unreadable list leaves them to what they were before.
        self.pacman()
            .owners(&self.after.installed, &gone)
            .unwrap_or_default()
    }

    fn entry(&self, change: Change, listed: &BTreeMap<PathBuf, String>) -> Option<Finding> {
        let subject = subject_of(&self.after.watched, &change.path);
        if closed(change.before.as_ref()) || closed(change.after.as_ref()) {
            return (!self.created_empty(&change))
                .then(|| self.inside_closed(subject, change.path));
        }
        if subject == Subject::Accounts && self.is_password_file(&change.path) {
            return Some(Finding::PasswordFile(change.path));
        }
        if self.expected(subject, &change) {
            return None;
        }
        let owner = self.whose(&change, listed)?;
        Some(Finding::Entry {
            subject,
            change,
            owner,
        })
    }

    /// `None` when pacman put it there or took it away.
    fn whose(&self, change: &Change, listed: &BTreeMap<PathBuf, String>) -> Option<Owner> {
        match &change.after {
            Some(item) => self.owner(&change.path, item),
            None => self.owner_of_gone(&change.path, listed),
        }
    }

    /// Changes of no interest, whoever owns them.
    fn expected(&self, subject: Subject, change: &Change) -> bool {
        subject == Subject::Accounts && self.told_as_accounts(change)
            || self.is_passing(&change.path)
    }

    fn owner(&self, path: &Path, item: &Item) -> Option<Owner> {
        let listed = self.as_listed(path);
        match self.after.owners.get(&listed) {
            Some(entry) if self.fresh.contains(entry) => {
                let shipped = self.shipped(entry, &listed, path, item);
                (!shipped).then(|| Owner::Altered(name_of(entry).into()))
            }
            Some(entry) => Some(Owner::Untouched(name_of(entry).into())),
            None => (!self.left_by_pacman(path, item)).then_some(Owner::Nobody),
        }
    }

    /// The name a package lists `path` under, when it was read through a link.
    fn as_listed(&self, path: &Path) -> PathBuf {
        if self.after.owners.contains_key(path) {
            return path.into();
        }
        let owned = real_name(path).filter(|real| self.after.owners.contains_key(real));
        owned.unwrap_or_else(|| path.into())
    }

    fn owner_of_gone(&self, path: &Path, listed: &BTreeMap<PathBuf, String>) -> Option<Owner> {
        if let Some(entry) = listed.get(path) {
            return Some(Owner::Untouched(name_of(entry).into()));
        }
        let Some(entry) = self.before.owners.get(path) else {
            return Some(Owner::Nobody);
        };
        // pacman takes a file away only with its package, or when replacing it.
        let stayed = self.after.installed.contains_key(entry) && !self.fresh.contains(entry);
        stayed.then(|| Owner::Untouched(name_of(entry).into()))
    }

    /// The `.pacnew` and `.pacsave` files pacman writes beside configuration.
    fn left_by_pacman(&self, path: &Path, item: &Item) -> bool {
        let Some(name) = path.to_str() else {
            return false;
        };
        if let Some(beside) = name.strip_suffix(".pacnew").map(Path::new) {
            let owner = self.after.owners.get(beside);
            return owner.is_some_and(|entry| {
                self.fresh.contains(entry) && self.shipped(entry, beside, path, item)
            });
        }
        let saved = name.strip_suffix(".pacsave").map(Path::new);
        saved
            .and_then(|old| self.before.items.get(old))
            .is_some_and(|old| old.kind == item.kind)
    }

    /// Whether `item`, read at `at`, is what `entry` shipped for `path`.
    fn shipped(&self, entry: &str, path: &Path, at: &Path, item: &Item) -> bool {
        let manifest = self.manifest(entry);
        let Some(shipped) = manifest.get(path) else {
            return false;
        };
        if (item.uid, item.gid) != (shipped.uid, shipped.gid) {
            return false;
        }
        match &item.kind {
            Kind::File(content) => {
                shipped.kind == "file"
                    && item.mode == shipped.mode
                    && hex(content, at).is_some_and(|hash| {
                        hash == shipped.sha256 || traur_hook::only_set(at, &hash, &shipped.sha256)
                    })
            }
            Kind::Link { to, .. } => shipped.kind == "link" && *to == shipped.link,
            Kind::Dir => shipped.kind == "dir" && item.mode == shipped.mode,
            Kind::Closed(_) | Kind::Special => false,
        }
    }

    /// An unreadable manifest shows nothing as shipped.
    fn manifest(&self, entry: &str) -> Rc<BTreeMap<PathBuf, Shipped>> {
        if let Some(known) = self.manifests.borrow().get(entry) {
            return Rc::clone(known);
        }
        let path = self.pacman().manifest(entry);
        let read = mtree::read(self.runner, &path, &self.pacman().root);
        let read = Rc::new(read.unwrap_or_default());
        let mut manifests = self.manifests.borrow_mut();
        manifests.insert(entry.into(), Rc::clone(&read));
        read
    }

    /// A new closed directory that still has the time its package gave it:
    /// pacman keeps that time, and anything put in later moves it.
    fn created_empty(&self, change: &Change) -> bool {
        let (None, Some(item)) = (&change.before, &change.after) else {
            return false;
        };
        let Kind::Closed(stamp) = &item.kind else {
            return false;
        };
        let owner = self.after.owners.get(&change.path);
        let Some(entry) = owner.filter(|entry| self.fresh.contains(*entry)) else {
            return false;
        };
        let manifest = self.manifest(entry);
        manifest.get(&change.path).is_some_and(|shipped| {
            shipped.kind == "dir"
                && (item.mode, item.uid, item.gid) == (shipped.mode, shipped.uid, shipped.gid)
                && stamp.modified.0 == shipped.time
        })
    }

    fn inside_closed(&self, subject: Subject, path: PathBuf) -> Finding {
        let ships = self
            .fresh
            .iter()
            .filter(|entry| {
                let listed = self.pacman().listed(entry);
                listed
                    .iter()
                    .any(|file| file != &path && file.starts_with(&path))
            })
            .map(|entry| name_of(entry).into())
            .collect();
        Finding::Closed {
            subject,
            path,
            ships,
        }
    }

    /// `passwd` and `group` whose mode and owner stayed.
    fn told_as_accounts(&self, change: &Change) -> bool {
        let system = &self.sources.layout.system;
        let listed = ["etc/passwd", "etc/group"].map(|name| system.join(name));
        let rights = |item: &Option<Item>| item.as_ref().map(|i| (i.mode, i.uid, i.gid));
        listed.contains(&change.path) && rights(&change.before) == rights(&change.after)
    }

    fn is_password_file(&self, path: &Path) -> bool {
        let system = &self.sources.layout.system;
        path == system.join("etc/shadow") || path == system.join("etc/gshadow")
    }

    /// Sessions and tools make transient scopes and services all the time; a
    /// timer is how something is left to run later.
    fn is_passing(&self, path: &Path) -> bool {
        let transient = self.sources.layout.system.join("run/systemd/transient");
        path.parent() == Some(&*transient) && path.extension().is_none_or(|end| end != "timer")
    }
}

/// The packages installed or installed again between the two.
fn changed_entries(before: &Snapshot, after: &Snapshot) -> BTreeSet<String> {
    let installed = after.installed.iter();
    installed
        .filter(|(entry, stamp)| before.installed.get(*entry) != Some(*stamp))
        .map(|(entry, _)| entry.clone())
        .collect()
}

/// A record file directly in sos-aur's records directory.
fn is_record(records: Option<&Path>, path: &Path) -> bool {
    path.parent() == records && path.extension().is_some_and(|end| end == "json")
}

fn closed(item: Option<&Item>) -> bool {
    matches!(item.map(|item| &item.kind), Some(Kind::Closed(_)))
}

fn hex(content: &Content, path: &Path) -> Option<String> {
    let hash = match content {
        Content::Hash(hash) => *hash,
        Content::Stamp(_) => walk::hash(path, u64::MAX).ok()??,
        Content::Sealed(_) => return None,
    };
    Some(hash.iter().map(|byte| format!("{byte:02x}")).collect())
}
