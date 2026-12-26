//! Whether there is a reason to doubt that a recipe's programs come from where
//! it says, and on what the answer rests. A message never claims more than
//! that: a recipe naming its own download place proves nothing.

use std::collections::BTreeSet;

use crate::verdict::Finding;

use super::arch::ArchPackage;
use super::finding::suspicious;
use super::url::{self, Place};

/// Marks a signing key among the places of an accepted version.
const KEY: &str = "key:";

#[derive(Debug, Default)]
pub struct Identity {
    pub programs: BTreeSet<Place>,
    pub keys: BTreeSet<String>,
    /// Places and keys of the version installed before, if any.
    pub accepted: BTreeSet<String>,
    pub arch: Option<ArchPackage>,
    /// The places that entered the recipe in the last 90 days.
    pub added: BTreeSet<Place>,
    /// The recipe's `url=`.
    pub home: Option<Place>,
    /// Whether the package entered the AUR less than 30 days ago.
    pub recent: bool,
}

impl Identity {
    /// What to remember once this version is installed.
    pub fn origins(&self) -> Vec<String> {
        let places = self.programs.iter().map(ToString::to_string);
        let keys = self.keys.iter().map(|key| format!("{KEY}{key}"));
        places.chain(keys).collect()
    }

    pub fn doubts(&self) -> Vec<Finding> {
        if self.programs.is_empty() {
            return Vec::new();
        }
        if !self.accepted.is_empty() {
            return self.changed().into_iter().collect();
        }
        self.programs.iter().filter_map(|p| self.doubt(p)).collect()
    }

    /// Against the version installed before: any new place or key, or a
    /// dropped key.
    fn changed(&self) -> Option<Finding> {
        let now: BTreeSet<String> = self.origins().into_iter().collect();
        let moved = now.difference(&self.accepted).any(|one| !is_key(one));
        if !moved && keys(&now) == keys(&self.accepted) {
            return None;
        }
        let message = if moved {
            "the download origin is not the one of the version installed before"
        } else {
            "the signing keys are not those of the version installed before"
        };
        let join = |all: &BTreeSet<String>| all.iter().cloned().collect::<Vec<_>>().join(", ");
        let detail = format!("before: {}; now: {}", join(&self.accepted), join(&now));
        Some(suspicious("origin-changed", message.into(), Some(detail)))
    }

    /// The first reason against `place`, for a package not installed before.
    fn doubt(&self, place: &Place) -> Option<Finding> {
        let arch = self.arch_home();
        if arch.as_ref().is_some_and(|(_, home)| home.covers(place)) {
            return None;
        }
        let another = |home: &Place| home.other_account(place) == Some(true);
        if let Some((name, home)) = arch.filter(|(_, home)| another(home)) {
            let message = format!(
                "Arch's own package {name} names {home} as its home, \
                 but this downloads from {place}"
            );
            return Some(suspicious("origin-arch", message, None));
        }
        self.outside_home(place).or_else(|| self.too_fresh(place))
    }

    /// A repository as home leaves no doubt about where its files are.
    fn outside_home(&self, place: &Place) -> Option<Finding> {
        let outside = |home: &&Place| matches!(home, Place::Repo { .. }) && !home.covers(place);
        let home = self.home.as_ref().filter(outside)?;
        let message = format!(
            "the recipe's url= names the repository {home}, \
             but the download comes from {place}"
        );
        Some(suspicious("origin-outside-home", message, None))
    }

    /// Nobody has had the time to notice a new origin or a new package.
    fn too_fresh(&self, place: &Place) -> Option<Finding> {
        if self.added.contains(place) {
            let message =
                format!("the recipe started downloading from {place} less than 90 days ago");
            return Some(suspicious("origin-added", message, None));
        }
        let message = format!(
            "nothing shows that {place} is where this program comes from, \
             and the package is less than 30 days old in the AUR"
        );
        self.recent
            .then(|| suspicious("origin-recent", message, None))
    }

    fn arch_home(&self) -> Option<(&str, Place)> {
        let arch = self.arch.as_ref()?;
        Some((&arch.name, url::parse(&arch.url)?.place()))
    }

    /// On what the download place rests, for a note without any doubt.
    pub fn basis(&self) -> String {
        if !self.accepted.is_empty() {
            return "the same origin as the version installed before".into();
        }
        let all = |home: &Place| self.programs.iter().all(|p| home.covers(p));
        match self.arch_home() {
            Some((name, home)) if all(&home) => {
                format!("the home that Arch's own package {name} names")
            }
            Some((name, home)) => format!(
                "{}; Arch's own package {name} names {home} instead",
                self.own_word()
            ),
            None => self.own_word(),
        }
    }

    /// What rests on the recipe alone.
    fn own_word(&self) -> String {
        let all = |home: &Place| self.programs.iter().all(|p| home.covers(p));
        let unconfirmed = "nothing independent of the recipe confirms it is the program's own";
        match &self.home {
            Some(home) if all(home) => format!("named by the recipe's own url=; {unconfirmed}"),
            Some(home) => format!("url= names {home} instead; {unconfirmed}"),
            None => unconfirmed.into(),
        }
    }
}

fn is_key(origin: &str) -> bool {
    origin.starts_with(KEY)
}

fn keys(origins: &BTreeSet<String>) -> Vec<&String> {
    origins.iter().filter(|origin| is_key(origin)).collect()
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
