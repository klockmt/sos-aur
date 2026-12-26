//! What programs find where a link stands. A link where something is read is
//! judged as what it leads to, under the link's own path: a linked directory as
//! the files in it, a linked file as a copy of it.

use std::collections::{BTreeMap, BTreeSet};

use super::files::{is_dkms, target};
use super::finding::Level;
use super::{place, rules, units};
use crate::archive::{Entry, Kind};

/// Links followed for one path, and linked directories inside one another.
const DEPTH: usize = 8;
/// Far more than any real package needs.
const COPIES: usize = 4096;
const MODULES: &str = "usr/lib/modules/";

/// The archive as programs see it through its links.
#[derive(Default)]
pub struct Followed {
    /// What stands at a link's path, or below it.
    pub copies: Vec<Entry>,
    /// Links judged through their copies only.
    pub replaced: BTreeSet<String>,
    /// Members whose text the copies carry.
    pub sources: BTreeSet<String>,
    /// Links to something the package does not hold, with what they say.
    pub leaving: BTreeMap<String, String>,
    /// Where following stopped for being too much.
    pub cut: Option<String>,
}

/// A link not yet followed: where it is seen, and where it really is.
struct Pending<'a> {
    seen: String,
    real: String,
    link: &'a Entry,
    depth: usize,
}

enum Target<'a> {
    File(&'a Entry),
    Directory,
}

pub struct Links<'a> {
    members: BTreeMap<String, &'a Entry>,
}

impl<'a> Links<'a> {
    pub fn new(entries: &'a [Entry]) -> Self {
        let installed = entries.iter().filter(|entry| !entry.path.starts_with('.'));
        let members = installed.map(|entry| (place::resolved(&entry.path), entry));
        Self {
            members: members.collect(),
        }
    }

    /// Where `path` ends up after the links the package itself makes. `None`
    /// when that leaves the root or goes in circles.
    pub fn resolve(&self, path: &str) -> Option<String> {
        let mut path = path.to_string();
        for _ in 0..DEPTH {
            let Some((at, link)) = self.first_link(&path) else {
                return Some(path);
            };
            let rest = &path[at.len()..];
            let to = match link.kind {
                Kind::Hardlink => place::resolved(&link.link),
                _ => target(&at, &link.link)?,
            };
            path = format!("{to}{rest}");
        }
        None
    }

    fn first_link(&self, path: &str) -> Option<(String, &'a Entry)> {
        let ends = path.match_indices('/').map(|(at, _)| at);
        ends.chain([path.len()]).find_map(|end| {
            let entry = self.members.get(&path[..end])?;
            is_link(entry).then(|| (path[..end].into(), *entry))
        })
    }

    pub fn follow(&self) -> Followed {
        let mut followed = Followed::default();
        let links = self.members.iter().filter(|(_, entry)| is_link(entry));
        let mut queue: Vec<Pending<'a>> = links
            .map(|(path, link)| Pending {
                seen: path.clone(),
                real: path.clone(),
                link,
                depth: 0,
            })
            .collect();
        while let Some(next) = queue.pop() {
            if followed.copies.len() > COPIES || next.depth > DEPTH {
                followed.cut = Some(next.seen);
                break;
            }
            self.take(next, &mut followed, &mut queue);
        }
        followed
    }

    fn take(&self, next: Pending<'a>, followed: &mut Followed, queue: &mut Vec<Pending<'a>>) {
        let Pending {
            seen, real, link, ..
        } = next;
        // A link that enables a unit means its name, not what it leads to.
        if !watched(&seen) || link.link == "/dev/null" || units::enables(&seen) {
            return;
        }
        let to = self.resolve(&real);
        match to.as_deref().and_then(|to| self.found(to)) {
            Some(Target::File(file)) => followed.copy(seen, to.unwrap_or_default(), file),
            Some(Target::Directory) => {
                let to = to.unwrap_or_default();
                self.expand(&seen, &to, next.depth, followed, queue);
            }
            None if to.as_deref() == Some("dev/null") => (),
            None => {
                if asks_when_leaving(&seen, to.as_deref()) {
                    followed.leaving.insert(seen, link.link.clone());
                }
            }
        }
    }

    fn found(&self, path: &str) -> Option<Target<'a>> {
        match self.members.get(path) {
            Some(entry) if entry.kind == Kind::File => Some(Target::File(entry)),
            Some(entry) => (entry.kind == Kind::Directory).then_some(Target::Directory),
            None => self.below(path).next().map(|_| Target::Directory),
        }
    }

    fn below(&self, directory: &str) -> impl Iterator<Item = (&String, &&'a Entry)> {
        let prefix = format!("{directory}/");
        let from = self.members.range(prefix.clone()..);
        from.take_while(move |(path, _)| path.starts_with(&prefix))
    }

    /// The members of the directory `to`, as seen at `seen`.
    fn expand(
        &self,
        seen: &str,
        to: &str,
        depth: usize,
        followed: &mut Followed,
        queue: &mut Vec<Pending<'a>>,
    ) {
        for (real, member) in self.below(to).take(COPIES + 1) {
            let at = format!("{seen}{}", &real[to.len()..]);
            if !watched(&at) || member.kind == Kind::Directory {
                continue;
            }
            if member.kind == Kind::File {
                followed.copy(at, real.clone(), member);
                continue;
            }
            followed.copies.push(moved(member, &at, self.resolve(real)));
            queue.push(Pending {
                seen: at,
                real: real.clone(),
                link: member,
                depth: depth + 1,
            });
        }
    }
}

impl Followed {
    fn copy(&mut self, seen: String, source: String, file: &Entry) {
        let mut copy = file.clone();
        copy.path.clone_from(&seen);
        self.copies.push(copy);
        self.replaced.insert(seen);
        self.sources.insert(source);
    }
}

pub fn is_link(entry: &Entry) -> bool {
    matches!(entry.kind, Kind::Symlink | Kind::Hardlink)
}

/// A link as seen elsewhere keeps leading where it led from its own place.
fn moved(link: &Entry, seen: &str, leads: Option<String>) -> Entry {
    let mut copy = link.clone();
    copy.path = seen.into();
    if let Some(to) = leads {
        copy.link = format!("/{to}");
        copy.kind = Kind::Symlink;
    }
    copy
}

/// Whether anything reads `path`, or something in it.
fn watched(path: &str) -> bool {
    place::route_of(path).is_some()
        || rules::rule_of(path).is_some()
        || units::below(path).is_some()
        || path.starts_with(MODULES)
        || is_dkms(path)
        || is_dkms(&format!("{path}/dkms.conf"))
        || place::leads_to(path)
}

/// Whether a link to outside the package leaves something unseen that nothing
/// else asks about.
fn asks_when_leaving(seen: &str, to: Option<&str>) -> bool {
    let asked = place::route_of(seen).is_some_and(|route| route.level >= Level::Suspicious);
    let unread = rules::rule_of(seen).is_some() || is_dkms(seen);
    // Kernel headers link out of the module tree.
    if asked || unread || seen.starts_with(MODULES) {
        return false;
    }
    let directory =
        place::holds(seen) || units::holds_units(seen) || is_dkms(&format!("{seen}/dkms.conf"));
    // A file elsewhere that is read where it is gets judged there.
    directory || to.is_none_or(|to| !watched(to))
}

#[cfg(test)]
#[path = "links_tests.rs"]
mod tests;
