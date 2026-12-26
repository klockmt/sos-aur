//! Scripts stored elsewhere that an install script, a hook or a link runs. A
//! payload moved out of `.INSTALL` into such a file is read all the same.

use std::collections::BTreeSet;
use std::path::Path;

use super::commands;
use super::finding::Found;
use super::place;
use super::script::{Scripts, When};
use crate::archive::{self, Contents, Entry, Kind};
use crate::runner::Runner;

/// The paths in the package that the install scripts and hooks name.
pub fn named<'a>(
    installs: impl Iterator<Item = &'a Entry>,
    scripts: &[&'a Entry],
) -> BTreeSet<String> {
    let hooks = scripts.iter().filter(|entry| entry.path.ends_with(".hook"));
    let mut named = BTreeSet::new();
    for entry in installs.chain(hooks.copied()) {
        let text = String::from_utf8_lossy(entry.text.as_deref().unwrap_or_default());
        let paths = commands::paths(&text);
        named.extend(paths.iter().map(|path| place::resolved(path)));
    }
    named
}

/// What is run that is not where it runs from: at install time the files the
/// install scripts and hooks name, later those links lead to.
pub struct Referenced {
    pub installing: BTreeSet<String>,
    pub linked: BTreeSet<String>,
}

impl Referenced {
    fn all(&self) -> BTreeSet<String> {
        self.installing.union(&self.linked).cloned().collect()
    }

    fn when(&self, path: &str) -> When {
        match self.installing.contains(&place::resolved(path)) {
            true => When::Installing,
            false => When::Later,
        }
    }
}

/// The files a named path stands for.
fn targets<'a>(entries: &'a [Entry], named: &BTreeSet<String>) -> Vec<&'a Entry> {
    let stored =
        |entry: &&Entry| entry.kind == Kind::File && named.contains(&place::resolved(&entry.path));
    entries.iter().filter(stored).collect()
}

/// Reads the archive once more when a named script was not kept the first time.
pub fn scan(
    referenced: &Referenced,
    path: &Path,
    contents: &Contents,
    runner: &dyn Runner,
    scripts: &mut Scripts<'_>,
    found: &mut Found,
) {
    let named = referenced.all();
    let kept = targets(&contents.entries, &named);
    let missing = kept.iter().any(|entry| entry.text.is_none());
    let wanted = |path: &str| named.contains(&place::resolved(path));
    let again = missing.then(|| archive::read(path, runner, &wanted));
    let read = again
        .as_ref()
        .map_or(kept, |read| targets(&read.entries, &named));
    for entry in read.into_iter().filter(|entry| is_script(entry)) {
        scripts.file(entry, referenced.when(&entry.path), found);
    }
}

fn is_script(entry: &Entry) -> bool {
    let text = entry.text.as_deref().unwrap_or_default();
    let named = [".sh", ".bash", ".py"]
        .iter()
        .any(|end| entry.path.ends_with(end));
    text.starts_with(b"#!") || named
}

#[cfg(test)]
#[path = "referenced_tests.rs"]
mod tests;
