//! What code outside reads in the clone after a call: `.git`, which the sandbox
//! never sees, and the recipe's files, which must still be plain files. A link,
//! pipe or directory there would be followed, or hang, outside.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::bwrap::GitEntry;
use crate::sanitize::printable;

/// Read by paru or by the next run's checks even when missing at first.
const ALWAYS: [&str; 2] = ["PKGBUILD", ".SRCINFO"];

#[derive(Debug)]
pub struct Guard {
    clone: PathBuf,
    git: GitEntry,
    /// bwrap makes an empty `.git` to hide, which must go again.
    git_was_missing: bool,
    /// Relative paths that are plain files, or not there.
    plain: Vec<PathBuf>,
}

impl Guard {
    /// `recipe` are the recipe's files as they were before any of it ran.
    pub fn before(clone: &Path, recipe: &[String]) -> io::Result<Self> {
        let (git, git_was_missing) = git_entry(&clone.join(".git"))?;
        let mut wanted: BTreeSet<PathBuf> = ALWAYS.iter().map(PathBuf::from).collect();
        wanted.extend(recipe.iter().map(PathBuf::from));
        wanted.extend(top_files(clone)?);
        let mut plain = Vec::new();
        for path in wanted {
            if offender(clone, &path)?.is_none() {
                plain.push(path);
            }
        }
        Ok(Self {
            clone: clone.to_path_buf(),
            git,
            git_was_missing,
            plain,
        })
    }

    pub fn git(&self) -> GitEntry {
        self.git
    }

    /// Removes what took a plain file's place, and says so.
    pub fn after(&self) -> io::Result<()> {
        if self.git_was_missing {
            remove_empty(&self.clone.join(".git"))?;
        }
        let mut changed = Vec::new();
        for path in &self.plain {
            if let Some(found) = offender(&self.clone, path)? {
                remove(&found)?;
                changed.push(printable(&path.display().to_string()));
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "recipe code turned {} into something other than a file",
            changed.join(", ")
        )))
    }
}

fn git_entry(git: &Path) -> io::Result<(GitEntry, bool)> {
    let found = match fs::symlink_metadata(git) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((GitEntry::Directory, true));
        }
        Err(error) => return Err(error),
    };
    if found.is_dir() {
        return Ok((GitEntry::Directory, false));
    }
    if found.is_file() {
        return Ok((GitEntry::File, false));
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "cannot isolate: {} is a link, expected a directory or none",
            git.display()
        ),
    ))
}

fn top_files(clone: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(clone)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            files.push(PathBuf::from(entry.file_name()));
        }
    }
    Ok(files)
}

/// The first part of `path` that is not what a plain file needs, without
/// following links.
fn offender(clone: &Path, path: &Path) -> io::Result<Option<PathBuf>> {
    let mut at = clone.to_path_buf();
    let mut parts = path.components().peekable();
    while let Some(Component::Normal(part)) = parts.next() {
        at.push(part);
        let found = match fs::symlink_metadata(&at) {
            Ok(found) => found,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let fits = if parts.peek().is_some() {
            found.is_dir()
        } else {
            found.is_file()
        };
        if !fits {
            return Ok(Some(at));
        }
    }
    Ok(None)
}

fn remove(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn remove_empty(git: &Path) -> io::Result<()> {
    match fs::remove_dir(git) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        outcome => outcome,
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
