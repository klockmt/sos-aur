//! Which files of a clone directory are the recipe.
//!
//! Everything git tracks is, wherever it lies and however it was modified: that
//! is all an AUR push can ship. An untracked file is too, unless it sits at the
//! top under a name makepkg itself writes: `src`, `pkg`, a built or source
//! package, or a remote source named in .SRCINFO. Without git, nothing is left
//! out, so a build changes the digest and the question comes back.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::git;
use crate::runner::Runner;
use crate::srcinfo;

const MAX_FILES: usize = 20_000;
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Paths relative to the clone, in a stable order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecipeFiles {
    /// What an AUR push can ship. Without git, everything.
    pub tracked: BTreeSet<PathBuf>,
    pub untracked: BTreeSet<PathBuf>,
}

impl RecipeFiles {
    pub fn all(&self) -> BTreeSet<PathBuf> {
        self.tracked.union(&self.untracked).cloned().collect()
    }
}

pub fn list(dir: &Path, runner: &dyn Runner) -> Result<RecipeFiles, String> {
    let has_git = dir
        .join(".git")
        .try_exists()
        .map_err(|error| format!("{}: {error}", dir.display()))?;
    let (files, downloads) = from_git(dir, runner, has_git)?;
    let skip = |name: &OsStr| {
        name == ".git"
            || downloads
                .as_ref()
                .is_some_and(|names| is_output(name, names))
    };
    let mut found = BTreeSet::new();
    walk(dir, Path::new(""), &skip, &mut found)
        .map_err(|error| format!("{}: {error}", dir.display()))?;
    Ok(split(files, found, has_git))
}

/// The tracked files and the names of the downloads, when git can tell.
fn from_git(
    dir: &Path,
    runner: &dyn Runner,
    has_git: bool,
) -> Result<(BTreeSet<PathBuf>, Option<Vec<String>>), String> {
    if !has_git {
        return Ok((BTreeSet::new(), None));
    }
    Ok((tracked(dir, runner)?, Some(downloads(dir)?)))
}

fn split(tracked: BTreeSet<PathBuf>, found: BTreeSet<PathBuf>, has_git: bool) -> RecipeFiles {
    if !has_git {
        return RecipeFiles {
            tracked: found,
            untracked: BTreeSet::new(),
        };
    }
    let untracked = found.difference(&tracked).cloned().collect();
    RecipeFiles { tracked, untracked }
}

fn tracked(dir: &Path, runner: &dyn Runner) -> Result<BTreeSet<PathBuf>, String> {
    let args = [OsStr::new("-C"), dir.as_os_str()];
    let args = args.into_iter().chain(["ls-files", "-z"].map(OsStr::new));
    let output = runner.run(&git::call(args, false, GIT_TIMEOUT))?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git ls-files in {}: {why}", dir.display()));
    }
    Ok(output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| PathBuf::from(OsStr::from_bytes(name)))
        .collect())
}

/// The file names makepkg downloads sources to.
fn downloads(dir: &Path) -> Result<Vec<String>, String> {
    let text = srcinfo::read(dir)?.unwrap_or_default();
    Ok(srcinfo::sources(&text).filter_map(download_name).collect())
}

/// makepkg's `get_filename` for a remote source; `None` for a local file.
fn download_name(source: &str) -> Option<String> {
    let (renamed, url) = match source.split_once("::") {
        Some((name, url)) => (Some(name), url),
        None => (None, source),
    };
    if !url.contains("://") && !url.starts_with("lp:") {
        return None;
    }
    Some(renamed.map_or_else(|| url_file_name(url), str::to_string))
}

fn url_file_name(url: &str) -> String {
    let scheme = url.split(['+', ':']).next().unwrap_or_default();
    let last = |text: &str| text.rsplit('/').next().unwrap_or_default().to_string();
    if !["git", "svn", "hg", "bzr", "lp"].contains(&scheme) {
        return last(url);
    }
    let bare = url.split(['#', '?']).next().unwrap_or_default();
    let name = last(bare.strip_suffix('/').unwrap_or(bare));
    let name = name.strip_prefix("lp:").unwrap_or(&name);
    let end = name.find(".git").filter(|_| scheme == "git");
    name[..end.unwrap_or(name.len())].to_string()
}

fn is_output(name: &OsStr, downloads: &[String]) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let downloaded = name.strip_suffix(".part").unwrap_or(name);
    name == "src"
        || name == "pkg"
        || name.contains(".pkg.tar")
        || name.contains(".src.tar")
        || downloads.iter().any(|source| source == downloaded)
}

/// Adds everything that is not a directory. `skip` applies to the top only.
fn walk(
    root: &Path,
    below: &Path,
    skip: &dyn Fn(&OsStr) -> bool,
    files: &mut BTreeSet<PathBuf>,
) -> io::Result<()> {
    for entry in fs::read_dir(root.join(below))? {
        let entry = entry?;
        let (name, is_dir) = (entry.file_name(), entry.file_type()?.is_dir());
        let top = below.as_os_str().is_empty();
        if name == ".git" && is_dir || top && skip(&name) {
            continue;
        }
        let path = below.join(name);
        if is_dir {
            walk(root, &path, skip, files)?;
        } else {
            add(files, path)?;
        }
    }
    Ok(())
}

fn add(files: &mut BTreeSet<PathBuf>, path: PathBuf) -> io::Result<()> {
    files.insert(path);
    if files.len() > MAX_FILES {
        return Err(io::Error::other(format!("more than {MAX_FILES} files")));
    }
    Ok(())
}

#[cfg(test)]
#[path = "recipe_files_tests.rs"]
mod tests;
