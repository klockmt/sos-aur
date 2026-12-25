//! `enable` and `disable`: the `paru` link in the user's own bin directory.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use crate::real_paru;

pub struct Setup<'a> {
    /// Where the link goes, `~/.local/bin`.
    pub bin_dir: PathBuf,
    /// This program, resolved.
    pub own: &'a Path,
    pub search_path: &'a OsStr,
    pub dry_run: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Existing {
    Nothing,
    Ours(PathBuf),
    Foreign,
}

impl Setup<'_> {
    /// Returns the lines to show the user.
    pub fn enable(&self) -> Result<Vec<String>, String> {
        let link = self.link();
        let done = match self.existing()? {
            Existing::Foreign => return Err(self.foreign()),
            Existing::Ours(target) if target == self.own => {
                format!("already enabled: {}", link.display())
            }
            found => {
                if !self.dry_run {
                    self.create(found != Existing::Nothing)
                        .map_err(|error| failed(&link, &error))?;
                }
                let verb = self.verb("linked", "would link");
                format!("{verb} {} to {}", link.display(), self.own.display())
            }
        };
        let mut lines = vec![done];
        lines.extend(self.path_warning());
        Ok(lines)
    }

    pub fn disable(&self) -> Result<Vec<String>, String> {
        let link = self.link();
        match self.existing()? {
            Existing::Foreign => Err(self.foreign()),
            Existing::Nothing => Ok(vec!["already disabled".into()]),
            Existing::Ours(_) => {
                if !self.dry_run {
                    fs::remove_file(&link).map_err(|error| failed(&link, &error))?;
                }
                let verb = self.verb("removed", "would remove");
                Ok(vec![format!("{verb} {}", link.display())])
            }
        }
    }

    fn link(&self) -> PathBuf {
        self.bin_dir.join("paru")
    }

    fn verb(&self, done: &'static str, planned: &'static str) -> &'static str {
        if self.dry_run { planned } else { done }
    }

    /// Ours is a link to a program named `sos-aur`, even a moved or removed one.
    fn existing(&self) -> Result<Existing, String> {
        let link = self.link();
        match fs::symlink_metadata(&link) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Existing::Nothing),
            Err(error) => Err(failed(&link, &error)),
            Ok(found) if !found.is_symlink() => Ok(Existing::Foreign),
            Ok(_) => {
                let target = fs::read_link(&link).map_err(|error| failed(&link, &error))?;
                let ours = target.file_name() == Some(OsStr::new("sos-aur"));
                Ok(if ours {
                    Existing::Ours(target)
                } else {
                    Existing::Foreign
                })
            }
        }
    }

    fn create(&self, replace: bool) -> io::Result<()> {
        fs::create_dir_all(&self.bin_dir)?;
        if replace {
            fs::remove_file(self.link())?;
        }
        symlink(self.own, self.link())
    }

    fn foreign(&self) -> String {
        format!(
            "{} is not a link to sos-aur; left untouched",
            self.link().display()
        )
    }

    /// Why typing `paru` would still not reach the link.
    fn path_warning(&self) -> Option<String> {
        let dirs: Vec<PathBuf> = env::split_paths(self.search_path).collect();
        let dir = self.bin_dir.display();
        let Some(ours) = dirs.iter().position(|entry| *entry == self.bin_dir) else {
            return Some(format!("warning: {dir} is not in PATH"));
        };
        let earlier = env::join_paths(&dirs[..ours]).ok()?;
        let paru = real_paru::find(&earlier, self.own)?;
        Some(format!(
            "warning: {} comes before {dir} in PATH, so it still runs",
            paru.display()
        ))
    }
}

fn failed(link: &Path, error: &io::Error) -> String {
    format!("{}: {error}", link.display())
}

#[cfg(test)]
#[path = "enable_tests.rs"]
mod tests;
