//! The records under $XDG_STATE_HOME/sos-aur, one file per package base. Only
//! this user may write them, and a file is replaced whole or not at all.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::package_name;
use crate::record::{self, Record};

/// Where records are kept and fetched from.
pub trait Records {
    /// A base never recorded has an empty record. `Err` means the record cannot
    /// be trusted, so the caller treats nothing as approved.
    fn load(&self, base: &str) -> Result<Record, String>;
    fn save(&self, base: &str, record: &Record) -> Result<(), String>;
}

/// The state directory: `XDG_STATE_HOME/sos-aur`, else `~/.local/state/sos-aur`.
pub fn state_dir(xdg: Option<OsString>, home: Option<OsString>) -> Result<PathBuf, String> {
    let absolute = |value: Option<OsString>| value.map(PathBuf::from).filter(|p| p.is_absolute());
    absolute(xdg)
        .or_else(|| absolute(home).map(|home| home.join(".local/state")))
        .map(|base| base.join("sos-aur"))
        .ok_or_else(|| "neither XDG_STATE_HOME nor HOME is an absolute directory".into())
}

pub struct FileRecords {
    root: PathBuf,
}

impl FileRecords {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn path(&self, base: &str) -> Result<PathBuf, String> {
        if !package_name::is_valid(base) {
            return Err(format!("{base:?} is not a package name"));
        }
        Ok(self.root.join("packages").join(format!("{base}.json")))
    }

    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path.with_file_name(""))?;
        fs::set_permissions(&self.root, Permissions::from_mode(0o700))?;
        // Unique per process, so two runs cannot write the same file.
        let new = path.with_extension(format!("{}.new", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&new, path)
    }
}

impl Records for FileRecords {
    fn load(&self, base: &str) -> Result<Record, String> {
        let path = self.path(base)?;
        let failed = |why: String| format!("{}: {why}", path.display());
        check_owned(&self.root).map_err(&failed)?;
        match fs::read(&path) {
            Ok(bytes) => record::from_json(&bytes).map_err(failed),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Record::default()),
            Err(error) => Err(failed(error.to_string())),
        }
    }

    fn save(&self, base: &str, record: &Record) -> Result<(), String> {
        let path = self.path(base)?;
        check_owned(&self.root)
            .and_then(|()| {
                self.write(&path, &record::to_json(record))
                    .map_err(|error| error.to_string())
            })
            .map_err(|why| format!("{}: {why}", path.display()))
    }
}

/// A store somebody else can write to approves nothing.
fn check_owned(root: &Path) -> Result<(), String> {
    let found = match fs::metadata(root) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    let own = fs::metadata("/proc/self").map_err(|error| error.to_string())?;
    let mode = found.mode() & 0o777;
    if found.uid() == own.uid() && mode & 0o022 == 0 {
        return Ok(());
    }
    Err(format!(
        "{} has mode {mode:o} and owner {}, expected only {} able to write",
        root.display(),
        found.uid(),
        own.uid()
    ))
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
