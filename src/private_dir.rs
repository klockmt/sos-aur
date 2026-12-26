//! A directory only this user can enter, with a name nobody can guess,
//! removed when dropped.

use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    /// ```
    /// let dir = sos_aur::private_dir::PrivateDir::create(&std::env::temp_dir())?;
    /// assert!(dir.path().is_dir());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn create(parent: &Path) -> io::Result<Self> {
        let path = parent.join(format!("sos-aur-{}", random_name()?));
        // Fails if the path exists, so nobody can have prepared it.
        DirBuilder::new().mode(0o700).create(&path)?;
        // The umask may have taken owner bits away.
        fs::set_permissions(&path, Permissions::from_mode(0o700))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let removed = fs::remove_dir_all(&self.path)
            .or_else(|_| unlock(&self.path).and_then(|()| fs::remove_dir_all(&self.path)));
        if let Err(error) = removed {
            eprintln!("sos-aur: cannot remove {}: {error}", self.path.display());
        }
    }
}

/// Makes every directory writable again: Go, for one, keeps what it downloads
/// read-only. Links are not followed.
fn unlock(dir: &Path) -> io::Result<()> {
    fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            unlock(&entry.path())?;
        }
    }
    Ok(())
}

fn random_name() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_private_unique_and_removed_on_drop() {
        let first = PrivateDir::create(&std::env::temp_dir()).expect("first");
        let second = PrivateDir::create(&std::env::temp_dir()).expect("second");
        assert_ne!(first.path(), second.path());
        let mode = fs::metadata(first.path())
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        let path = first.path().to_path_buf();
        fs::write(path.join("file"), "x").expect("write");
        drop(first);
        assert!(!path.exists());
    }

    #[test]
    fn removes_read_only_trees_and_keeps_what_links_point_at() {
        let outside = PrivateDir::create(&std::env::temp_dir()).expect("outside");
        fs::write(outside.path().join("kept"), "x").expect("write");
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let module = dir.path().join("module");
        fs::create_dir(&module).expect("mkdir");
        fs::write(module.join("file"), "x").expect("write");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).expect("link");
        fs::set_permissions(&module, Permissions::from_mode(0o500)).expect("chmod");
        let path = dir.path().to_path_buf();
        drop(dir);
        assert!(!path.exists());
        assert!(outside.path().join("kept").exists());
    }

    #[test]
    fn random_names_are_32_hex_digits() {
        let name = random_name().expect("urandom");
        assert_eq!(name.len(), 32);
        assert!(name.chars().all(|digit| digit.is_ascii_hexdigit()));
    }
}
