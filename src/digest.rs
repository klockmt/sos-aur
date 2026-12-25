//! One SHA-256 over the recipe: every file's path, kind, executable bit and
//! content. An approval holds for exactly this value, so it is taken before the
//! first makepkg call, which may rewrite the PKGBUILD.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::recipe_files;
use crate::runner::Runner;

pub fn recipe_digest(dir: &Path, runner: &dyn Runner) -> Result<String, String> {
    let mut all = Sha256::new();
    for relative in recipe_files::list(dir, runner)?.all() {
        let path = dir.join(&relative);
        let (kind, content) =
            entry(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let name = relative.as_os_str().as_bytes();
        // Lengths and fixed sizes keep two different trees from hashing alike.
        all.update((name.len() as u64).to_be_bytes());
        all.update(name);
        all.update([kind]);
        all.update(content);
    }
    Ok(hex(&all.finalize()))
}

/// The kind of file and a hash of what it holds. Links are not followed, and a
/// pipe or device is never opened.
fn entry(path: &Path) -> io::Result<(u8, [u8; 32])> {
    let found = match fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((b'-', [0; 32])),
        Err(error) => return Err(error),
    };
    if found.is_symlink() {
        let target = fs::read_link(path)?;
        return Ok((b'l', Sha256::digest(target.as_os_str().as_bytes()).into()));
    }
    if !found.is_file() {
        return Ok((b'?', [0; 32]));
    }
    let executable = found.permissions().mode() & 0o111 != 0;
    let kind = if executable { b'x' } else { b'f' };
    Ok((kind, content_hash(File::open(path)?)?))
}

fn content_hash(mut file: impl Read) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&chunk[..read]);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::private_dir::PrivateDir;
    use crate::test_fakes::FakeRunner;

    fn digest(dir: &Path) -> String {
        recipe_digest(dir, &FakeRunner::default()).expect("digest")
    }

    #[test]
    fn every_change_to_the_recipe_changes_it() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let file = dir.path().join("PKGBUILD");
        let mut seen = vec![digest(dir.path())];
        let mut changed = |what: &str| {
            let now = digest(dir.path());
            assert!(!seen.contains(&now), "{what}");
            seen.push(now);
        };
        fs::write(&file, "a").expect("write");
        changed("new file");
        fs::write(&file, "b").expect("write");
        changed("content");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).expect("chmod");
        changed("executable bit");
        fs::rename(&file, dir.path().join(".PKGBUILD")).expect("rename");
        changed("name");
        symlink("/etc/passwd", dir.path().join("link")).expect("link");
        changed("link");
        fs::remove_file(dir.path().join("link")).expect("remove");
        symlink("/etc/shadow", dir.path().join("link")).expect("link");
        changed("link target");
    }

    #[test]
    fn is_sha256_in_hex_and_the_same_for_the_same_tree() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        assert_eq!(
            digest(dir.path()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        fs::write(dir.path().join("a"), "x").expect("write");
        assert_eq!(digest(dir.path()), digest(dir.path()));
    }

    #[test]
    fn a_missing_tracked_file_is_hashed_as_missing() {
        assert_eq!(entry(Path::new("/nonexistent/x")).expect("entry").0, b'-');
        assert_eq!(entry(Path::new("/dev/zero")).expect("entry").0, b'?');
    }
}
