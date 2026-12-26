//! SHA-256 over the recipe: every file's path, kind, executable bit and
//! content. Both values are taken before the first makepkg call, which may
//! rewrite the PKGBUILD.
//!
//! `exact` covers every byte and is what `allow` holds for. `answer` is what a
//! yes holds for: what git tracks, without `.SRCINFO`, which is generated, and
//! with the version and checksums in the PKGBUILD blanked. Untracked files
//! cannot come from an AUR push, and paru leaves old downloads among them.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::recipe_files;
use crate::runner::Runner;
use crate::version_blank;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digests {
    pub exact: String,
    pub answer: String,
    /// Name and SHA-256 of each file of the recipe.
    pub files: Vec<(String, String)>,
}

pub fn recipe_digests(dir: &Path, runner: &dyn Runner) -> Result<Digests, String> {
    let (mut exact, mut answer) = (Sha256::new(), Sha256::new());
    let files = recipe_files::list(dir, runner)?;
    let mut hashes = Vec::new();
    for relative in files.all() {
        let path = dir.join(&relative);
        let failed = |error: io::Error| format!("{}: {error}", path.display());
        let (kind, content) = entry(&path).map_err(failed)?;
        let name = relative.as_os_str().as_bytes();
        add(&mut exact, name, kind, &content);
        let hashed = matches!(kind, b'f' | b'x');
        hashes.extend(hashed.then(|| (relative.display().to_string(), hex(&content))));
        if files.tracked.contains(&relative) && relative != Path::new(".SRCINFO") {
            let (kind, content) = answered(&path, &relative, kind, content).map_err(failed)?;
            add(&mut answer, name, kind, &content);
        }
    }
    Ok(Digests {
        exact: hex(&exact.finalize()),
        answer: hex(&answer.finalize()),
        files: hashes,
    })
}

/// What the answer digest takes for one file: for the PKGBUILD, its text
/// without version and checksums, under its kind in upper case so that no file
/// kept whole can hash like it.
fn answered(
    path: &Path,
    relative: &Path,
    kind: u8,
    content: [u8; 32],
) -> io::Result<(u8, [u8; 32])> {
    if relative != Path::new("PKGBUILD") || !matches!(kind, b'f' | b'x') {
        return Ok((kind, content));
    }
    Ok(match version_blank::blank(&fs::read(path)?) {
        Some(text) => (kind.to_ascii_uppercase(), Sha256::digest(text).into()),
        None => (kind, content),
    })
}

/// Lengths and fixed sizes keep two different trees from hashing alike.
fn add(all: &mut Sha256, name: &[u8], kind: u8, content: &[u8; 32]) {
    all.update((name.len() as u64).to_be_bytes());
    all.update(name);
    all.update([kind]);
    all.update(content);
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

    fn digests(dir: &Path) -> Digests {
        recipe_digests(dir, &FakeRunner::default()).expect("digest")
    }

    fn digest(dir: &Path) -> String {
        digests(dir).exact
    }

    #[test]
    fn keeps_the_hash_of_each_file() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        fs::write(dir.path().join("a.install"), "abc").expect("write");
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let expected = [("a.install".to_string(), abc.to_string())];
        assert_eq!(digests(dir.path()).files, expected);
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
    fn an_answer_survives_a_new_version_but_nothing_else() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let write = |name: &str, text: &str| fs::write(dir.path().join(name), text).expect("write");
        write("PKGBUILD", "pkgver=1\n");
        write(".SRCINFO", "pkgver = 1\n");
        write("data", "x");
        let old = digests(dir.path());
        write("PKGBUILD", "pkgver=2\n");
        write(".SRCINFO", "pkgver = 2\n");
        let new = digests(dir.path());
        assert_ne!(old.exact, new.exact);
        assert_eq!(old.answer, new.answer);
        for (name, text) in [("PKGBUILD", "pkgver=2\nid\n"), ("data", "y"), ("extra", "")] {
            write(name, text);
            assert_ne!(digests(dir.path()).answer, old.answer, "{name}");
        }
    }

    /// paru keeps old downloads in the clone, and no AUR push can ship a file
    /// that git does not track.
    #[test]
    fn an_answer_ignores_what_git_does_not_track() {
        let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        fs::create_dir(dir.path().join(".git")).expect("git");
        let write = |name: &str, text: &str| fs::write(dir.path().join(name), text).expect("write");
        let digests = || {
            let git = FakeRunner::answering(0, "PKGBUILD\0data\0");
            recipe_digests(dir.path(), &git).expect("digest")
        };
        write("PKGBUILD", "pkgver=1\n");
        write("data", "x");
        let old = digests();
        write("app-0.9.tar.gz", "old download");
        assert_ne!(digests().exact, old.exact);
        assert_eq!(digests().answer, old.answer);
        write("data", "y");
        assert_ne!(digests().answer, old.answer);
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
