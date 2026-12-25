//! Finds the paru the user would run without the shim, never ourselves. Only
//! an ELF program counts: a wrapper script calling `paru` would come back here.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// First usable `paru` in `search_path`; `own` is this program, resolved.
pub fn find(search_path: &OsStr, own: &Path) -> Option<PathBuf> {
    std::env::split_paths(search_path)
        // A relative entry would run whatever sits in the current directory.
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("paru"))
        .find(|candidate| usable(candidate, own))
}

fn usable(candidate: &Path, own: &Path) -> bool {
    let Ok(target) = candidate.canonicalize() else {
        return false;
    };
    // Any sos-aur, not only this build, would call back into a shim.
    if target == own || target.file_name() == Some(OsStr::new("sos-aur")) {
        return false;
    }
    let executable = fs::metadata(&target)
        .is_ok_and(|found| found.is_file() && found.permissions().mode() & 0o111 != 0);
    executable && is_elf(&target)
}

fn is_elf(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut magic))
        .is_ok_and(|()| magic == *b"\x7fELF")
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::private_dir::PrivateDir;

    fn search(dirs: &[&Path], own: &Path) -> Option<PathBuf> {
        let joined = std::env::join_paths(dirs).expect("join");
        find(&joined, own)
    }

    fn subdir(root: &PrivateDir, name: &str) -> PathBuf {
        let path = root.path().join(name);
        fs::create_dir(&path).expect("mkdir");
        path
    }

    #[test]
    fn skips_every_link_to_ourselves_and_to_another_sos_aur() {
        let root = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let [first, second, other, real] = ["a", "b", "c", "d"].map(|name| subdir(&root, name));
        let own = root.path().join("own-build");
        fs::copy("/usr/bin/true", &own).expect("copy");
        let elsewhere = root.path().join("sos-aur");
        fs::copy("/usr/bin/true", &elsewhere).expect("copy");
        symlink(&own, first.join("paru")).expect("link");
        symlink(first.join("paru"), second.join("paru")).expect("link");
        symlink(&elsewhere, other.join("paru")).expect("link");
        fs::copy("/usr/bin/true", real.join("paru")).expect("copy");
        let own = own.canonicalize().expect("own");
        let dirs = [&*first, &*second, &*other, &*real];
        assert_eq!(search(&dirs, &own), Some(real.join("paru")));
        assert_eq!(search(&dirs[..3], &own), None);
    }

    #[test]
    fn skips_scripts_plain_files_and_relative_entries() {
        let root = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let [script, plain] = ["s", "p"].map(|name| subdir(&root, name));
        fs::write(script.join("paru"), "#!/bin/sh\nexec paru\n").expect("write");
        fs::set_permissions(script.join("paru"), fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::copy("/usr/bin/true", plain.join("paru")).expect("copy");
        fs::set_permissions(plain.join("paru"), fs::Permissions::from_mode(0o644)).expect("chmod");
        let relative = Path::new("relative");
        assert_eq!(search(&[&script, &plain, relative], Path::new("/x")), None);
    }
}
