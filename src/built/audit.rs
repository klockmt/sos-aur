//! What an installed package is compared with when it is judged on its own:
//! nothing. Whatever pacman says it owns counts as its own, and no earlier
//! version is there to have had it already.

use std::path::{Path, PathBuf};

use super::installed::{Installed, Status};

pub struct Audit<T>(pub T);

impl<T: Installed> Installed for Audit<T> {
    fn owns(&self, package: &str, path: &Path) -> bool {
        self.0.owns(package, path)
    }

    fn status(&self, _path: &Path) -> Option<Status> {
        None
    }

    fn capability(&self, _path: &Path) -> Option<Vec<u8>> {
        None
    }

    fn install_script(&self, _package: &str) -> Option<String> {
        None
    }

    fn satisfies(&self, _dependency: &str) -> Option<bool> {
        None
    }

    fn exists(&self, path: &Path) -> bool {
        self.0.exists(path)
    }

    fn text(&self, _path: &Path) -> Option<String> {
        None
    }

    fn link(&self, _path: &Path) -> Option<PathBuf> {
        None
    }

    fn login_files(&self) -> Vec<String> {
        self.0.login_files()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::built::fixture::FakeInstalled;

    #[test]
    fn owns_and_sees_but_has_no_earlier_version() {
        let audit = Audit(FakeInstalled::default());
        assert!(!audit.owns("pkg", Path::new("/usr/bin/x")));
        assert_eq!(audit.status(Path::new("/usr/bin/x")), None);
        assert_eq!(audit.text(Path::new("/usr/bin/x")), None);
        assert_eq!(audit.install_script("pkg"), None);
    }
}
