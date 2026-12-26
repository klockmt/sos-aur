//! traur writes a cache under `XDG_CACHE_HOME`, so during a scan it gets one of
//! its own, gone afterwards. When the scan has read the list of compromised
//! packages itself, traur's copy is made to name nothing: traur judges the name
//! alone, which calls a package re-adopted since the attack malicious.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::runner::{Call, Consume, Output, Runner};

/// Where traur keeps the list, below `XDG_CACHE_HOME`, and what it then holds.
const LIST: &str = "traur/malicious-list.txt";
const NOBODY: &str = "sos-aur-judges-the-names-itself\n";

pub struct OwnCache<R> {
    pub inner: R,
    pub home: PathBuf,
}

impl<R: Runner> OwnCache<R> {
    fn told(&self, call: &Call) -> Call {
        let mut call = call.clone();
        if call.program == "traur" {
            let home = OsString::from(self.home.as_os_str());
            call.env.push(("XDG_CACHE_HOME".into(), Some(home)));
        }
        call
    }
}

impl<R: Runner> Runner for OwnCache<R> {
    fn run(&self, call: &Call) -> Result<Output, String> {
        self.inner.run(&self.told(call))
    }

    fn stream(&self, call: &Call, consume: &mut Consume<'_>) -> Result<Output, String> {
        self.inner.stream(&self.told(call), consume)
    }
}

/// Fresh, so traur takes it over asking for the list again.
pub fn name_nobody(home: &Path) -> io::Result<()> {
    let list = home.join(LIST);
    fs::create_dir_all(list.parent().unwrap_or(home))?;
    fs::write(list, NOBODY)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::private_dir::PrivateDir;
    use crate::test_fakes::FakeRunner;

    #[test]
    fn only_traur_gets_the_cache() {
        let cache = OwnCache {
            inner: FakeRunner::default(),
            home: "/c".into(),
        };
        for program in ["traur", "git"] {
            let call = Call::new(program, ["x"], Duration::from_secs(1));
            let _ = cache.run(&call);
        }
        let calls = cache.inner.calls();
        assert_eq!(calls[0].env, [("XDG_CACHE_HOME".into(), Some("/c".into()))]);
        assert!(calls[1].env.is_empty());
    }

    #[test]
    fn the_placeholder_is_written_where_traur_looks() {
        let home = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        name_nobody(home.path()).expect("write");
        let text = fs::read_to_string(home.path().join(LIST)).expect("read");
        assert_eq!(text, NOBODY);
    }
}
