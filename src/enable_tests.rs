use std::ffi::OsString;

use super::*;
use crate::private_dir::PrivateDir;

/// A temporary home with our program installed in it.
struct FakeHome {
    root: PrivateDir,
    own: PathBuf,
    search_path: OsString,
    dry_run: bool,
}

impl FakeHome {
    fn new() -> Self {
        let root = PrivateDir::create(&env::temp_dir()).expect("home");
        let own = root.path().join("sos-aur");
        fs::write(&own, "").expect("program");
        let search_path = root.path().join("bin").into_os_string();
        Self {
            root,
            own,
            search_path,
            dry_run: false,
        }
    }

    fn setup(&self) -> Setup<'_> {
        Setup {
            bin_dir: self.root.path().join("bin"),
            own: &self.own,
            search_path: &self.search_path,
            dry_run: self.dry_run,
        }
    }

    fn link(&self) -> PathBuf {
        self.root.path().join("bin/paru")
    }
}

#[test]
fn enable_and_disable_are_idempotent() {
    let home = FakeHome::new();
    for _ in 0..2 {
        home.setup().enable().expect("enable");
        assert_eq!(fs::read_link(home.link()).expect("link"), home.own);
    }
    for _ in 0..2 {
        home.setup().disable().expect("disable");
        assert!(fs::symlink_metadata(home.link()).is_err());
    }
}

#[test]
fn replaces_a_stale_link_of_ours() {
    let home = FakeHome::new();
    fs::create_dir(home.root.path().join("bin")).expect("bin");
    symlink("/old/place/sos-aur", home.link()).expect("stale");
    home.setup().enable().expect("enable");
    assert_eq!(fs::read_link(home.link()).expect("link"), home.own);
}

#[test]
fn leaves_what_is_not_ours() {
    let file = FakeHome::new();
    fs::create_dir(file.root.path().join("bin")).expect("bin");
    fs::write(file.link(), "mine").expect("file");
    let link = FakeHome::new();
    fs::create_dir(link.root.path().join("bin")).expect("bin");
    symlink("/usr/bin/paru", link.link()).expect("link");
    for home in [&file, &link] {
        assert!(home.setup().enable().is_err());
        assert!(home.setup().disable().is_err());
    }
    assert_eq!(fs::read_to_string(file.link()).expect("kept"), "mine");
    assert_eq!(
        fs::read_link(link.link()).expect("kept"),
        Path::new("/usr/bin/paru")
    );
}

#[test]
fn a_dry_run_changes_nothing() {
    let mut home = FakeHome::new();
    home.dry_run = true;
    let lines = home.setup().enable().expect("enable");
    assert!(lines[0].starts_with("would link"), "{lines:?}");
    assert!(!home.root.path().join("bin").exists());
    home.dry_run = false;
    home.setup().enable().expect("enable");
    home.dry_run = true;
    assert!(home.setup().disable().expect("disable")[0].starts_with("would remove"));
    assert!(fs::symlink_metadata(home.link()).is_ok());
}

#[test]
fn warns_when_the_link_would_not_be_reached() {
    let mut home = FakeHome::new();
    assert_eq!(home.setup().enable().expect("enable").len(), 1);
    home.search_path = "/nowhere".into();
    let lines = home.setup().enable().expect("enable");
    assert!(lines[1].ends_with("is not in PATH"), "{lines:?}");
    let system = home.root.path().join("system");
    fs::create_dir(&system).expect("system");
    fs::copy("/usr/bin/true", system.join("paru")).expect("paru");
    let bin = home.root.path().join("bin");
    home.search_path = env::join_paths([&system, &bin]).expect("join");
    let lines = home.setup().enable().expect("enable");
    assert!(lines[1].contains("comes before"), "{lines:?}");
    home.search_path = env::join_paths([&bin, &system]).expect("join");
    assert_eq!(home.setup().enable().expect("enable").len(), 1);
}
