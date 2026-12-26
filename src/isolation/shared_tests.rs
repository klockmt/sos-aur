use std::os::unix::fs::symlink;

use super::*;
use crate::private_dir::PrivateDir;

struct Tree {
    root: PrivateDir,
    clone: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let root = PrivateDir::create(&std::env::temp_dir()).expect("dir");
        let clone = root.path().join("clone");
        fs::create_dir(&clone).expect("clone");
        Self { root, clone }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn prepare(&self, settings: &Settings, fixed: &[PathBuf]) -> io::Result<Shared> {
        let package = Package {
            clone: &self.clone,
            base: "good",
        };
        prepare(settings, package, &self.path("home/u"), fixed)
    }

    fn with_package_dir(&self) -> Shared {
        let settings = Settings {
            package_dir: self.path("packages"),
            ..Settings::default()
        };
        self.prepare(&settings, &[]).expect("prepare")
    }
}

#[test]
fn unset_directories_are_the_clone_and_need_no_mount() {
    let tree = Tree::new();
    let shared = tree.prepare(&Settings::default(), &[]).expect("prepare");
    assert!(shared.binds.is_empty());
    assert_eq!(shared.package_dir, tree.clone);
    assert_eq!(shared.variables.len(), 5);
}

#[test]
fn a_shared_directory_is_covered_by_the_package_part() {
    let tree = Tree::new();
    let settings = Settings {
        source_dir: tree.path("sources"),
        log_dir: tree.path("sources"),
        build_dir: "inside".into(),
        ..Settings::default()
    };
    let shared = tree.prepare(&settings, &[]).expect("prepare");
    let part = tree.path("sources/sos-aur/good");
    let bind = Bind::new(part, tree.path("sources"));
    assert_eq!(shared.binds, [bind]);
}

#[test]
fn a_home_or_nested_directory_is_refused() {
    let tree = Tree::new();
    for dir in [PathBuf::from("/"), tree.path("home")] {
        let settings = Settings {
            source_dir: dir,
            ..Settings::default()
        };
        assert!(tree.prepare(&settings, &[]).is_err());
    }
    let nested = Settings {
        source_dir: tree.path("a"),
        package_dir: tree.path("a/b"),
        ..Settings::default()
    };
    assert!(tree.prepare(&nested, &[]).is_err());
    let beside = Settings {
        source_dir: tree.path("a"),
        ..Settings::default()
    };
    let fixed = [tree.path("a/toolchains")];
    assert!(tree.prepare(&beside, &fixed).is_err());
}

#[test]
fn a_linked_part_is_refused() {
    let tree = Tree::new();
    fs::create_dir_all(tree.path("sources/sos-aur")).expect("dirs");
    symlink("/tmp", tree.path("sources/sos-aur/good")).expect("link");
    let settings = Settings {
        source_dir: tree.path("sources"),
        ..Settings::default()
    };
    assert!(tree.prepare(&settings, &[]).is_err());
}

#[test]
fn publishes_only_listed_archives_of_declared_names() {
    let tree = Tree::new();
    let shared = tree.with_package_dir();
    let staging = tree.path("packages/sos-aur/good");
    let names = ["good-1-1-any.pkg.tar", "good-debug-1-1-any.pkg.tar"];
    let other = "other-1-1-any.pkg.tar";
    for name in names.iter().chain([&other]) {
        fs::write(staging.join(name), "x").expect("write");
    }
    let listed: Vec<_> = names
        .iter()
        .chain([&other])
        .map(|name| shared.package_dir.join(name))
        .collect();
    shared.publish(&listed, &["good".into()]).expect("publish");
    assert!(listed[0].exists() && listed[1].exists());
    assert!(!listed[2].exists() && staging.join(other).exists());
}

#[test]
fn links_and_second_names_are_not_published() {
    let tree = Tree::new();
    let shared = tree.with_package_dir();
    let staging = tree.path("packages/sos-aur/good");
    let name = "good-1-1-any.pkg.tar";
    let listed = [shared.package_dir.join(name)];
    symlink("/etc/passwd", staging.join(name)).expect("link");
    assert!(shared.publish(&listed, &[]).is_err());
    fs::remove_file(staging.join(name)).expect("remove");
    fs::write(staging.join("source"), "x").expect("write");
    fs::hard_link(staging.join("source"), staging.join(name)).expect("link");
    assert!(shared.publish(&listed, &[]).is_err());
    assert!(!listed[0].exists());
}
