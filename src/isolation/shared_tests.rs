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

/// Leaves an archive of `good` in its staging, as a build does.
fn staged(tree: &Tree) -> (Shared, PathBuf) {
    let shared = tree.with_package_dir();
    fs::write(
        tree.path("packages/sos-aur/good/good-1-1-any.pkg.tar.zst"),
        "new",
    )
    .expect("write");
    (shared, tree.path("packages/good-1-1-any.pkg.tar.zst"))
}

fn published_by(tree: &Tree, base: &str) {
    let owners = tree.path("packages/sos-aur/.owners");
    fs::create_dir_all(&owners).expect("owners");
    fs::write(owners.join("good-1-1-any.pkg.tar.zst"), base).expect("owner");
}

#[test]
fn another_packages_archive_is_neither_replaced_nor_taken() {
    let tree = Tree::new();
    let (shared, target) = staged(&tree);
    published_by(&tree, "other");
    fs::write(&target, "old").expect("write");
    let listed = [target.clone()];
    assert!(shared.claim(&listed).is_err());
    assert!(shared.publish(&listed, &[]).is_err());
    assert_eq!(fs::read_to_string(&target).expect("kept"), "old");
}

#[test]
fn a_listed_archive_becomes_the_packages_own() {
    let tree = Tree::new();
    let shared = tree.with_package_dir();
    let target = tree.path("packages/good-1-1-any.pkg.tar.zst");
    let owner = tree.path("packages/sos-aur/.owners/good-1-1-any.pkg.tar.zst");
    shared
        .claim(std::slice::from_ref(&target))
        .expect("missing");
    assert!(!owner.exists(), "a name is not reserved by listing it");
    fs::write(&target, "from before").expect("write");
    shared.claim(&[target]).expect("claim");
    assert_eq!(fs::read_to_string(owner).expect("owner"), "good");
}

#[test]
fn the_record_of_a_removed_archive_is_taken_over() {
    let tree = Tree::new();
    let (shared, target) = staged(&tree);
    published_by(&tree, "other");
    shared
        .publish(std::slice::from_ref(&target), &[])
        .expect("publish");
    assert_eq!(fs::read_to_string(&target).expect("published"), "new");
}

/// Signing is refused, so no build makes one, and a junk one beside another
/// package's archive would stop pacman installing it.
#[test]
fn a_signature_is_never_published() {
    let tree = Tree::new();
    let shared = tree.with_package_dir();
    let name = "other-1-1-any.pkg.tar.zst.sig";
    fs::write(tree.path("packages/sos-aur/good").join(name), "junk").expect("write");
    let target = tree.path("packages").join(name);
    shared
        .publish(std::slice::from_ref(&target), &[])
        .expect("publish");
    assert!(!target.exists());
}
