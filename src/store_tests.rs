use super::*;
use crate::private_dir::PrivateDir;

fn store() -> (PrivateDir, FileRecords) {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    let records = FileRecords::new(dir.path().join("sos-aur"));
    (dir, records)
}

fn recorded() -> Record {
    Record {
        maintainer: Some("someone".into()),
        ..Record::default()
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").mode() & 0o777
}

#[test]
fn saves_privately_and_loads_back() {
    let (dir, records) = store();
    assert_eq!(records.load("pkg"), Ok(Record::default()));
    records.save("pkg", &recorded()).expect("save");
    records.save("pkg", &recorded()).expect("replace");
    assert_eq!(records.load("pkg"), Ok(recorded()));
    let root = dir.path().join("sos-aur");
    assert_eq!(mode(&root), 0o700);
    assert_eq!(mode(&root.join("packages")), 0o700);
    assert_eq!(mode(&root.join("packages/pkg.json")), 0o600);
    let left = fs::read_dir(root.join("packages")).expect("list").count();
    assert_eq!(left, 1, "no temporary file");
}

#[test]
fn a_corrupt_record_is_not_trusted_and_can_be_replaced() {
    let (dir, records) = store();
    records.save("pkg", &recorded()).expect("save");
    fs::write(dir.path().join("sos-aur/packages/pkg.json"), "{").expect("corrupt");
    assert!(records.load("pkg").is_err());
    records.save("pkg", &recorded()).expect("replace");
    assert_eq!(records.load("pkg"), Ok(recorded()));
}

#[test]
fn a_store_others_can_write_is_not_trusted() {
    let (dir, records) = store();
    records.save("pkg", &recorded()).expect("save");
    let root = dir.path().join("sos-aur");
    fs::set_permissions(&root, Permissions::from_mode(0o770)).expect("chmod");
    assert!(records.load("pkg").is_err());
    assert!(records.save("pkg", &recorded()).is_err());
}

#[test]
fn a_name_that_is_a_path_is_refused() {
    let (_dir, records) = store();
    for base in ["../x", "a/b", ""] {
        assert!(records.load(base).is_err(), "{base}");
        assert!(records.save(base, &recorded()).is_err(), "{base}");
    }
}

#[test]
fn the_state_directory_follows_xdg() {
    let found = |xdg: Option<&str>, home: Option<&str>| {
        state_dir(xdg.map(OsString::from), home.map(OsString::from))
    };
    assert_eq!(found(Some("/s"), Some("/h")), Ok("/s/sos-aur".into()));
    let default = PathBuf::from("/h/.local/state/sos-aur");
    assert_eq!(found(None, Some("/h")), Ok(default.clone()));
    assert_eq!(found(Some("relative"), Some("/h")), Ok(default));
    assert!(found(None, None).is_err());
    assert!(found(Some(""), Some("h")).is_err());
}
