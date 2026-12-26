use super::*;
use crate::after::fake_system::FakeSystem;

#[test]
fn the_marker_moves_when_pacman_does_something() {
    let system = FakeSystem::new();
    let before = system.pacman().marker();
    assert_eq!(system.pacman().marker(), before);
    system.install("a-1-1", &["etc/"]);
    let after = system.pacman().marker();
    assert_ne!(after, before);
    assert!(after.log_length() > before.log_length());
}

#[test]
fn entries_are_owned_as_the_files_lists_say() {
    let system = FakeSystem::new();
    system.install("a-b-1.0-1", &["etc/", "etc/d/", "etc/a", "usr/bin/a"]);
    system.install("c-2-1", &["etc/c"]);
    // What follows the file list is not a file.
    system.write(
        "var/lib/pacman/local/c-2-1/files",
        "%FILES%\netc/c\n\n%BACKUP%\netc/a\t0\n",
    );
    let pacman = system.pacman();
    let installed = pacman.installed().expect("installed");
    let wanted = ["etc/a", "etc/c", "etc/d", "etc/none"].map(|path| system.path(path));
    let owners = pacman
        .owners(&installed, &wanted.into_iter().collect())
        .expect("owners");
    let expected = [
        ("etc/a", "a-b-1.0-1"),
        ("etc/c", "c-2-1"),
        ("etc/d", "a-b-1.0-1"),
    ];
    let expected = expected.map(|(path, entry)| (system.path(path), entry.to_string()));
    assert_eq!(owners, expected.into_iter().collect());
}

#[test]
fn a_missing_database_is_an_error_not_an_empty_one() {
    let system = FakeSystem::new();
    let pacman = Pacman {
        database: system.path("nowhere"),
        ..system.pacman()
    };
    assert!(pacman.installed().is_err());
}

#[test]
fn a_locked_database_is_busy() {
    let system = FakeSystem::new();
    assert!(!system.pacman().busy());
    system.write("var/lib/pacman/db.lck", "");
    assert!(system.pacman().busy());
}

#[test]
fn a_database_entry_name_drops_version_and_release() {
    assert_eq!(name_of("lib32-foo-bar-2:1.0-3"), "lib32-foo-bar");
}

#[test]
fn snap_pac_numbers_are_read_from_its_own_hook() {
    let system = FakeSystem::new();
    system.log("[ALPM] running '05-snap-pac-pre.hook'...");
    system.log("[ALPM-SCRIPTLET] ==> root: 7");
    let offset = system.pacman().marker().log_length();
    for line in [
        "[ALPM] running '05-snap-pac-pre.hook'...",
        "[ALPM-SCRIPTLET] ==> root: 121",
        "[ALPM-SCRIPTLET] ==> home: 4",
        "[ALPM-SCRIPTLET] ==> root: 999",
        // An install script printing the same, outside the hook.
        "[ALPM-SCRIPTLET] >>> ran",
        "[ALPM-SCRIPTLET] ==> fake: 1",
        "[ALPM] running 'zz-snap-pac-post.hook'...",
        "[ALPM-SCRIPTLET] ==> root: 122",
        "[ALPM] running '05-snap-pac-pre.hook'...",
        "[ALPM-SCRIPTLET] ==> ro ot: 1",
        "[ALPM-SCRIPTLET] ==> root: 123",
    ] {
        system.log(line);
    }
    let found = system.pacman().snapshots(offset);
    let taken = |config: &str, number| Snapshot {
        config: config.into(),
        number,
    };
    assert_eq!(found, [taken("root", 121), taken("home", 4)]);
}
