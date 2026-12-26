use std::fs::File;

use super::*;
use crate::after::fake_system::FakeSystem;

#[test]
fn reads_places_users_keys_records_and_owners() {
    let system = FakeSystem::new();
    system.write("etc/cron.d/x", "x");
    system.write("home/u/.ssh/authorized_keys", "nonsense\n");
    system.write("home/u/.local/state/sos-aur/packages/a.json", "not json");
    system.install("cron-1-1", &["etc/cron.d/x"]);
    let found = system.take();
    let cron = system.path("etc/cron.d/x");
    assert!(found.items.contains_key(&cron));
    assert_eq!(
        found.owners.get(&cron).map(String::as_str),
        Some("cron-1-1")
    );
    assert_eq!(found.accounts.users.len(), 1);
    let keys = &found.keys[&system.path("home/u/.ssh/authorized_keys")];
    assert_eq!(keys.strange, 1);
    assert_eq!(found.stored.keys().collect::<Vec<_>>(), ["a"]);
    assert_eq!(found.installed.len(), 1);
    assert_eq!(found.marker, system.pacman().marker());
}

#[test]
fn without_users_or_a_database_there_is_no_snapshot() {
    let system = FakeSystem::new();
    system.remove("etc/passwd");
    let error = system.sources().take().expect_err("no passwd");
    assert!(error.contains("etc/passwd"), "{error}");
    let system = FakeSystem::new();
    let mut sources = system.sources();
    sources.pacman.database = system.path("nowhere");
    assert!(sources.take().is_err());
}

#[test]
fn an_unparsable_record_is_compared_by_its_bytes() {
    assert_ne!(stored(b"one").grants, stored(b"two").grants);
}

#[test]
fn a_file_too_large_to_believe_is_not_read() {
    let system = FakeSystem::new();
    let passwd = File::create(system.path("etc/passwd")).expect("passwd");
    passwd.set_len(1 << 40).expect("sparse");
    let error = system.sources().take().expect_err("too large");
    assert!(error.contains("more than"), "{error}");
}

#[test]
fn a_prompt_writing_fish_variables_changes_nothing() {
    let system = FakeSystem::new();
    let file = "home/u/.config/fish/fish_variables";
    system.write(file, "SETUVAR _tide_prompt_1:a\n");
    let before = system.take();
    system.write(file, "SETUVAR _tide_prompt_2:b\n");
    assert_eq!(system.take().items, before.items);
    system.append(file, "SETUVAR fish_user_paths:/tmp/x\n");
    assert_ne!(system.take().items, before.items);
}
