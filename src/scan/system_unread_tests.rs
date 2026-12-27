//! What could not be read or asked is said, and counts.

use super::*;

#[test]
fn what_the_snapshot_could_not_look_at_is_said() {
    let system = FakeSystem::new();
    for number in 0..20_001 {
        system.write(&format!("etc/profile.d/{number}"), "");
    }
    let mut sources = system.sources();
    let asked = "pacman's DBPath could not be asked: x";
    sources.unchecked.insert(asked.into());
    let snapshot = sources.take().expect("snapshot");
    let found = judge(
        &sources,
        &snapshot,
        &BTreeSet::new(),
        &|_, _| Ok(Vec::new()),
    );
    let said = found
        .unchecked
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(said.contains(asked), "{said}");
    assert!(
        said.contains("etc/profile.d: more than 20000 entries"),
        "{said}"
    );
}

#[test]
fn a_closed_directory_is_not_said_a_second_time_for_what_is_in_it() {
    let system = FakeSystem::new();
    system.dir("etc/sudoers.d");
    let closed = system.path("etc/sudoers.d");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("mode");
    let sources = system.sources();
    let mut snapshot = sources.take().expect("snapshot");
    let inside = format!(
        "{}/x: cannot look at it: permission denied",
        closed.display()
    );
    snapshot.unchecked.insert(inside);
    let found = judge(
        &sources,
        &snapshot,
        &BTreeSet::new(),
        &|_, _| Ok(Vec::new()),
    );
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("mode");
    assert_eq!(found.root_only.len(), 1, "{found:?}");
    assert_eq!(found.unchecked, BTreeSet::new(), "{found:?}");
}

fn said(found: &System) -> String {
    let lines = found.unchecked.iter().cloned();
    lines.collect::<Vec<_>>().join("\n")
}

#[test]
fn a_file_that_says_what_to_run_and_cannot_be_read_is_said() {
    let system = FakeSystem::new();
    let padded = format!("#{}\n/tmp/x &\n", "p".repeat(1 << 20));
    system.write("etc/systemd/system/big.service", &padded);
    system.write("home/u/.bashrc", &padded);
    system.write("etc/profile.d/sealed.sh", "/tmp/x\n");
    let sealed = system.path("etc/profile.d/sealed.sh");
    fs::set_permissions(sealed, fs::Permissions::from_mode(0o000)).expect("mode");
    system.link("etc/profile.d/loop.sh", "loop.sh");
    let found = judged(&system);
    let missed = said(&found);
    for file in ["big.service", ".bashrc", "loop.sh"] {
        assert!(missed.contains(file), "{file}: {missed}");
    }
    let sealed = format!("{:?}", found.root_only);
    assert!(sealed.contains("sealed.sh"), "{sealed}");
}

#[test]
fn a_link_to_nothing_or_to_a_directory_needs_no_line() {
    let system = FakeSystem::new();
    system.dir("home/u/dotfiles");
    system.link("home/u/.config/systemd/user", "../../dotfiles");
    system.link("etc/profile.d/gone.sh", "/nowhere");
    let found = judged(&system);
    assert_eq!(found, System::default(), "{found:?}");
}

#[test]
fn a_library_path_file_that_cannot_be_read_is_said() {
    let system = FakeSystem::new();
    let padded = format!("#{}\n/tmp/lib\n", "p".repeat(1 << 20));
    system.write("etc/ld.so.conf.d/big.conf", &padded);
    let found = judged(&system);
    assert!(said(&found).contains("big.conf"), "{found:?}");
}

#[test]
fn a_closed_directory_in_the_home_is_said() {
    let system = FakeSystem::new();
    system.dir("home/u/.config/autostart");
    let closed = system.path("home/u/.config/autostart");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("mode");
    let found = judged(&system);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("mode");
    assert!(said(&found).contains("autostart"), "{found:?}");
}

fn status(found: System) -> u8 {
    let scanned = crate::scan::report::Scanned {
        system: found,
        ..Default::default()
    };
    crate::scan::report::exit(&scanned)
}

#[test]
fn what_only_root_can_see_does_not_change_the_status() {
    let system = FakeSystem::new();
    system.dir("etc/sudoers.d");
    system.write("etc/profile.d/sealed.sh", "x\n");
    let modes = [("etc/sudoers.d", 0o755), ("etc/profile.d/sealed.sh", 0o644)];
    for (path, _) in modes {
        let path = system.path(path);
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).expect("mode");
    }
    let found = judged(&system);
    for (path, mode) in modes {
        let path = system.path(path);
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
    }
    assert_eq!(status(found), 0);
}

#[test]
fn what_should_have_been_read_and_was_not_changes_the_status() {
    let system = FakeSystem::new();
    let padded = "#".repeat((1 << 20) + 1);
    system.write("etc/systemd/system/big.service", &padded);
    assert_eq!(status(judged(&system)), 3, "a file too large");
    let system = FakeSystem::new();
    system.write("home/u/.bashrc", "x\n");
    let sealed = system.path("home/u/.bashrc");
    fs::set_permissions(sealed, fs::Permissions::from_mode(0o000)).expect("mode");
    assert_eq!(status(judged(&system)), 3, "a sealed file of the user's");
    let system = FakeSystem::new();
    system.write("var/x", "x");
    unit(&system, "etc/systemd/system/a.service", "/var/x", "");
    system.install("x-1-1", &["var/x"]);
    let sources = system.sources();
    let snapshot = sources.take().expect("snapshot");
    let failed = judge(&sources, &snapshot, &BTreeSet::new(), &|_, _| {
        Err("no".into())
    });
    assert_eq!(status(failed), 3, "traur failed");
    let mut gone = sources.clone();
    gone.pacman.database = system.path("nowhere");
    let unknown = judge(&gone, &snapshot, &BTreeSet::new(), &|_, _| Ok(Vec::new()));
    assert_eq!(status(unknown), 3, "owners unknown: {snapshot:?}");
}

#[test]
fn a_passwd_line_that_is_not_understood_is_said() {
    let system = FakeSystem::new();
    // glibc reads a space before the number; this reading does not.
    system.append("etc/passwd", "toor:x: 0:0::/root:/bin/sh\n");
    let found = judged(&system);
    assert!(said(&found).contains("/etc/passwd"), "{found:?}");
}

#[test]
fn something_other_than_a_file_where_commands_are_read_is_said() {
    let system = FakeSystem::new();
    system.dir("etc/profile.d");
    let socket = system.path("etc/profile.d/x.sh");
    let _socket = std::os::unix::net::UnixListener::bind(socket).expect("socket");
    let found = judged(&system);
    assert!(said(&found).contains("x.sh"), "{found:?}");
}
