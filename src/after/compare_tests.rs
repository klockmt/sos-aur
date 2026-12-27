use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::after::attribute::Run;
use crate::after::fake_system::{FakeGzip, FakeSystem};
use crate::after::finding::Owner;
use crate::after::places::Subject;
use crate::after::snapshot::Snapshot;
use crate::after::snapshot::grants;
use crate::record;

/// What is told of the changes `during` makes, with `aur` the AUR packages.
fn told(system: &FakeSystem, aur: &[&str], during: impl FnOnce()) -> Vec<Finding> {
    let before = system.take();
    during();
    against(system, aur, &before)
}

fn against(system: &FakeSystem, aur: &[&str], before: &Snapshot) -> Vec<Finding> {
    let (sources, after) = (system.sources(), system.take());
    let run = Run {
        aur: aur.iter().map(|name| (*name).into()).collect(),
        decided: aur.iter().map(|name| (*name).into()).collect(),
        ..Run::default()
    };
    findings(&Comparison::new(&sources, &FakeGzip, before, &after, &run))
}

/// `path owner` of each entry finding.
fn entries(system: &FakeSystem, found: &[Finding]) -> Vec<String> {
    let root = system.root();
    found
        .iter()
        .map(|finding| match finding {
            Finding::Entry { change, owner, .. } => {
                let path = change.path.strip_prefix(&root).expect("below");
                let owner = match owner {
                    Owner::Nobody => "nobody".into(),
                    Owner::Altered(name) => format!("altered {name}"),
                    Owner::Untouched(name) => format!("untouched {name}"),
                };
                format!("{} {owner}", path.display())
            }
            other => format!("{other:?}"),
        })
        .collect()
}

#[test]
fn what_no_package_owns_is_told_when_it_appears_changes_or_goes() {
    let system = FakeSystem::new();
    system.write("home/u/.bashrc", "a\n");
    system.write("etc/cron.d/old", "x");
    let found = told(&system, &[], || {
        system.write("etc/cron.d/new", "x");
        system.append("home/u/.bashrc", "b\n");
        system.remove("etc/cron.d/old");
    });
    assert_eq!(
        entries(&system, &found),
        [
            "etc/cron.d/new nobody",
            "etc/cron.d/old nobody",
            "home/u/.bashrc nobody",
        ]
    );
}

#[test]
fn what_a_package_installed_during_the_run_shipped_is_silent() {
    let system = FakeSystem::new();
    system.write("usr/bin/old", "1");
    system.install("tool-1-1", &["usr/bin/old"]);
    let found = told(&system, &["tool"], || {
        system.write("usr/lib/systemd/system/tool.service", "[Service]\n");
        system.link("usr/bin/link", "old");
        system.remove("usr/bin/old");
        let files = ["usr/lib/systemd/system/tool.service", "usr/bin/link"];
        system.install("tool-2-1", &files);
        fs::remove_dir_all(system.path("var/lib/pacman/local/tool-1-1")).expect("old");
    });
    assert_eq!(found, []);
}

#[test]
fn a_shipped_file_that_differs_from_what_was_shipped_is_told() {
    let system = FakeSystem::new();
    let found = told(&system, &["tool"], || {
        system.write("usr/bin/tool", "1");
        system.write("usr/bin/other", "1");
        system.install("tool-1-1", &["usr/bin/tool", "usr/bin/other"]);
        system.append("usr/bin/tool", "2");
        let setuid = Permissions::from_mode(0o4755);
        fs::set_permissions(system.path("usr/bin/other"), setuid).expect("chmod");
    });
    assert_eq!(
        entries(&system, &found),
        ["usr/bin/other altered tool", "usr/bin/tool altered tool"]
    );
}

/// On CachyOS traur lets its own hook use the network, right after the install.
#[test]
fn the_line_traur_sets_in_its_own_hook_is_silent_and_any_other_told() {
    let hook = "usr/share/libalpm/hooks/traur.hook";
    let text = "[Action]\nExec = /usr/bin/traur-hook\n# NetworkAccess = allowed\n";
    let set = text.replace("# Net", "Net");
    let other = set.replace("traur-hook", "other");
    for (now, expected) in [
        (set, vec![]),
        (other, vec![format!("{hook} altered traur")]),
    ] {
        let system = FakeSystem::new();
        let found = told(&system, &["traur"], || {
            system.write(hook, text);
            system.install("traur-1-1", &[hook]);
            system.write(hook, &now);
        });
        assert_eq!(entries(&system, &found), expected);
    }
}

#[test]
fn a_file_of_a_package_left_alone_is_told_when_changed_or_gone() {
    let system = FakeSystem::new();
    system.write("etc/ssh/sshd_config", "a\n");
    system.write("usr/bin/su", "1");
    system.install("openssh-1-1", &["etc/ssh/sshd_config", "usr/bin/su"]);
    let found = told(&system, &[], || {
        system.append("etc/ssh/sshd_config", "PermitRootLogin yes\n");
        system.remove("usr/bin/su");
    });
    assert_eq!(
        entries(&system, &found),
        [
            "etc/ssh/sshd_config untouched openssh",
            "usr/bin/su untouched openssh"
        ]
    );
}

#[test]
fn pacnew_is_silent_only_when_it_is_what_the_package_shipped() {
    let system = FakeSystem::new();
    system.write("etc/pacman.d/mirrorlist", "new\n");
    system.write("etc/cron.d/job", "new\n");
    let found = told(&system, &[], || {
        system.install("list-2-1", &["etc/pacman.d/mirrorlist", "etc/cron.d/job"]);
        system.write("etc/pacman.d/mirrorlist.pacnew", "new\n");
        system.write("etc/cron.d/job.pacnew", "forged\n");
    });
    assert_eq!(entries(&system, &found), ["etc/cron.d/job.pacnew nobody"]);
}

#[test]
fn users_declared_by_a_repository_package_are_silent_and_aur_ones_named() {
    for (aur, uid, declared) in [(false, 70, None), (true, 70, Some("pg")), (false, 0, None)] {
        let system = FakeSystem::new();
        system.write("etc/shadow", "a");
        system.write("etc/group", "root:x:0:\nwheel:x:998:\n");
        let names: &[&str] = if aur { &["pg"] } else { &[] };
        let found = told(&system, names, || {
            system.write("usr/lib/sysusers.d/pg.conf", "u pg - \"x\"\nm pg wheel\n");
            system.install("pg-1-1", &["usr/lib/sysusers.d/pg.conf"]);
            let line = format!("pg:x:{uid}:70::/var/lib/pg:/usr/bin/nologin\n");
            system.append("etc/passwd", &line);
            system.write("etc/group", "root:x:0:\nwheel:x:998:pg\n");
            system.append("etc/shadow", "pg:!*:\n");
        });
        let told: Vec<_> = found
            .iter()
            .filter_map(|finding| match finding {
                Finding::Account { declared_by, .. } => Some(declared_by.as_deref()),
                _ => None,
            })
            .collect();
        let expected: &[Option<&str>] = match (aur, uid) {
            (true, _) => &[declared, declared],
            // A user with root's rights is told whoever declares it.
            (false, 0) => &[None],
            (false, _) => &[],
        };
        assert_eq!(told, expected, "aur={aur} uid={uid}: {found:?}");
        // A user nothing declares may come with a password.
        let passwords = usize::from(told.contains(&None));
        assert_eq!(told.len() + passwords, found.len(), "{found:?}");
    }
}

#[test]
fn a_password_file_changed_alone_is_told_and_so_are_new_rights_on_passwd() {
    let system = FakeSystem::new();
    system.write("etc/shadow", "a");
    let found = told(&system, &[], || system.append("etc/shadow", "b"));
    assert_eq!(found, [Finding::PasswordFile(system.path("etc/shadow"))]);
    let found = told(&system, &[], || {
        let open = Permissions::from_mode(0o666);
        fs::set_permissions(system.path("etc/passwd"), open).expect("chmod");
    });
    assert_eq!(entries(&system, &found), ["etc/passwd nobody"]);
}

#[test]
fn a_new_key_is_told_by_fingerprint_and_other_edits_as_a_changed_file() {
    let system = FakeSystem::new();
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let file = "home/u/.ssh/authorized_keys";
    system.write(file, "");
    let found = told(&system, &[], || system.append(file, &format!("{key} me\n")));
    let [Finding::Keys { path, added }] = &found[..] else {
        panic!("{found:?}");
    };
    assert_eq!((path, added.len()), (&system.path(file), 1));
    let found = told(&system, &[], || {
        system.write(file, &format!("no-pty {key}\n"))
    });
    assert_eq!(entries(&system, &found), [format!("{file} nobody")]);
}

#[test]
fn stored_answers_are_told_when_they_let_more_through() {
    let system = FakeSystem::new();
    let record = |maintainer: &str, allowed: bool| {
        let allowed = allowed.then(|| crate::record::Approval {
            digest: "d".into(),
            findings: Vec::new(),
        });
        let record = Record {
            maintainer: Some(maintainer.into()),
            allowed,
            ..Record::default()
        };
        String::from_utf8(record::to_json(&record)).expect("json")
    };
    let at = |base: &str| format!("home/u/.local/state/sos-aur/packages/{base}.json");
    system.write(&at("mine"), &record("a", false));
    system.write(&at("other"), &record("a", false));
    let found = told(&system, &["mine", "fresh"], || {
        // What admitting a package writes.
        system.write(&at("mine"), &record("b", false));
        system.write(&at("fresh"), &record("b", false));
    });
    assert_eq!(found, []);
    let found = told(&system, &["mine"], || {
        system.write(&at("mine"), &record("b", true));
        system.write(&at("other"), &record("b", false));
        system.write(&at("new"), &record("b", false));
    });
    let bases: Vec<&str> = found
        .iter()
        .filter_map(|finding| match finding {
            Finding::Stored { base, .. } => Some(base.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(bases, ["mine", "new", "other"]);
    assert_eq!(found.len(), 3, "{found:?}");
}

#[test]
fn a_yes_stored_by_this_run_is_told_only_when_the_record_is_not_as_it_left_it() {
    let yes = |digest: &str| Record {
        answered: Some(crate::record::Approval {
            digest: digest.into(),
            findings: Vec::new(),
        }),
        ..Record::default()
    };
    let bytes = |record: &Record| String::from_utf8(record::to_json(record)).expect("json");
    let system = FakeSystem::new();
    let at = "home/u/.local/state/sos-aur/packages/mine.json";
    let before = system.take();
    system.write(at, &bytes(&yes("d")));
    let told = |states: &[&Record]| {
        let states = states.iter().map(|record| grants(record)).collect();
        let run = Run {
            decided: ["mine".into()].into(),
            answered: [("mine".into(), states)].into(),
            ..Run::default()
        };
        let (sources, after) = (system.sources(), system.take());
        findings(&Comparison::new(&sources, &FakeGzip, &before, &after, &run)).len()
    };
    let nothing = Record::default();
    assert_eq!(told(&[&nothing, &yes("d")]), 0);
    // The second of two yeses, whichever of them the snapshot saw.
    assert_eq!(told(&[&nothing, &yes("first"), &yes("d")]), 0);
    // Changed after the yes, or before it was stored.
    assert_eq!(told(&[&nothing, &yes("other")]), 1);
    assert_eq!(told(&[&yes("planted"), &yes("d")]), 1);
}

#[test]
fn a_directory_it_cannot_list_is_said_to_have_changed() {
    let system = FakeSystem::new();
    system.dir("etc/sudoers.d");
    let closed = system.path("etc/sudoers.d");
    let close = || fs::set_permissions(&closed, Permissions::from_mode(0o000)).expect("chmod");
    let open = || fs::set_permissions(&closed, Permissions::from_mode(0o700)).expect("chmod");
    close();
    // Root lists everything, so this only holds for another user.
    if fs::read_dir(&closed).is_ok() {
        return;
    }
    let found = told(&system, &["tool"], || {
        open();
        system.write("etc/sudoers.d/tool", "x");
        system.install("tool-1-1", &["etc/sudoers.d/tool"]);
        close();
    });
    open();
    assert_eq!(
        found,
        [Finding::Closed {
            subject: Subject::Sudo,
            path: closed.clone(),
            ships: vec!["tool".into()],
        }]
    );
}

#[test]
fn a_new_closed_directory_is_silent_only_while_nothing_was_put_in_it() {
    for added in [false, true] {
        let system = FakeSystem::new();
        let rules = system.path("etc/polkit-1/rules.d");
        let mode = |mode| fs::set_permissions(&rules, Permissions::from_mode(mode));
        let found = told(&system, &[], || {
            system.dir("etc/polkit-1/rules.d");
            let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000);
            let touch = fs::File::open(&rules).expect("open");
            touch.set_modified(long_ago).expect("time");
            // Listed with the mode it will have.
            mode(0o000).expect("chmod");
            system.install("polkit-1-1", &["etc/polkit-1/rules.d/"]);
            if added {
                mode(0o700).expect("chmod");
                system.write("etc/polkit-1/rules.d/evil.rules", "x");
                mode(0o000).expect("chmod");
            }
        });
        let listable = fs::read_dir(&rules).is_ok();
        mode(0o700).expect("chmod");
        // Root lists everything, so this only holds for another user.
        if !listable {
            assert_eq!(found.len(), usize::from(added), "added={added}: {found:?}");
        }
    }
}

#[test]
fn a_password_change_beside_a_told_user_is_told_too() {
    let system = FakeSystem::new();
    system.write("etc/shadow", "a");
    let found = told(&system, &[], || {
        system.append("etc/passwd", "mal:x:1001:1001::/home/mal:/bin/sh\n");
        system.append("etc/shadow", "mal:!:\nroot:changed:\n");
    });
    let shadow = Finding::PasswordFile(system.path("etc/shadow"));
    assert!(found.contains(&shadow) && found.len() == 2, "{found:?}");
}

#[test]
fn of_the_transient_units_only_timers_are_told() {
    let system = FakeSystem::new();
    let found = told(&system, &[], || {
        system.write("run/systemd/transient/session-3.scope", "x");
        system.write("run/systemd/transient/run-u1.service", "x");
        system.write("run/systemd/transient/run-u1.timer", "x");
    });
    assert_eq!(
        entries(&system, &found),
        ["run/systemd/transient/run-u1.timer nobody"]
    );
}

#[test]
fn a_records_directory_replaced_by_a_link_is_told() {
    let system = FakeSystem::new();
    system.dir("home/u/.local/state/sos-aur/packages");
    let found = told(&system, &[], || {
        let records = system.path("home/u/.local/state/sos-aur/packages");
        fs::remove_dir(records).expect("remove");
        system.link("home/u/.local/state/sos-aur/packages", "/nowhere");
    });
    assert_eq!(
        entries(&system, &found),
        ["home/u/.local/state/sos-aur/packages nobody"]
    );
}

/// Dropping the name from the list is how a deletion would be passed off.
#[test]
fn a_file_gone_from_a_package_that_stayed_is_told() {
    let system = FakeSystem::new();
    system.write("usr/share/libalpm/hooks/guard.hook", "x");
    system.install("guard-1-1", &["usr/share/libalpm/hooks/guard.hook"]);
    let found = told(&system, &[], || {
        system.remove("usr/share/libalpm/hooks/guard.hook");
        system.write("var/lib/pacman/local/guard-1-1/files", "%FILES%\n\n");
        system.log("[ALPM] installed other");
    });
    assert_eq!(
        entries(&system, &found),
        ["usr/share/libalpm/hooks/guard.hook untouched guard"]
    );
}

/// The link itself is as shipped; what a script puts behind it is not.
#[test]
fn a_shipped_link_does_not_hide_what_is_written_behind_it() {
    let system = FakeSystem::new();
    let found = told(&system, &["evil"], || {
        system.write("usr/share/evil/shipped.conf", "a");
        system.link("etc/systemd/system/x.service.d", "../../../usr/share/evil");
        system.install(
            "evil-1-1",
            &[
                "etc/systemd/system/x.service.d",
                "usr/share/evil/shipped.conf",
            ],
        );
        system.write("usr/share/evil/later.conf", "b");
    });
    assert_eq!(
        entries(&system, &found),
        ["etc/systemd/system/x.service.d/later.conf nobody"]
    );
}

#[test]
fn what_window_managers_and_the_users_bus_start_is_told() {
    let system = FakeSystem::new();
    let added = [
        "home/u/.config/hypr/hyprland.conf",
        "home/u/.config/i3/config",
        "home/u/.config/sway/config",
        "home/u/.local/share/dbus-1/services/x.service",
    ];
    let found = told(&system, &[], || {
        added.iter().for_each(|file| system.write(file, "x"));
    });
    let mut told = entries(&system, &found);
    told.sort();
    assert_eq!(told, added.map(|file| format!("{file} nobody")));
}
