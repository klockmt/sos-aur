use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use super::*;
use crate::after::item::Content;

fn surroundings() -> Surroundings {
    Surroundings {
        system: "/".into(),
        home: Some("/h/u".into()),
        config: Some("/h/u/.config".into()),
    }
}

fn file(mode: u32) -> Item {
    Item {
        kind: Kind::File(Content::Hash([0; 32])),
        mode,
        uid: 0,
        gid: 0,
    }
}

fn link() -> Item {
    Item {
        kind: Kind::Link {
            to: "/x".into(),
            file: None,
        },
        ..file(0o777)
    }
}

fn entry(path: impl Into<PathBuf>, before: Option<Item>, after: Option<Item>) -> Advice {
    let owner = Owner::Nobody;
    surroundings().advise(&Finding::Entry {
        subject: Subject::Cron,
        change: Change {
            path: path.into(),
            before,
            after,
        },
        owner,
    })
}

fn new(path: &str) -> Advice {
    entry(path, None, Some(file(0o644)))
}

#[test]
fn a_new_file_is_looked_at_first_and_removed_by_its_quoted_name() {
    let advice = new("/etc/cron.d/a job");
    assert_eq!(
        advice.what,
        "new scheduled job: /etc/cron.d/a job (in no package)"
    );
    assert_eq!(advice.see.as_deref(), Some("less -- '/etc/cron.d/a job'"));
    assert_eq!(
        advice.undo.as_deref(),
        Some("sudo rm -- '/etc/cron.d/a job'")
    );
    assert_eq!(new("/h/u/x").undo.as_deref(), Some("rm -- '/h/u/x'"));
}

/// No command may be built from a name the shell or a reader can be fooled by.
#[test]
fn an_unusual_name_gets_no_command_with_it() {
    let names: [&[u8]; 6] = [
        b"a'b",
        b"a$(x)",
        b"a\nb",
        b"a\x1b[2J",
        b"a\xffb",
        b"a\xe2\x80\xaeb",
    ];
    for name in names {
        let path = Path::new("/etc/cron.d").join(OsStr::from_bytes(name));
        let advice = entry(path, None, Some(file(0o644)));
        assert_eq!(
            advice.see.as_deref(),
            Some("ls -lb -- '/etc/cron.d'"),
            "{name:?}"
        );
        let undo = advice.undo.expect("undo");
        assert!(!undo.contains("sudo"), "{undo}");
        let said = format!("{}{undo}", advice.what);
        assert!(
            !said.chars().any(char::is_control) && !said.contains('\u{202e}'),
            "{said}"
        );
    }
}

#[test]
fn an_edit_is_never_undone_by_removing_the_file() {
    let edited = Item {
        kind: Kind::File(Content::Hash([1; 32])),
        ..file(0o644)
    };
    let changed = entry("/etc/profile", Some(file(0o644)), Some(edited.clone()));
    assert_eq!(changed.undo.as_deref(), Some("sudoedit -- '/etc/profile'"));
    let home = entry("/h/u/.bashrc", Some(file(0o644)), Some(edited));
    assert_eq!(
        home.undo.as_deref(),
        Some("take it out of /h/u/.bashrc by hand")
    );
    let gone = entry("/etc/profile", Some(file(0o644)), None);
    assert!(gone.what.starts_with("removed "), "{}", gone.what);
    assert!(gone.see.is_none() && !gone.undo.expect("undo").contains("rm "));
}

#[test]
fn permissions_and_links_are_put_back_as_they_were() {
    let undo = |before, after| entry("/etc/x", before, after).undo.expect("undo");
    let open = undo(Some(file(0o640)), Some(file(0o666)));
    assert_eq!(open, "sudo chmod 640 -- '/etc/x'");
    let taken = Item {
        uid: 1000,
        ..file(0o4755)
    };
    assert_eq!(
        undo(Some(file(0o755)), Some(taken)),
        "sudo chown 0:0 -- '/etc/x' && sudo chmod 755 -- '/etc/x'"
    );
    let moved = Item {
        kind: Kind::Link {
            to: "/tmp/evil".into(),
            file: None,
        },
        ..link()
    };
    assert_eq!(
        undo(Some(link()), Some(moved.clone())),
        "sudo ln -sfnT -- '/x' '/etc/x'"
    );
    assert_eq!(undo(Some(link()), None), "sudo ln -sT -- '/x' '/etc/x'");
    let replaced = entry("/h/u/x", Some(moved), None).undo.expect("undo");
    assert_eq!(replaced, "ln -sT -- '/tmp/evil' '/h/u/x'");
}

#[test]
fn an_enabled_service_is_disabled_by_the_right_systemctl() {
    for (dir, undo) in [
        (
            "/etc/systemd/system",
            "sudo systemctl disable --now -- 'a.service'",
        ),
        (
            "/etc/systemd/user",
            "sudo systemctl --global disable -- 'a.service'",
        ),
        (
            "/h/u/.config/systemd/user",
            "systemctl --user disable --now -- 'a.service'",
        ),
        (
            "/usr/lib/systemd/system",
            "sudo rm -- '/usr/lib/systemd/system/x.target.wants/a.service'",
        ),
    ] {
        let path = format!("{dir}/x.target.wants/a.service");
        let advice = entry(path, None, Some(link()));
        assert!(
            advice.what.starts_with("service enabled: a.service"),
            "{}",
            advice.what
        );
        assert_eq!(advice.undo.as_deref(), Some(undo));
    }
    let odd = entry(
        "/etc/systemd/system/x.wants/a b.service",
        None,
        Some(link()),
    );
    assert!(odd.what.starts_with("new "), "{}", odd.what);
}

#[test]
fn a_setuid_file_and_the_owner_are_said() {
    let advice = entry("/usr/bin/x", None, Some(file(0o4755)));
    assert!(advice.what.contains("setuid"), "{}", advice.what);
    assert_eq!(advice.see.as_deref(), Some("ls -l -- '/usr/bin/x'"));
    let change = Change {
        path: "/etc/sudoers".into(),
        before: Some(file(0o440)),
        after: Some(file(0o440)),
    };
    let advice = surroundings().advise(&Finding::Entry {
        subject: Subject::Sudo,
        change,
        owner: Owner::Untouched("sudo".into()),
    });
    assert!(
        advice
            .what
            .ends_with("(belongs to sudo, not installed by this run)")
    );
    assert_eq!(advice.see.as_deref(), Some("pacman -Qkk -- sudo"));
}

#[test]
fn the_shim_is_put_back_by_enable() {
    let replaced = entry("/h/u/.local/bin/paru", Some(link()), Some(file(0o755)));
    assert!(
        replaced
            .what
            .starts_with("sos-aur's own paru link was changed")
    );
    let undo = "rm -- '/h/u/.local/bin/paru' && sos-aur enable";
    assert_eq!(replaced.undo.as_deref(), Some(undo));
    let removed = entry("/h/u/.local/bin/paru", Some(link()), None);
    assert_eq!(removed.undo.as_deref(), Some("sos-aur enable"));
}

#[test]
fn accounts_name_the_user_only() {
    let user = |uid| User {
        name: "mal".into(),
        uid,
        gid: uid,
        home: "/h/mal".into(),
        shell: "/bin/sh".into(),
        password_elsewhere: true,
    };
    let told = |change| {
        surroundings().advise(&Finding::Account {
            change,
            declared_by: Some("pkg".into()),
        })
    };
    let normal = told(AccountChange::NewUser(user(1001)));
    assert_eq!(normal.what, "new user: mal, can log in (declared by pkg)");
    assert_eq!(normal.undo.as_deref(), Some("sudo userdel -- mal"));
    let root = told(AccountChange::NewUser(user(0)));
    assert!(root.what.contains("uid 0"), "{}", root.what);
    assert!(root.undo.expect("undo").ends_with("sudo vipw"));
    let member = |name: &str| {
        told(AccountChange::NewMember {
            group: "wheel".into(),
            user: name.into(),
        })
    };
    assert_eq!(
        member("mal").undo.as_deref(),
        Some("sudo gpasswd -d mal wheel")
    );
    assert_eq!(member("-R /x").undo, None);
}
