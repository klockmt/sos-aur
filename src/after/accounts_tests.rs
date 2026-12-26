use super::*;

const PASSWD: &[u8] = b"root:x:0:0::/root:/usr/bin/bash\n\
    web:x:33:33::/srv:/usr/bin/nologin\n";
const GROUP: &[u8] = b"root:x:0:root\nwheel:x:998:u\n";

fn changes(passwd: &[u8], group: &[u8]) -> Vec<AccountChange> {
    Accounts::read(PASSWD, GROUP).changes(&Accounts::read(passwd, group))
}

fn with(base: &[u8], line: &str) -> Vec<u8> {
    [base, line.as_bytes(), b"\n"].concat()
}

#[test]
fn nothing_differs_when_nothing_changed() {
    assert_eq!(changes(PASSWD, GROUP), []);
}

#[test]
fn a_new_user_is_told_with_its_rights() {
    let passwd = with(PASSWD, "x:x:0:0::/:/bin/sh");
    let [AccountChange::NewUser(user)] = &changes(&passwd, GROUP)[..] else {
        panic!("one new user");
    };
    assert_eq!(
        (user.name.as_str(), user.uid, user.can_log_in()),
        ("x", 0, true)
    );
}

#[test]
fn a_changed_shell_or_password_field_changes_the_user() {
    for line in [
        "web:x:33:33::/srv:/usr/bin/bash",
        "web::33:33::/srv:/usr/bin/nologin",
    ] {
        let passwd =
            String::from_utf8_lossy(PASSWD).replace("web:x:33:33::/srv:/usr/bin/nologin", line);
        let found = changes(passwd.as_bytes(), GROUP);
        assert!(
            matches!(&found[..], [AccountChange::ChangedUser(user)] if user.name == "web"),
            "{line}: {found:?}"
        );
    }
}

/// A second line for a known name must not hide behind the first.
#[test]
fn a_second_root_line_is_a_change() {
    let passwd = with(PASSWD, "root::0:0::/root:/bin/sh");
    assert!(matches!(
        &changes(&passwd, GROUP)[..],
        [AccountChange::ChangedUser(user)] if !user.password_elsewhere
    ));
}

#[test]
fn members_added_and_users_removed_are_told() {
    let group = String::from_utf8_lossy(GROUP).replace("wheel:x:998:u", "wheel:x:998:u,web");
    let member = AccountChange::NewMember {
        group: "wheel".into(),
        user: "web".into(),
    };
    assert_eq!(changes(PASSWD, group.as_bytes()), [member]);
    let only_root = b"root:x:0:0::/root:/usr/bin/bash\n";
    assert_eq!(
        changes(only_root, GROUP),
        [AccountChange::RemovedUser("web".into())]
    );
}

#[test]
fn a_line_it_cannot_understand_is_said_once_it_is_new() {
    for line in ["+nis", "a:x:one:1::/:/bin/sh", "b\u{fffd}"] {
        let passwd = with(PASSWD, line);
        assert_eq!(
            changes(&passwd, GROUP),
            [AccountChange::StrangeLine("/etc/passwd")],
            "{line}"
        );
        assert_eq!(
            Accounts::read(&passwd, GROUP).changes(&Accounts::read(&passwd, GROUP)),
            []
        );
    }
}
