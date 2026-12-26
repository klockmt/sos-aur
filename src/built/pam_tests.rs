use super::super::fixture::{FakeInstalled, file, link};
use super::*;
use crate::verdict::Report;

/// Arch's `system-auth`, whose stack ends with an `optional pam_permit.so`.
const SYSTEM_AUTH: &str = "#%PAM-1.0\n\
    auth       required                    pam_faillock.so      preauth\n\
    -auth      [success=2 default=ignore]  pam_systemd_home.so\n\
    auth       [success=1 default=bad]     pam_unix.so          try_first_pass nullok\n\
    auth       [default=die]               pam_faillock.so      authfail\n\
    auth       optional                    pam_permit.so\n\
    auth       required                    pam_env.so\n\
    account    optional                    pam_permit.so\n\
    session    required                    pam_unix.so\n";

fn judged(entries: &[Entry], installed: &FakeInstalled) -> Report {
    let resolved: Vec<(String, &Entry)> = entries
        .iter()
        .map(|entry| (entry.path.clone(), entry))
        .collect();
    let mut found = Found::new("pkg");
    judge(&resolved, installed, &mut found);
    found.report()
}

/// What is asked about a service file of the package's own holding `text`.
fn asked(text: &str) -> Option<String> {
    let entries = [file("etc/pam.d/mine", text)];
    let report = judged(&entries, &FakeInstalled::default());
    let finding = report.findings.first();
    finding.map(|finding| finding.message.clone())
}

#[test]
fn a_permit_that_can_satisfy_the_auth_stack_is_asked_about() {
    for text in [
        "auth sufficient pam_permit.so\n",
        "auth required pam_permit.so\n",
        "auth requisite pam_permit.so\n",
        "auth [success=done] pam_permit.so\n",
        "auth optional pam_permit.so\n",
        "auth optional pam_permit.so\nauth required pam_permit.so\n",
        "auth [default=1] pam_unix.so\nauth required pam_unix.so\nauth optional pam_permit.so\n",
        "auth include system-auth\nauth optional pam_permit.so\n",
        "-AUTH SUFFICIENT pam_permit.so\n",
        "[auth] [sufficient] [/usr/lib/security/pam_permit.so]\n",
        "auth [success=done]pam_permit.so\n",
        "auth \\\n sufficient \\ \n pam_permit.so\n",
        "auth required pam_deny.so # x \\\nauth sufficient pam_permit.so\n",
        "auth sufficient pam_permit.so#\n",
        "\u{feff}auth sufficient pam_permit.so\n",
    ] {
        assert!(asked(text).is_some(), "{text:?}");
    }
}

#[test]
fn a_stock_stack_and_a_permit_outside_auth_stay_a_notice() {
    for text in [
        SYSTEM_AUTH,
        "auth required pam_unix.so\nauth optional pam_permit.so\n",
        "account sufficient pam_permit.so\nsession required pam_permit.so\n",
        "password required pam_permit.so\n",
        "# auth sufficient pam_permit.so\nauth required pam_unix.so\n",
        "auth required pam_unix.so # auth sufficient pam_permit.so\n",
    ] {
        assert_eq!(asked(text), None, "{text:?}");
    }
    let entries = [file("etc/pam.d/mine", SYSTEM_AUTH)];
    let report = judged(&entries, &FakeInstalled::default());
    assert_eq!(report.notices.len(), 1, "{:?}", report.notices);
    let empty = [file("etc/pam.d/mine", "# nothing\n\n")];
    assert_eq!(judged(&empty, &FakeInstalled::default()), Report::default());
}

/// pam_env, pam_faildelay or pam_nologin let anyone by.
#[test]
fn only_a_module_that_checks_someone_keeps_the_auth_stack_closed() {
    for text in [
        "auth required pam_env.so\nauth optional pam_permit.so\n",
        "auth required pam_faildelay.so\nauth optional pam_permit.so\n",
        "auth required pam_faillock.so preauth\nauth optional pam_permit.so\n",
        "auth sufficient pam_unix.so\nauth optional pam_permit.so\n",
        "auth [success=ok default=ignore] pam_unix.so\nauth optional pam_permit.so\n",
        "auth [success=1 default=ignore] pam_env.so\nauth required pam_unix.so\nauth optional pam_permit.so\n",
        // Nobody is checked at all.
        "auth required pam_env.so\n",
        "auth required pam_nologin.so\nauth required pam_shells.so\n",
        "auth required\n",
    ] {
        assert!(asked(text).is_some(), "{text:?}");
    }
    for text in [
        "auth required pam_deny.so\nauth optional pam_permit.so\n",
        "auth requisite pam_rootok.so\nauth optional pam_permit.so\n",
        "auth required pam_fprintd.so\nauth optional pam_permit.so\n",
        "auth [success=1 default=bad] pam_unix.so\nauth optional pam_permit.so\n",
        "auth sufficient pam_rootok.so\n",
        "auth required pam_env.so\nauth include system-auth\n",
        "auth [success=ok default=2] pam_gdm.so\nauth required pam_env.so\n",
        "session required pam_env.so\n",
    ] {
        assert_eq!(asked(text), None, "{text:?}");
    }
}

#[test]
fn modules_and_settings_from_unusual_places_are_asked_about() {
    for text in [
        "session optional /opt/x/pam_x.so\n",
        "session optional /usr/lib/security/../../../opt/pam_x.so\n",
        "auth required ../../../opt/pam_x.so\n",
        "auth required howdy/pam.so\n",
        "auth required /usr/$LIB/security/pam_unix.so\n",
        "auth bogus /tmp/pam_x.so\n",
        "auth include /opt/x/stack\n",
        "auth substack ../../opt/x/stack\n",
        // libpam continues past the NUL and so never sees the `required` line.
        "auth optional pam_permit.so\n\0# \\\nauth required pam_unix.so\n",
        "session optional pam_exec.so /usr/bin/true\n",
    ] {
        assert!(asked(text).is_some(), "{text:?}");
    }
    for text in [
        "auth required /usr/lib/security/pam_unix.so\n",
        "auth required /lib64/security/pam_unix.so\n",
        "auth required /usr/lib64/security/pam_unix.so\n",
        "auth required /usr/lib/security/$ISA/pam_unix.so\n",
        "auth include system-auth\naccount substack system-login\n",
    ] {
        assert_eq!(asked(text), None, "{text:?}");
    }
}

#[test]
fn naming_a_module_the_archive_ships_is_asked_about() {
    for named in ["pam_mine.so", "/lib/security/pam_mine.so"] {
        let entries = [
            file("etc/pam.d/mine", &format!("session optional {named}\n")),
            file("usr/lib/security/pam_mine.so", "elf"),
        ];
        let report = judged(&entries, &FakeInstalled::default());
        assert_eq!(report.findings.len(), 1, "{named}");
    }
}

#[test]
fn a_module_behind_a_shipped_directory_link_is_the_packages_own() {
    let entries = [
        file(
            "etc/pam.d/mine",
            "session optional /usr/lib/security/d/x.so\n",
        ),
        link("usr/lib/security/d", Kind::Symlink, "/opt/x"),
    ];
    let report = judged(&entries, &FakeInstalled::default());
    assert_eq!(report.findings.len(), 1);
}

#[test]
fn shared_and_vendor_settings_are_not_replaced_without_asking() {
    let vendor = FakeInstalled {
        present: &["/usr/lib/pam.d/polkit-1"],
        ..FakeInstalled::default()
    };
    for path in ["etc/pam.d/system-auth", "etc/pam.d/polkit-1"] {
        let entries = [file(path, "auth required pam_unix.so\n")];
        assert_eq!(judged(&entries, &vendor).findings.len(), 1, "{path}");
        let owned = [link(path, Kind::Symlink, "/dev/null")];
        assert_eq!(judged(&owned, &vendor).findings.len(), 1, "{path}");
    }
    for path in ["etc/pam.d/mine", "usr/lib/pam.d/system-auth"] {
        let entries = [file(path, "auth required pam_unix.so\n")];
        assert_eq!(judged(&entries, &vendor).findings, [], "{path}");
    }
}

#[test]
fn what_the_installed_version_owns_may_be_shipped_again() {
    for owned in ["/etc/pam.d/system-auth", "/etc/pam.d/polkit-1"] {
        let installed = FakeInstalled {
            path: owned,
            present: &["/usr/lib/pam.d/polkit-1"],
            ..FakeInstalled::default()
        };
        let entries = [file(&owned[1..], "auth required pam_unix.so\n")];
        assert_eq!(judged(&entries, &installed).findings, [], "{owned}");
    }
    // Its own vendor file is not another package's.
    let installed = FakeInstalled {
        path: "/usr/lib/pam.d/polkit-1",
        present: &["/usr/lib/pam.d/polkit-1"],
        ..FakeInstalled::default()
    };
    let entries = [file("etc/pam.d/polkit-1", "auth required pam_unix.so\n")];
    assert_eq!(judged(&entries, &installed).findings, []);
}

#[test]
fn a_module_that_installed_settings_already_name_is_asked_about() {
    let entries = [file("usr/lib/security/pam_new.so", "elf")];
    let named = FakeInstalled {
        logins: &["-auth optional pam_new.so\n"],
        ..FakeInstalled::default()
    };
    assert_eq!(judged(&entries, &named).findings.len(), 1);

    let there = FakeInstalled {
        present: &["/usr/lib/security/pam_new.so"],
        logins: named.logins,
        ..FakeInstalled::default()
    };
    for installed in [there, FakeInstalled::default()] {
        let report = judged(&entries, &installed);
        assert_eq!(report.findings, []);
        assert_eq!(report.notices.len(), 1);
    }
    let own = FakeInstalled {
        path: "/usr/lib/security/pam_new.so",
        logins: named.logins,
        ..FakeInstalled::default()
    };
    assert_eq!(judged(&entries, &own), Report::default());
}

const MINE: &str = "/etc/pam.d/mine";
const OWN_MODULE: &str = "/usr/lib/security/pam_mine.so";

/// How many findings an update gets whose PAM file holds `new`, when the
/// installed one holds `old`.
fn updated(new: &str, installed: &FakeInstalled) -> usize {
    let entries = [
        file("etc/pam.d/mine", new),
        file("usr/lib/security/pam_mine.so", "elf"),
    ];
    judged(&entries, installed).findings.len()
}

fn holding(old: &'static str) -> FakeInstalled {
    FakeInstalled {
        owned: &[MINE, OWN_MODULE],
        texts: Box::leak(Box::new([(MINE, old)])),
        ..FakeInstalled::default()
    }
}

const LINE: &str = "auth [success=1 default=ignore] pam_mine.so try_first_pass debug\n";

#[test]
fn a_line_the_installed_version_has_for_its_own_module_is_not_asked_again() {
    for new in [
        LINE,
        "  -AUTH\t[success=1 default=ignore]   pam_mine.so \\\n try_first_pass debug # why\n",
    ] {
        assert_eq!(updated(new, &holding(LINE)), 0, "{new:?}");
    }
}

#[test]
fn a_new_or_changed_line_for_an_own_module_still_asks() {
    for new in [
        "session [success=1 default=ignore] pam_mine.so try_first_pass debug\n",
        "auth sufficient pam_mine.so try_first_pass debug\n",
        "auth [success=1 default=ignore] /usr/lib/security/pam_mine.so try_first_pass debug\n",
        "auth [success=1 default=ignore] pam_mine.so try_first_pass\n",
        "auth [success=1 default=ignore] pam_mine.so debug try_first_pass\n",
        "auth [success=1 default=ignore] pam_mine.so try_first_pass debug\nsession optional pam_mine.so\n",
    ] {
        assert_eq!(updated(new, &holding(LINE)), 1, "{new:?}");
    }
}

/// A line that stays the same can still open the stack from another place in it.
#[test]
fn moving_repeating_or_adding_a_line_of_the_same_type_asks() {
    let old =
        "auth required pam_unix.so\nauth sufficient pam_mine.so\nsession required pam_unix.so\n";
    let installed = holding(old);
    for new in [
        "auth sufficient pam_mine.so\nauth required pam_unix.so\n",
        "auth required pam_unix.so\nauth sufficient pam_mine.so\nauth sufficient pam_mine.so\n",
        "auth required pam_unix.so\nauth required pam_env.so\nauth sufficient pam_mine.so\n",
        "auth sufficient pam_mine.so\n",
    ] {
        assert_eq!(updated(new, &installed), 1, "{new:?}");
    }
    // Lines of another type do not move an `auth` line.
    let new =
        "session required pam_env.so\nauth required pam_unix.so\nauth sufficient pam_mine.so\n";
    assert_eq!(updated(new, &installed), 0);
}

#[test]
fn an_own_module_asks_unless_both_files_are_owned_and_readable() {
    for owned in [&[MINE][..], &[OWN_MODULE], &[]] {
        let installed = FakeInstalled {
            owned,
            texts: &[(MINE, LINE)],
            ..FakeInstalled::default()
        };
        assert_eq!(updated(LINE, &installed), 1, "{owned:?}");
    }
    let unreadable = FakeInstalled {
        owned: &[MINE, OWN_MODULE],
        ..FakeInstalled::default()
    };
    assert_eq!(updated(LINE, &unreadable), 1);
    // libpam may not see a line of a file with a NUL.
    assert_eq!(
        updated(
            LINE,
            &holding(concat!(
                "x\0\n",
                "auth [success=1 default=ignore] pam_mine.so try_first_pass debug\n"
            ))
        ),
        1
    );
}

/// An update could point its module anywhere, such as into `/tmp`.
#[test]
fn an_own_module_that_is_a_link_still_asks() {
    let entries = [
        file("etc/pam.d/mine", LINE),
        link("usr/lib/security/pam_mine.so", Kind::Symlink, "/tmp/x.so"),
    ];
    assert_eq!(judged(&entries, &holding(LINE)).findings.len(), 1);
}

#[test]
fn an_installed_line_does_not_excuse_a_permit() {
    let permit = "auth sufficient pam_permit.so\n";
    assert_eq!(updated(permit, &holding(permit)), 1);
}

#[test]
fn words_are_cut_as_libpam_cuts_them() {
    let mut rest = " [a=1 b\\]=2]next  last";
    assert_eq!(word(&mut rest), "a=1 b]=2");
    assert_eq!(word(&mut rest), "next");
    assert_eq!(word(&mut rest), "last");
    assert_eq!(word(&mut rest), "");
    let mut open = "[never closed";
    assert_eq!(word(&mut open), "never closed");
    assert_eq!(open, "");
}
