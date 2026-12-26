use super::*;

fn judged(path: &str, text: &str) -> Option<(Level, String)> {
    let rule = rule_of(path).unwrap_or_else(|| panic!("no rule for {path}"));
    rule.judge(text).map(|hit| (hit.level, hit.line))
}

fn asks(path: &str, text: &str) -> bool {
    matches!(judged(path, text), Some((Suspicious, _)))
}

fn both(path: &str, caught: &[&str], passed: &[&str]) {
    for text in caught {
        assert!(asks(path, text), "{path}: {text:?}");
    }
    for text in passed {
        assert!(!asks(path, text), "{path}: {text:?}");
    }
}

#[test]
fn udev_rules_that_start_something() {
    both(
        "usr/lib/udev/rules.d/90-x.rules",
        &[
            "ACTION==\"add\", RUN+=\"/usr/bin/x\"",
            "RUN += \"/x\"",
            "PROGRAM=\"/x %k\", SYMLINK+=\"y\"",
            "IMPORT{program}=\"/x\"",
            "TAG+=\"systemd\", ENV{SYSTEMD_WANTS}=\"x.service\"",
            "KERNEL==\"sd*\", \\\nRUN{program}+=\"/x\"",
        ],
        &[
            "SUBSYSTEM==\"usb\", MODE=\"0660\", TAG+=\"uaccess\"",
            "# RUN+=\"/x\"",
            "RUN{builtin}+=\"kmod load x\"",
            "IMPORT{builtin}=\"usb_id\"",
        ],
    );
}

#[test]
fn presets_and_modprobe_commands() {
    both(
        "usr/lib/systemd/system-preset/90-x.preset",
        &["enable x.service", "  enable *"],
        &["disable x.service", "# enable x.service"],
    );
    both(
        "usr/lib/modprobe.d/x.conf",
        &["install foo /bin/sh -c 'x'", "remove foo /x"],
        &["blacklist foo", "options foo a=1", "softdep foo pre: bar"],
    );
}

#[test]
fn tmpfiles_that_write_where_it_matters() {
    both(
        "usr/lib/tmpfiles.d/x.conf",
        &[
            "f /etc/ld.so.preload 0644 - - - /tmp/x.so",
            "w+ /etc/sudoers.d/x - - - - x",
            "L+ /etc/systemd/system/a.service - - - - /opt/a",
            "C /root/.ssh - - - - /usr/share/x",
            "z /usr/bin/x 4755 root root",
        ],
        &[
            "d /var/lib/x 0750 x x",
            "d /var/log/journal 2755 root systemd-journal",
            "L /etc/localtime - - - - /usr/share/zoneinfo/UTC",
            "f /run/x 0644",
        ],
    );
}

#[test]
fn accounts_that_amount_to_root() {
    both(
        "usr/lib/sysusers.d/x.conf",
        &["m x wheel", "u toor 0 - /root", "u x 0:0", "u! x 1000:0"],
        &[
            "u x 55 \"x\"",
            "g x -",
            "m x video",
            "u root 0 \"root\" /root",
            "r - 500-999",
        ],
    );
}

/// Each is how systemd 263 reads the line, not how it looks.
#[test]
fn tmpfiles_fields_are_read_as_systemd_reads_them() {
    both(
        "usr/lib/tmpfiles.d/x.conf",
        &[
            "f \"/etc/sudoers.d/x\" 0440",
            "\"f\" /etc/sudoers.d/\"x\" 0440",
            "f //etc///sudoers.d/./x 0440",
            "f /etc/sudo\\x65rs.d/x 0440",
            "f %h/.ssh/authorized_keys 0600",
            "f %S/../x 0600",
            "f /x/%Q 0600",
            "f /x 04755",
            "f /lib/systemd/system/a.service",
            "f /etc/xdg/systemd/user/a.service",
            // The places judged in packages, and the directories above them.
            "f /etc/pacman.d/hooks/a.hook",
            "L+ /etc/pacman.d/hooks - - - - /tmp/x",
            "f /var/spool/cron/root",
            "f /usr/lib/systemd/system-generators/a",
            "f /etc/doas.conf",
            "f /etc/polkit-1",
            "w /proc/sys/kernel/modprobe - - - - /tmp/x",
            "z /etc/shadow 0644",
            "a /etc/sudoers - - - - u:x:rw",
            "t /usr/bin/x - - - - security.capability=x",
            "d /etc/sudoers.d 0777",
            "d /root 0700 nobody",
            "R /etc/ssh",
        ],
        &[
            "d /var/lib/%m 0755 root root",
            "f \"/var/lib/x y\" 0644",
            "f %t/x 0644",
            "f /usr/share/x/100%% 0644",
            "q /home 0755 - - -",
            "d /etc/sudoers.d 0750 root root",
            "x /etc/ssh",
            "d %C/x - - - 1d",
        ],
    );
    both(
        "usr/share/user-tmpfiles.d/x.conf",
        &["L %h/.config/autostart/a - - - - /x"],
        &["d %h/.local/share/x 0755"],
    );
}

#[test]
fn sysusers_fields_are_read_as_systemd_reads_them() {
    both(
        "usr/lib/sysusers.d/x.conf",
        &[
            "\"m\" x \"wh\"eel",
            "u x -:wheel",
            "u x 914:root",
            "u x -:r\\x6fot",
            "m x %g",
            "m x shadow",
        ],
        // A path never gives id 0 or a group in use: systemd picks a free one.
        &[
            "u x 55 \"a %h \\t\"",
            "u x - \"x\" /var/lib/x",
            "g x 0",
            "u x /etc/shadow",
            "u! libvirt-qemu /var/lib/libvirt \"Libvirt QEMU user\"",
        ],
    );
}

#[test]
fn settings_that_load_or_run_code() {
    both(
        "usr/lib/sysctl.d/x.conf",
        &[
            "kernel.core_pattern=|/x",
            "kernel/core_pattern = |/x",
            "-kernel.modprobe=/x",
        ],
        &["kernel.core_pattern=core", "net.ipv4.ip_forward=1"],
    );
    both(
        "usr/lib/environment.d/x.conf",
        &["LD_PRELOAD=/x.so", "LD_LIBRARY_PATH=/x"],
        &["PATH=$PATH:/opt/x"],
    );
    both(
        "usr/lib/systemd/system.conf.d/x.conf",
        &["DefaultEnvironment=LD_PRELOAD=/x.so"],
        &["DefaultTimeoutStopSec=5"],
    );
}

#[test]
fn library_directories_anyone_can_write_are_asked_about() {
    both(
        "etc/ld.so.conf.d/x.conf",
        &["/tmp/lib", "/home/u/lib", "lib", "/usr/../tmp"],
        &["/usr/lib/jvm/lib", "/opt/x/lib"],
    );
    assert_eq!(
        judged("etc/ld.so.conf.d/x.conf", "/opt/x/lib"),
        Some((Notice, "/opt/x/lib".into()))
    );
}

/// Arch's `ld.so.conf` includes `/usr/lib/ld.so.conf.d` as well.
#[test]
fn library_lists_under_usr_lib_are_judged_too() {
    both(
        "usr/lib/ld.so.conf.d/x.conf",
        &["/tmp/lib", "include /tmp/x.conf"],
        &["/usr/lib/x"],
    );
    both(
        "etc/ld.so.conf",
        &["include /usr/lib/other/*.conf"],
        &["include /usr/lib/ld.so.conf.d/*.conf"],
    );
    assert!(super::super::place::concerns("usr/lib/ld.so.conf.d/x.conf"));
}

#[test]
fn polkit_actions_that_grant() {
    let action = |answer: &str| format!("<action><allow_active>{answer}</allow_active></action>");
    let path = "usr/share/polkit-1/actions/x.policy";
    for answer in [
        "yes",
        " yes\n",
        "&#121;es",
        "<![CDATA[yes]]>",
        "<!-- -->yes",
    ] {
        assert!(asks(path, &action(answer)), "{answer}");
    }
    for answer in [
        "no",
        "auth_self",
        "auth_admin",
        "auth_admin_keep",
        "auth_self_keep",
    ] {
        assert!(!asks(path, &action(answer)), "{answer}");
    }
    assert!(asks(path, "<allow_any >yes</allow_any>"));
}

/// polkit 128 takes each of these as `yes`.
#[test]
fn a_polkit_action_is_read_as_the_xml_it_is() {
    let path = "usr/share/polkit-1/actions/x.policy";
    for element in [
        // `#` starts no comment in XML.
        "<allow_active>auth_admin</allow_active><x>\n# </x><allow_any>yes</allow_any>",
        "<allow_active>no<!-- -->yes</allow_active>",
        "<allow_active>no<![CDATA[]]>yes</allow_active>",
        "<allow_active>no<?x?>yes</allow_active>",
        "<allow_active>no<b/>yes</allow_active>",
        "<allow_active a='>no<'>yes</allow_active>",
    ] {
        assert!(asks(path, element), "{element}");
    }
    let entity = "<!DOCTYPE a [<!ENTITY g \"&#60;allow_any>yes&#60;/allow_any>\">]><a>&g;</a>";
    assert!(asks(path, entity));
    let wide: String = "<a/>".chars().flat_map(|c| [c, '\0']).collect();
    assert!(asks(path, &wide));
}

/// Each case is read this way by the program that reads the file.
#[test]
fn a_line_is_read_every_way_its_program_cuts_it() {
    for (path, text) in [
        // udev and systemd do not continue a comment.
        ("usr/lib/udev/rules.d/a.rules", "# note \\\nRUN+=\"/a\"\n"),
        (
            "usr/lib/tmpfiles.d/a.conf",
            "# note \\\nf /etc/sudoers.d/a 0440\n",
        ),
        // udev and kmod join without a blank.
        ("usr/lib/udev/rules.d/a.rules", "RU\\\nN+=\"/a\"\n"),
        ("usr/lib/modprobe.d/a.conf", "ins\\\ntall x /a\n"),
        // systemd ends a line at a carriage return.
        ("usr/lib/sysctl.d/a.conf", "# x\rkernel.modprobe = /a\n"),
        ("usr/lib/udev/rules.d/a.rules", "# x\rRUN+=\"/a\"\r\n"),
        (
            "usr/lib/systemd/system-preset/a.preset",
            "\u{feff}enable a.service\n",
        ),
    ] {
        assert!(asks(path, text), "{path}: {text:?}");
    }
}

#[test]
fn an_included_library_list_is_judged_by_where_it_is() {
    both(
        "etc/ld.so.conf.d/x.conf",
        &[
            "include /tmp/x/*.conf",
            "include\t/etc/ld.so.conf.d/*.conf /var/x.conf",
            "include x.conf",
        ],
        &["include /etc/ld.so.conf.d/*.conf", "/usr/lib/x # not /tmp"],
    );
}

/// systemd-sysctl sets every key a glob matches.
#[test]
fn a_sysctl_glob_is_a_key_it_can_match() {
    both(
        "usr/lib/sysctl.d/x.conf",
        &[
            "kernel.core_patter? = |/x",
            "kernel.modprob* = /x",
            "*/hotplug = /x",
            "kernel.[h]otplug = /x",
        ],
        &[
            "net.ipv4.conf.*.rp_filter = 1",
            "kernel.core_patter? = core",
        ],
    );
}
