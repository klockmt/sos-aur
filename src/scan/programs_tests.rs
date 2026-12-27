use super::*;

fn paths(file: &str, text: &str) -> Vec<Vec<String>> {
    let found = commands(Path::new(file), text, Some(Path::new("/home/u")));
    found.into_iter().map(|command| command.paths).collect()
}

#[test]
fn a_unit_gives_its_exec_lines_only() {
    let unit =
        "[Service]\nExecStart=-/var/lib/x/x --a\nEnvironment=P=/tmp/no\n#ExecStart=/tmp/no\n";
    assert_eq!(
        paths("/etc/systemd/system/x.service", unit),
        [["/var/lib/x/x"]]
    );
    let drop_in = "[Service]\nExecStartPre=sh -c '/tmp/a; %h/.x'\n";
    let found = commands(
        Path::new("/etc/systemd/system/a.service.d/o.conf"),
        drop_in,
        Some(Path::new("/home/u")),
    );
    assert_eq!(found[0].paths, ["/tmp/a", "/home/u/.x"]);
    assert!(found[0].interpreted);
}

#[test]
fn hooks_udev_rules_modprobe_and_cron_are_read() {
    assert_eq!(
        paths("/etc/pacman.d/hooks/a.hook", "Exec = /usr/bin/x /etc/y\n"),
        [["/usr/bin/x", "/etc/y"]]
    );
    let udev = "ACTION==\"add\", RUN+=\"/tmp/u %k\", ENV{A}=\"/tmp/no\"\n";
    assert_eq!(paths("/etc/udev/rules.d/1.rules", udev), [["/tmp/u"]]);
    assert_eq!(
        paths(
            "/etc/modprobe.d/a.conf",
            "install snd /tmp/m\noptions x y=/z\n"
        ),
        [["/tmp/m"]]
    );
    assert_eq!(
        paths("/etc/cron.d/a", "* * * * * root /var/tmp/c >/dev/null\n"),
        [["/var/tmp/c", "/dev/null"]]
    );
}

#[test]
fn a_continued_line_is_one_line() {
    let unit = "[Service]\nExecStart=/usr/bin/sh \\\n# between\n  /tmp/x\n";
    let found = commands(Path::new("/etc/systemd/system/a.service"), unit, None);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].paths, ["/usr/bin/sh", "/tmp/x"]);
    assert!(found[0].interpreted);
    assert_eq!(paths("/etc/profile", "sh /tm\\\np/x\n"), [["/tmp/x"]]);
    let udev = "RUN+=\"/bin/sh \\\n/tmp/u\"\n";
    assert_eq!(
        paths("/etc/udev/rules.d/1.rules", udev),
        [["/bin/sh", "/tmp/u"]]
    );
    // An escaped backslash, and a comment, end their line.
    assert_eq!(paths("/etc/profile", "a \\\\\n/tmp/y\n"), [["/tmp/y"]]);
    assert_eq!(paths("/etc/profile", "# a \\\n/tmp/z\n"), [["/tmp/z"]]);
}

#[test]
fn a_units_specifiers_for_temporary_and_runtime_places_are_filled_in() {
    let unit = "[Service]\nExecStart=%T/a %V/b %t/c %%T/d\n";
    let system = paths("/etc/systemd/system/a.service", unit);
    assert_eq!(system, [["/tmp/a", "/var/tmp/b", "/run/c"]]);
    let user = paths("/home/u/.config/systemd/user/a.service", unit);
    let runtime = format!("/run/user/{}/c", rustix::process::getuid().as_raw());
    assert_eq!(user[0][2], runtime);
    // Cron reads `%` as a new line.
    assert_eq!(paths("/etc/cron.d/a", "x /tmp/%T\n"), [["/tmp/%T"]]);
}

#[test]
fn the_home_written_as_a_variable_and_an_udev_import_are_followed() {
    let shell = "$HOME/.a &\n${HOME}/.b &\n";
    assert_eq!(
        paths("/home/u/.bashrc", shell),
        [["/home/u/.a"], ["/home/u/.b"]]
    );
    let udev = "IMPORT{program}=\"/tmp/i\", IMPORT{builtin}=\"/tmp/no\"\n";
    assert_eq!(paths("/etc/udev/rules.d/1.rules", udev), [["/tmp/i"]]);
}

#[test]
fn a_continuation_that_starts_like_a_comment_is_part_of_its_line() {
    // To a shell this is `true a#; /tmp/x`, and `a#` starts no comment.
    let shell = "true a\\\n#; /tmp/x\n";
    assert_eq!(paths("/etc/profile", shell), [["/tmp/x"]]);
}
