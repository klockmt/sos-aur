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
