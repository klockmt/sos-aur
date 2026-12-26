use super::*;

fn enables(script: &str) -> bool {
    acts(script)
        .iter()
        .any(|act| matches!(act, Act::Enables(_)))
}

#[test]
fn finds_enabling_commands_however_they_are_written() {
    for script in [
        "systemctl enable a.service",
        "post_install() {\n  systemctl --now enable a\n}",
        "  /usr/bin/systemctl --global enable a",
        "if true; then systemctl reenable a; fi",
        "true && SYSTEMD_OFFLINE=1 systemctl preset a",
        "sys'tem'ctl en\\able a",
        "systemctl \\\n  enable a",
        "sh -c 'systemctl enable a'",
        "eval \"systemctl enable a\"",
        "bash <<EOF\nsystemctl enable a\nEOF",
        "ln -s /usr/lib/systemd/system/a.service /etc/systemd/system/multi-user.target.wants/a.service",
        "x=$(systemctl enable a)",
    ] {
        assert!(enables(script), "{script:?}");
    }
}

#[test]
fn text_that_is_printed_is_not_a_command() {
    for script in [
        "echo 'systemctl enable a.service'",
        "echo \"  # systemctl enable a\"",
        "printf '%s\\n' \"run: systemctl enable a\"",
        "  # systemctl enable a",
        "cat <<EOF\n  systemctl enable a\nEOF\necho done",
        "cat <<-'END' >&2\n\tsystemctl enable a\n\tEND",
        "cat <<<'systemctl enable a'",
        "msg2 To start it: systemctl enable a",
        "systemctl daemon-reload",
        "systemctl disable a; systemctl is-enabled a",
        "rm /etc/systemd/system/multi-user.target.wants/a.service",
    ] {
        assert!(!enables(script), "{script:?}: {:?}", acts(script));
    }
}

#[test]
fn lists_the_paths_a_script_names() {
    let script = "post_install() { /usr/lib/x/setup --a=/b; sh \"/opt/y\" /; }\n# /usr/no\nExec = /usr/bin/z %u\n";
    assert_eq!(paths(script), ["usr/lib/x/setup", "opt/y", "usr/bin/z"]);
}

#[test]
fn finds_capabilities_and_the_file_they_are_put_on() {
    let expected = [Act::Capability(
        "setcap cap_net_raw+ep /usr/bin/ping".into(),
        "/usr/bin/ping".into(),
    )];
    for script in [
        "setcap 'cap_net_raw+ep' /usr/bin/ping 2>/dev/null || true",
        "setcap cap_net_raw+ep /usr/bin/ping >>/var/log/x 2>&1",
        "setcap cap_net_raw+ep \"/usr/bin/ping\" &>/dev/null",
        "if x; then setcap cap_net_raw+ep /usr/bin/ping </dev/null; fi",
    ] {
        assert_eq!(acts(script), expected, "{script}");
    }
    assert!(acts("setcap -r /usr/bin/ping; setcap -v x=ep /y; echo setcap x /y").is_empty());
}

#[test]
fn finds_what_a_shell_or_interpreter_is_given() {
    let script = "A=1 . /usr/lib/a/env; source /b && sudo -u x /bin/bash -e /c\ncat /d\n";
    assert_eq!(interpreted(script), ["usr/lib/a/env", "b", "c"]);
    assert_eq!(
        acts("sudo systemctl enable a; nohup systemctl enable b").len(),
        2
    );
}
