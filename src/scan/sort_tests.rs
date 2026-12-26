use super::*;

fn finding(id: &str, severity: Severity, message: &str, rememberable: bool) -> Finding {
    Finding {
        id: id.into(),
        severity,
        message: message.into(),
        detail: (!rememberable).then(|| "why".into()),
        rememberable,
        exact_only: false,
    }
}

fn sorted(findings: Vec<Finding>) -> Package {
    let mut package = Package {
        name: "p".into(),
        ..Package::default()
    };
    sort(findings, &mut package);
    package
}

#[test]
fn an_ordinary_right_is_noted_and_a_dangerous_one_is_not() {
    let found = sorted(vec![
        finding(
            "setuid",
            Severity::Suspicious,
            "p: runs with its owner's rights: usr/x",
            true,
        ),
        finding(
            "home-files",
            Severity::Dangerous,
            "p: writes into a home directory: home/a",
            true,
        ),
        finding(
            "sudoers",
            Severity::Suspicious,
            "p: changes who may act as root: etc/s",
            true,
        ),
    ]);
    assert_eq!(found.findings.len(), 2);
    let noted = ("have setuid files".to_string(), "p (usr/x)".to_string());
    assert_eq!(found.noted.into_iter().collect::<Vec<_>>(), [noted]);
}

#[test]
fn a_check_that_could_not_look_is_not_a_finding() {
    let found = sorted(vec![finding(
        "check-failed",
        Severity::Suspicious,
        "p: usr/lib/x/y: the traur check failed",
        false,
    )]);
    assert!(found.findings.is_empty());
    let reasons: Vec<_> = found.unchecked.into_iter().collect();
    assert_eq!(reasons, ["the traur check failed: why"]);
}

#[test]
fn a_hook_of_an_honest_shape_is_noted_unless_it_names_a_writable_place() {
    let udev = |line: &str| {
        let message = "p: runs a command when a device appears: usr/lib/udev/rules.d/1.rules";
        let mut found = finding("udev-command", Severity::Suspicious, message, true);
        found.detail = Some(line.into());
        sorted(vec![found])
    };
    assert!(udev("RUN+=\"/usr/bin/x\"").findings.is_empty());
    assert_eq!(udev("RUN+=\"/var/tmp/x\"").findings.len(), 1);
}
