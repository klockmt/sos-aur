use super::*;

fn finding(severity: Severity, message: &str) -> Finding {
    Finding {
        id: "x".into(),
        severity,
        message: message.into(),
        detail: Some("why".into()),
        rememberable: true,
        exact_only: false,
    }
}

fn package(name: &str) -> Package {
    Package {
        name: name.into(),
        version: "1-1".into(),
        ..Package::default()
    }
}

fn with(mut package: Package, severity: Severity) -> Package {
    let message = format!("{}: bad thing", package.name);
    package.findings.push(finding(severity, &message));
    package
}

fn unchecked(name: &str, why: &str) -> Package {
    let mut package = package(name);
    package.unchecked.insert(why.into());
    package
}

fn scanned(packages: Vec<Package>) -> Scanned {
    Scanned {
        packages,
        ..Scanned::default()
    }
}

#[test]
fn a_quiet_system_is_two_lines_and_exit_zero() {
    let quiet = scanned(vec![package("a"), package("b")]);
    let lines = render(&quiet);
    assert_eq!(lines[0], "sos-aur scan: 2 foreign packages: 2 clean");
    assert!(
        lines[1].ends_with("can forge pacman's records."),
        "{lines:?}"
    );
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(exit(&quiet), 0);
    assert_eq!(
        render(&scanned(Vec::new()))[0],
        "sos-aur scan: 0 foreign packages"
    );
}

#[test]
fn the_worst_comes_first_with_how_to_look_and_remove() {
    let found = scanned(vec![
        with(package("s"), Severity::Suspicious),
        with(package("d"), Severity::Dangerous),
        unchecked("n", "not in the AUR"),
    ]);
    let text = render(&found).join("\n");
    assert!(
        text.starts_with(
            "sos-aur scan: 3 foreign packages: 1 dangerous, 1 suspicious, 1 not checked"
        )
    );
    let at = |part: &str| {
        text.find(part)
            .unwrap_or_else(|| panic!("{part} in {text}"))
    };
    assert!(at("dangerous: d 1-1") < at("suspicious: s 1-1"));
    assert!(at("suspicious: s 1-1") < at("not checked:"));
    at(
        "\n  bad thing\n      why\n  look: pacman -Qi d; pacman -Ql d\n  remove: sudo pacman -Rns d",
    );
    at("  n: not in the AUR");
    assert_eq!(exit(&found), 1);
}

#[test]
fn not_checked_alone_is_exit_three_and_equal_reasons_share_a_line() {
    let found = scanned(vec![unchecked("a", "no traur"), unchecked("b", "no traur")]);
    assert_eq!(exit(&found), 3);
    assert!(render(&found).contains(&"  a, b: no traur".to_string()));
    let mut listless = scanned(vec![package("a")]);
    listless.unchecked.insert("the list".into());
    assert_eq!(exit(&listless), 3);
    let mut root_only = scanned(vec![package("a")]);
    root_only
        .system
        .root_only
        .insert("only root can list /root".into());
    assert_eq!(exit(&root_only), 0);
    assert!(render(&root_only).contains(&"  only root can list /root".to_string()));
    root_only.system.unchecked.insert("a cut place".into());
    assert_eq!(exit(&root_only), 3);
}

#[test]
fn a_system_finding_is_something_to_look_at() {
    let mut found = scanned(vec![package("a")]);
    found
        .system
        .findings
        .push(finding(Severity::Suspicious, "/etc/x runs /tmp/y"));
    found.system.unlisted = 3;
    let text = render(&found).join("\n");
    assert!(text.contains("system entries that no package owns:\n  /etc/x runs /tmp/y"));
    assert!(text.contains("3 entries that start programs belong to no package"));
    assert_eq!(exit(&found), 1);
}

#[test]
fn text_from_outside_cannot_redraw_the_terminal() {
    let mut odd = with(package("a"), Severity::Dangerous);
    odd.findings[0].message = "a: \x1b[2Kgone\nfake".into();
    odd.noted.insert(("h".into(), "\x07".into()));
    let mut all = scanned(vec![odd]);
    all.notes.push("n\x1b".into());
    let lines = render(&all);
    let controls = |line: &String| line.chars().any(char::is_control);
    assert!(!lines.iter().any(controls), "{lines:?}");
}
