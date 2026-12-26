use super::*;
use crate::test_fakes::FakeRunner;

fn note(extra: &str) -> String {
    let names: String = (0..FEWEST).map(|n| format!("filler-{n}\n")).collect();
    format!("```\nbad-pkg\n{names}{extra}```\n")
}

fn package(name: &str, built: u64, installed: u64) -> Installed {
    Installed {
        name: name.into(),
        base: name.into(),
        built: Some(built),
        installed: Some(installed),
        ..Installed::default()
    }
}

#[test]
fn the_dates_of_the_attack_are_the_days_named() {
    // 2026-06-09 and 2026-06-16, both at midnight UTC.
    assert_eq!(BEFORE - SINCE, 7 * 86_400);
    assert_eq!(SINCE % 86_400, 0);
    assert_eq!(SINCE / 86_400, 20_613);
}

#[test]
fn a_name_counts_only_with_a_date_of_the_attack() {
    let list = parse(&note("notepad\\u2014bin\n")).expect("list");
    assert_eq!((list.len(), list.unread), (FEWEST + 1, 1));
    let early = SINCE - 1;
    assert_eq!(list.judge(&package("good", SINCE, SINCE), ""), Listed::No);
    assert_eq!(
        list.judge(&package("bad-pkg", early, early), ""),
        Listed::Named
    );
    assert_eq!(
        list.judge(&package("bad-pkg", BEFORE, BEFORE), ""),
        Listed::Named
    );
    for dated in [
        package("bad-pkg", SINCE, early),
        package("bad-pkg", early, BEFORE - 1),
    ] {
        assert!(matches!(list.judge(&dated, ""), Listed::During(_)));
    }
    let split = Installed {
        base: "Bad-Pkg".into(),
        ..package("bad-pkg-docs", early, SINCE)
    };
    assert!(matches!(list.judge(&split, ""), Listed::During(_)));
}

#[test]
fn an_install_the_log_keeps_counts_after_an_upgrade() {
    let list = parse(&note("")).expect("list");
    let later = package("bad-pkg", BEFORE, BEFORE);
    let log =
        |day: &str, what: &str| format!("[{day}T10:00:00-0300] [ALPM] {what} bad-pkg (1-1)\n");
    for (day, what) in [(FIRST_DAY, "installed"), (LAST_DAY, "upgraded")] {
        assert!(
            matches!(list.judge(&later, &log(day, what)), Listed::During(_)),
            "{day}"
        );
    }
    for (day, what) in [
        ("2026-06-08", "installed"),
        ("2026-06-16", "installed"),
        (FIRST_DAY, "removed"),
    ] {
        assert_eq!(
            list.judge(&later, &log(day, what)),
            Listed::Named,
            "{day} {what}"
        );
    }
    let script = "[2026-06-10T10:00:00-0300] [ALPM-SCRIPTLET] installed bad-pkg (1-1)\n";
    assert_eq!(list.judge(&later, script), Listed::Named);
}

#[test]
fn anything_but_the_note_is_refused() {
    for text in [
        "",
        "<html></html>",
        "```\n```\n",
        "```\nbad-pkg\n```\n",
        "```\nbad-pkg\n",
    ] {
        assert!(parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn the_fixed_address_is_asked_over_https_and_failure_is_an_error() {
    let runner = FakeRunner::answering(0, &note(""));
    assert!(fetch(&runner, URL).is_ok());
    let call = &runner.calls()[0];
    let args: Vec<_> = call.args.iter().map(|a| a.to_string_lossy()).collect();
    assert_eq!(args[0], "-q");
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--proto" && w[1] == "=https")
    );
    assert!(!args.iter().any(|a| a == "-L" || a == "--location"));
    assert!(fetch(&FakeRunner::answering(22, ""), URL).is_err());
    assert!(fetch(&runner, "http://elsewhere.example/x").is_err());
}

#[test]
fn a_script_that_prints_an_install_line_is_not_believed() {
    let log = "[2026-06-10T10:00:00+0000] [ALPM-SCRIPTLET] x] [ALPM] installed name (1-1)\n";
    assert_eq!(logged(log, "name"), None);
    let real = "[2026-06-10T10:00:00+0000] [ALPM] installed name (1-1)\n";
    assert!(logged(real, "name").is_some());
}
