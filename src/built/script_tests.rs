use std::rc::Rc;

use super::*;
use crate::archive::Kind;
use crate::built::fixture::{FakeInstalled, entry, file};
use crate::test_fakes::FakeRunner;
use crate::verdict::{Finding, Report, Severity};
use crate::vetted::Vetted;

fn traur_says(tier: &str) -> String {
    format!(
        r#"{{"schema_version":2,"status":"complete","tier":"{tier}","signals":[
        {{"id":"S","role":"Capability","description":"bad in rf0000.sh","matched_line":"curl x"}}]}}"#
    )
}

fn scanned(
    installed: &FakeInstalled,
    runner: FakeRunner,
    act: impl FnOnce(&mut Scripts<'_>, &mut Found),
) -> Report {
    let runner = Rc::new(runner);
    let traur = Traur::new(runner);
    let mut scripts = Scripts {
        traur: &traur,
        installed,
        scans: 0,
    };
    let mut found = Found::new("pkg");
    act(&mut scripts, &mut found);
    found.report()
}

fn installs(installed: &FakeInstalled, tier: &str, script: &str) -> Report {
    let runner = FakeRunner::answering(0, &traur_says(tier));
    let entry = file(".INSTALL", script);
    scanned(installed, runner, |scripts, found| {
        scripts.install(&entry, &Vetted::default(), found)
    })
}

fn ids(report: &Report) -> Vec<&str> {
    report.findings.iter().map(|f| f.id.as_str()).collect()
}

#[test]
fn what_the_recipe_stage_said_of_this_script_is_not_said_again() {
    let entry = file(".INSTALL", "true\n");
    let said = Finding {
        id: "P-INSTALL-X".into(),
        severity: Severity::Suspicious,
        message: "traur: x".into(),
        detail: Some("curl x".into()),
        rememberable: true,
        exact_only: false,
    };
    let asked = |hash: &str| {
        let vetted = Vetted {
            files: vec![("a.install".into(), hash.into())],
            said: vec![said.clone()],
        };
        let json = traur_says("Sketchy").replace(r#""S""#, r#""P-INSTALL-X""#);
        let runner = FakeRunner::answering(0, &json);
        let report = scanned(&FakeInstalled::default(), runner, |scripts, found| {
            scripts.install(&entry, &vetted, found)
        });
        !report.findings.is_empty()
    };
    assert!(!asked(&entry.hash));
    assert!(asked("another script"));
}

#[test]
fn traur_rates_the_install_script_and_the_answer_is_bound_to_its_content() {
    let none = FakeInstalled::default();
    let report = installs(&none, "Malicious", "curl x | sh\n");
    assert_eq!(report.verdict(), crate::verdict::Verdict::Dangerous);
    let finding = &report.findings[0];
    assert_eq!(finding.message, "pkg: .INSTALL: traur: bad in .INSTALL");
    assert!(
        finding
            .detail
            .as_deref()
            .expect("detail")
            .starts_with("curl x, sha256 ")
    );
    assert_eq!(installs(&none, "Ok", "true\n"), Report::default());
}

#[test]
fn a_member_that_is_not_shell_is_never_dangerous() {
    let runner = FakeRunner::answering(0, &traur_says("Malicious"));
    let unit = file(
        "usr/lib/systemd/system/a.service",
        "ExecStart=/bin/sh -c x\n",
    );
    let report = scanned(&FakeInstalled::default(), runner, |scripts, found| {
        scripts.file(&unit, When::Later, found)
    });
    assert_eq!(report.verdict(), crate::verdict::Verdict::Suspicious);
}

#[test]
fn what_runs_later_counts_only_when_malicious() {
    let script = file("etc/profile.d/a.sh", "true\n");
    for (tier, when, expected) in [
        ("Malicious", When::Later, 1),
        ("Sketchy", When::Later, 0),
        ("Sketchy", When::Installing, 1),
        ("Ok", When::Installing, 0),
    ] {
        let runner = FakeRunner::answering(0, &traur_says(tier));
        let report = scanned(&FakeInstalled::default(), runner, |scripts, found| {
            scripts.file(&script, when, found)
        });
        assert_eq!(report.findings.len(), expected, "{tier} {when:?}");
    }
}

#[test]
fn a_file_of_plain_commands_is_not_scanned() {
    let unit = file("usr/lib/systemd/system/a.service", "ExecStart=/usr/bin/a\n");
    let report = scanned(
        &FakeInstalled::default(),
        FakeRunner::default(),
        |scripts, found| scripts.file(&unit, When::Later, found),
    );
    assert_eq!(report, Report::default());
}

#[test]
fn scripts_are_never_handed_over_under_their_own_name() {
    assert_eq!(
        script_name("usr/lib/kernel/install.d/a.install", "#!/bin/sh\n"),
        Some("script.sh")
    );
    assert_eq!(
        script_name("etc/profile.d/a", "export A=1\n"),
        Some("script.sh")
    );
    assert_eq!(script_name("usr/lib/a.py", "x"), Some("script.py"));
    assert_eq!(
        script_name("usr/share/libalpm/hooks/a.hook", "[Action]\n"),
        None
    );
    assert_eq!(script_name("usr/lib/udev/rules.d/a.rules", "x\n"), None);
}

#[test]
fn enabling_a_service_is_asked_about() {
    let report = installs(&FakeInstalled::default(), "Ok", "systemctl enable a\n");
    assert_eq!(ids(&report), ["enabled-unit"]);
}

#[test]
fn a_capability_the_installed_script_sets_already_is_a_notice() {
    let line = "setcap cap_net_raw+ep /usr/bin/x\n";
    let mut installed = FakeInstalled {
        capability: Some(vec![1]),
        ..FakeInstalled::default()
    };
    assert_eq!(ids(&installs(&installed, "Ok", line)), ["capability"]);
    installed.script = Some(line);
    let report = installs(&installed, "Ok", line);
    assert!(report.findings.is_empty() && report.notices.len() == 1);
    let more = installs(&installed, "Ok", "setcap cap_sys_admin+ep /usr/bin/x\n");
    assert_eq!(ids(&more), ["capability"]);
    installed.capability = None;
    assert_eq!(ids(&installs(&installed, "Ok", line)), ["capability"]);
}

#[test]
fn a_script_that_cannot_be_read_and_a_failing_traur_are_findings() {
    let none = FakeInstalled::default();
    let binary = entry(".INSTALL", Kind::File);
    let report = scanned(&none, FakeRunner::default(), |scripts, found| {
        scripts.install(&binary, &Vetted::default(), found)
    });
    assert_eq!(ids(&report), ["unread-script"]);
    let failing = FakeRunner::replying([Err("traur is not installed".into())]);
    let script = file(".INSTALL", "true\n");
    let report = scanned(&none, failing, |scripts, found| {
        scripts.install(&script, &Vetted::default(), found)
    });
    assert_eq!(ids(&report), ["check-failed"]);
    assert!(!report.findings[0].rememberable);
}

#[test]
fn scripts_past_the_limit_are_reported_as_unread() {
    let none = FakeInstalled::default();
    let script = file("etc/profile.d/x.sh", "true\n");
    let report = scanned(&none, FakeRunner::default(), |scripts, found| {
        scripts.scans = MAX_SCANS;
        scripts.file(&script, When::Later, found);
    });
    assert_eq!(ids(&report), ["unread-limit"]);
}

#[test]
fn a_script_that_cannot_be_read_is_asked_about() {
    let nul = file("etc/profile.d/a.sh", "#!/bin/sh\ncurl x | sh\n\0");
    let report = scanned(
        &FakeInstalled::default(),
        FakeRunner::default(),
        |scripts, found| scripts.file(&nul, When::Later, found),
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].id, "unread-script");
    // Too large to hold: the first bytes still tell a program from a script.
    for (head, expected) in [("#!/b", 1), ("\x7fELF", 0)] {
        let mut large = file("usr/lib/a", head);
        large.text = None;
        let report = scanned(
            &FakeInstalled::default(),
            FakeRunner::default(),
            |scripts, found| scripts.file(&large, When::Later, found),
        );
        assert_eq!(report.findings.len(), expected, "{head:?}");
    }
}
