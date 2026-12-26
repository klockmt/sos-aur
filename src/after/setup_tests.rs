use std::ffi::OsString;

use super::*;
use crate::after::fake_system::FakeSystem;
use crate::test_fakes::FakeRunner;

fn sources(system: &FakeSystem, runner: &FakeRunner, variables: &[(&str, &str)]) -> Sources {
    let variable = |name: &str| {
        let found = variables.iter().find(|(known, _)| *known == name);
        found.map(|(_, value)| OsString::from(value))
    };
    Environment {
        variable: &variable,
        runner,
        system: system.root(),
        own: "/opt/sos-aur".into(),
    }
    .sources()
}

fn paths(sources: &Sources, subject: Subject) -> Vec<&Path> {
    let more = sources.layout.more.iter();
    more.filter(|place| place.subject == subject)
        .map(|place| place.path.as_path())
        .collect()
}

#[test]
fn follows_the_environment_and_the_search_order() {
    let system = FakeSystem::new();
    let search = format!("/h/bin:rel:{}:/late", system.path("usr/bin").display());
    let variables = [
        ("HOME", "/h"),
        ("XDG_STATE_HOME", "/state"),
        ("XDG_CONFIG_HOME", "relative"),
        ("PATH", &search),
        ("ZDOTDIR", "/h/zsh"),
        ("PARU_CONF", "/h/paru.conf"),
    ];
    let found = sources(&system, &FakeRunner::default(), &variables);
    assert_eq!(
        found.layout.config.as_deref(),
        Some(Path::new("/h/.config"))
    );
    assert_eq!(found.layout.state.as_deref(), Some(Path::new("/state")));
    let programs = paths(&found, Subject::Program);
    assert_eq!(programs, ["/h/.local/bin", "/h/bin"].map(Path::new));
    assert_eq!(
        paths(&found, Subject::Ours),
        ["/opt/sos-aur", "/h/paru.conf"].map(Path::new)
    );
    assert!(paths(&found, Subject::Shell).contains(&Path::new("/h/zsh/.zshrc")));
}

#[test]
fn takes_pacmans_own_word_for_its_directories_and_reads_the_includes() {
    let system = FakeSystem::new();
    system.write(
        "etc/pacman.conf",
        "[options]\n Include = /etc/one\n#Include = /etc/no\nInclude=/etc/d/*.conf\n",
    );
    let runner = FakeRunner::replying([
        FakeRunner::says("/db/\n"),
        FakeRunner::says("/log\n"),
        FakeRunner::says("/hooks/\n/more-hooks/\n"),
    ]);
    let found = sources(&system, &runner, &[]);
    assert_eq!(found.pacman.database, Path::new("/db/"));
    assert_eq!(found.pacman.log, Path::new("/log"));
    let hooks = paths(&found, Subject::PacmanHook);
    assert_eq!(hooks, ["/hooks", "/more-hooks"].map(Path::new));
    let included = paths(&found, Subject::PacmanSetup);
    assert_eq!(included, ["/etc/d", "/etc/one"].map(Path::new));
    assert!(found.unchecked.is_empty());
    assert_eq!(runner.calls()[0].program, "/usr/bin/pacman-conf");
}

#[test]
fn without_pacman_conf_it_uses_the_defaults_and_says_so() {
    let system = FakeSystem::new();
    let runner = FakeRunner::replying([Err("gone".into()), Err("gone".into()), Err("gone".into())]);
    let found = sources(&system, &runner, &[]);
    assert_eq!(found.pacman.database, system.path("var/lib/pacman"));
    assert_eq!(found.unchecked.len(), 3, "{:?}", found.unchecked);
}
