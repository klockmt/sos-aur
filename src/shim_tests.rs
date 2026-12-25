use super::*;

fn refusal(invocation: Invocation, conf: ParuConf) -> Option<String> {
    refuse_bypass(&invocation, &conf).err()
}

fn conf(chroot: bool, makepkg: Option<&str>) -> ParuConf {
    ParuConf {
        chroot,
        makepkg: makepkg.map(Into::into),
        ..ParuConf::default()
    }
}

fn flags(chroot: Option<bool>, own_makepkg: bool) -> Invocation {
    Invocation {
        may_build: true,
        chroot,
        own_makepkg,
        ..Invocation::default()
    }
}

#[test]
fn chroot_from_either_place_is_refused_unless_turned_off() {
    let on = conf(true, None);
    assert!(
        refusal(flags(None, false), on.clone())
            .expect("conf")
            .contains("Chroot")
    );
    assert!(refusal(flags(Some(true), false), conf(false, None)).is_some());
    assert_eq!(refusal(flags(Some(false), false), on), None);
}

#[test]
fn another_makepkg_is_refused_and_the_default_is_not() {
    let custom = refusal(flags(None, false), conf(false, Some("/opt/mp")));
    assert!(custom.expect("refused").contains("Makepkg = /opt/mp"));
    let flag = refusal(flags(None, true), conf(false, None));
    assert!(flag.expect("refused").starts_with("--makepkg"));
    for same in DEFAULT_MAKEPKG {
        assert_eq!(refusal(flags(None, false), conf(false, Some(same))), None);
    }
}

#[test]
fn adds_our_flags_before_the_user_arguments() {
    let args: Vec<OsString> = vec!["-S".into(), "--".into(), "a".into()];
    let line = paru_line(Path::new("/g"), &args);
    assert_eq!(line, ["--makepkg", "/g", "--nofailfast", "-S", "--", "a"]);
}

#[test]
fn no_arguments_still_means_upgrade() {
    let line = paru_line(Path::new("/g"), &[]);
    assert_eq!(line, ["--makepkg", "/g", "--nofailfast", "-Syu"]);
}

#[test]
fn the_session_goes_to_the_runtime_dir_when_usable() {
    assert_eq!(session_parent(Some("/usr".into())), Path::new("/usr"));
    for unusable in [None, Some("relative".into()), Some("/nonexistent".into())] {
        assert_eq!(session_parent(unusable), env::temp_dir());
    }
}
