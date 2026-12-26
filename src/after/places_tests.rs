use std::collections::BTreeSet;

use super::*;

fn layout() -> Layout {
    Layout {
        system: "/r".into(),
        home: Some("/r/home/u".into()),
        config: Some("/r/home/u/.config".into()),
        data: Some("/r/home/u/.local/share".into()),
        state: Some("/r/home/u/.local/state".into()),
        more: vec![Watched {
            path: "/r/home/u/bin".into(),
            depth: Depth::Flat,
            subject: Program,
        }],
    }
}

#[test]
fn places_are_resolved_against_their_base() {
    let watched = layout().watched();
    let paths: BTreeSet<&Path> = watched.iter().map(|place| place.path.as_path()).collect();
    for path in [
        "/r/etc/cron.d",
        "/r/home/u/.bashrc",
        "/r/home/u/.config/systemd/user",
        "/r/home/u/.local/share/systemd/user",
        "/r/home/u/.local/state/sos-aur",
        "/r/home/u/bin",
    ] {
        assert!(paths.contains(Path::new(path)), "{path}");
    }
    assert_eq!(paths.len(), watched.len(), "a path is listed twice");
}

#[test]
fn without_a_home_only_the_system_is_read() {
    let layout = Layout {
        system: "/".into(),
        ..Layout::default()
    };
    let watched = layout.watched();
    assert!(!watched.is_empty());
    assert!(watched.iter().all(|place| place.path.starts_with("/")));
    assert!(!watched.iter().any(|place| place.path.ends_with(".bashrc")));
}

#[test]
fn the_narrowest_place_names_the_subject() {
    let watched = layout().watched();
    let subject = |path: &str| subject_of(&watched, Path::new(path));
    assert_eq!(subject("/r/etc/pacman.d/mirrorlist"), PacmanSetup);
    assert_eq!(subject("/r/etc/pacman.d/hooks/x.hook"), PacmanHook);
    assert_eq!(subject("/r/home/u/.ssh/authorized_keys"), SshKeys);
    assert_eq!(subject("/r/etc/ld.so.preload"), Preload);
}

#[test]
fn only_programs_are_compared_without_reading() {
    for place in layout().watched() {
        let stamped = place.reading() == Reading::Stamped;
        assert_eq!(
            stamped,
            place.subject == Program,
            "{}",
            place.path.display()
        );
    }
}
