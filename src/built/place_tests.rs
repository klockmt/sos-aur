use super::*;

fn found(path: &str) -> Option<(Level, &'static str)> {
    route_of(path).map(|route| (route.level, route.id))
}

#[test]
fn every_place_in_the_table_is_reachable() {
    for (place, route) in PLACES {
        let path = match place.ends_with('/') {
            true => format!("{place}x"),
            false => place.to_string(),
        };
        assert_eq!(route_of(&path), Some(route), "{path}");
    }
}

#[test]
fn places_have_their_levels() {
    assert_eq!(found("home/u/.bashrc"), Some((Dangerous, "home-files")));
    assert_eq!(found("etc/ld.so.preload"), Some((Dangerous, "preload")));
    assert_eq!(
        found("etc/pacman.d/hooks/a.hook"),
        Some((Suspicious, "pacman-hook"))
    );
    assert_eq!(
        found("etc/pacman.d/mirrorlist"),
        Some((Notice, "repository-list"))
    );
    assert_eq!(
        found("usr/lib/initcpio/post/x"),
        Some((Suspicious, "build-hook"))
    );
    assert_eq!(
        found("usr/lib/initcpio/hooks/x"),
        Some((Notice, "initramfs"))
    );
    assert_eq!(found("etc/profile.d/x.sh"), Some((Notice, "shell-startup")));
    for path in ["home", "etc/profile.d.bak", "usr/share/doc/etc/sudoers"] {
        assert_eq!(found(path), None, "{path}");
    }
}

#[test]
fn generators_under_etc_and_log_rotation_scripts_are_places_too() {
    for path in [
        "etc/systemd/system-environment-generators/a",
        "etc/systemd/user-environment-generators/a",
    ] {
        assert_eq!(found(path), Some((Suspicious, "boot-script")), "{path}");
    }
    assert_eq!(found("etc/logrotate.d/a"), Some((Notice, "logrotate")));
}

#[test]
fn links_of_the_system_are_followed() {
    for (stored, path) in [
        ("lib/systemd/system/a", "usr/lib/systemd/system/a"),
        ("usr/lib64/security/x.so", "usr/lib/security/x.so"),
        ("usr/sbin/tool", "usr/bin/tool"),
        ("var/run/x", "run/x"),
        ("usr/libexec/x", "usr/libexec/x"),
    ] {
        assert_eq!(resolved(stored), path);
    }
}

#[test]
fn other_places_are_unusual() {
    for path in [
        "tmp/x",
        "run/x",
        "dev/x",
        "lib/x",
        "usr/sbin/x",
        "nix/store/x",
    ] {
        assert!(unusual(path).is_some(), "{path}");
    }
    for path in ["usr/bin/x", "etc/x", "opt/x", ".PKGINFO", "var/lib/x"] {
        assert_eq!(unusual(path), None, "{path}");
    }
}

#[test]
fn a_place_is_found_under_every_name_it_is_read_by() {
    let xdg = resolved("etc/xdg/systemd/user/a.service");
    assert_eq!(xdg, "etc/systemd/user/a.service");
    for path in [
        "etc/dbus-1/system-services/a.service",
        "usr/lib/dbus-1/system-services/a.service",
        "lib/dbus-1/system-services/a.service",
    ] {
        let id = route_of(&resolved(path)).map(|route| route.id);
        assert_eq!(id, Some("dbus-service"), "{path}");
    }
}
