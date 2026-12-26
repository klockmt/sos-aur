//! What a file does by being where it is. Places are compared after the links
//! the installed system has, so `lib/…` counts as `usr/lib/…`.

use super::finding::Level;
use super::finding::Level::{Dangerous, Notice, Suspicious};

/// Why a place matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub level: Level,
    pub id: &'static str,
    pub what: &'static str,
    /// Whether what the file holds is run, so traur should read it.
    pub runs: bool,
}

const fn route(level: Level, id: &'static str, what: &'static str, runs: bool) -> Route {
    Route {
        level,
        id,
        what,
        runs,
    }
}

const HOME: Route = route(
    Dangerous,
    "home-files",
    "writes into a home directory",
    false,
);
const PRELOAD: Route = route(
    Dangerous,
    "preload",
    "loads a library into every program",
    false,
);
const SUDO: Route = route(Suspicious, "sudoers", "changes who may act as root", false);
const HOOK: Route = route(Suspicious, "pacman-hook", "adds a pacman hook", true);
const POLKIT: Route = route(Suspicious, "polkit-rule", "adds a polkit rule", true);
const CRON: Route = route(Suspicious, "cron", "runs on a schedule", true);
const BOOT: Route = route(
    Suspicious,
    "boot-script",
    "runs at boot, sleep or shutdown",
    true,
);
const DISPATCH: Route = route(
    Suspicious,
    "network-script",
    "runs as root on network changes",
    true,
);
const REBUILD: Route = route(
    Suspicious,
    "build-hook",
    "runs when the system builds its boot files or packages",
    true,
);
const SSHD: Route = route(Suspicious, "ssh-server", "changes the SSH server", false);
const LINGER: Route = route(
    Suspicious,
    "linger",
    "starts a user's services at boot",
    false,
);
const LOCAL: Route = route(
    Suspicious,
    "usr-local",
    "comes before system programs in the search path",
    false,
);
const INITRAMFS: Route = route(Notice, "initramfs", "offers an initramfs hook", true);
const SHELL: Route = route(
    Notice,
    "shell-startup",
    "runs in every new shell or session",
    true,
);
const AUTOSTART: Route = route(Notice, "autostart", "starts at every graphical login", true);
const DBUS: Route = route(
    Notice,
    "dbus-service",
    "can be started over the system bus",
    true,
);
const BINFMT: Route = route(
    Notice,
    "binfmt",
    "registers a program for a file type",
    false,
);
const REPOSITORY: Route = route(
    Notice,
    "repository-list",
    "changes what pacman reads",
    false,
);
const LOGROTATE: Route = route(Notice, "logrotate", "runs when logs are rotated", true);
const BOOT_FILES: Route = route(Notice, "boot-files", "writes into /boot", false);

/// Exact paths, and directories by their final slash.
const PLACES: [(&str, Route); 65] = [
    ("home/", HOME),
    ("root/", HOME),
    ("etc/ld.so.preload", PRELOAD),
    ("etc/sudoers", SUDO),
    ("etc/sudoers.d/", SUDO),
    ("etc/sudo.conf", SUDO),
    ("etc/doas.conf", SUDO),
    ("etc/doas.d/", SUDO),
    ("usr/share/libalpm/hooks/", HOOK),
    ("etc/pacman.d/hooks/", HOOK),
    ("usr/share/polkit-1/rules.d/", POLKIT),
    ("etc/polkit-1/", POLKIT),
    ("etc/crontab", CRON),
    ("etc/anacrontab", CRON),
    ("etc/cron.d/", CRON),
    ("etc/cron.hourly/", CRON),
    ("etc/cron.daily/", CRON),
    ("etc/cron.weekly/", CRON),
    ("etc/cron.monthly/", CRON),
    ("var/spool/cron/", CRON),
    ("usr/lib/systemd/system-generators/", BOOT),
    ("usr/lib/systemd/user-generators/", BOOT),
    ("usr/lib/systemd/system-environment-generators/", BOOT),
    ("usr/lib/systemd/user-environment-generators/", BOOT),
    ("usr/lib/systemd/system-sleep/", BOOT),
    ("usr/lib/systemd/system-shutdown/", BOOT),
    ("etc/systemd/system-generators/", BOOT),
    ("etc/systemd/user-generators/", BOOT),
    ("etc/systemd/system-environment-generators/", BOOT),
    ("etc/systemd/user-environment-generators/", BOOT),
    ("usr/lib/NetworkManager/dispatcher.d/", DISPATCH),
    ("etc/NetworkManager/dispatcher.d/", DISPATCH),
    ("usr/lib/initcpio/post/", REBUILD),
    ("etc/initcpio/post/", REBUILD),
    ("etc/mkinitcpio.conf", REBUILD),
    ("etc/mkinitcpio.conf.d/", REBUILD),
    ("usr/lib/kernel/install.d/", REBUILD),
    ("etc/kernel/install.d/", REBUILD),
    ("etc/grub.d/", REBUILD),
    ("etc/makepkg.conf.d/", REBUILD),
    ("usr/share/makepkg/", REBUILD),
    ("etc/ssh/sshd_config", SSHD),
    ("etc/ssh/sshd_config.d/", SSHD),
    ("var/lib/systemd/linger/", LINGER),
    ("usr/local/", LOCAL),
    ("usr/lib/initcpio/", INITRAMFS),
    ("etc/initcpio/", INITRAMFS),
    ("etc/profile", SHELL),
    ("etc/profile.d/", SHELL),
    ("etc/bash.bashrc", SHELL),
    ("etc/bash.bashrc.d/", SHELL),
    ("etc/zsh/", SHELL),
    ("etc/fish/", SHELL),
    ("usr/share/fish/vendor_conf.d/", SHELL),
    ("etc/X11/xinit/xinitrc.d/", SHELL),
    ("etc/xdg/autostart/", AUTOSTART),
    ("etc/logrotate.d/", LOGROTATE),
    ("usr/share/dbus-1/system-services/", DBUS),
    ("usr/lib/dbus-1/system-services/", DBUS),
    ("etc/dbus-1/system-services/", DBUS),
    ("usr/lib/binfmt.d/", BINFMT),
    ("etc/binfmt.d/", BINFMT),
    ("etc/pacman.d/", REPOSITORY),
    ("etc/pacman.conf", REPOSITORY),
    ("boot/", BOOT_FILES),
];

/// Directories whose files are read for what they say (`rules`, `units`).
const READ: [&str; 25] = [
    "etc/udev/rules.d/",
    "usr/lib/udev/rules.d/",
    "etc/tmpfiles.d/",
    "usr/lib/tmpfiles.d/",
    "etc/sysusers.d/",
    "usr/lib/sysusers.d/",
    "etc/modprobe.d/",
    "usr/lib/modprobe.d/",
    "etc/sysctl.d/",
    "usr/lib/sysctl.d/",
    "etc/environment.d/",
    "usr/lib/environment.d/",
    "etc/systemd/",
    "usr/lib/systemd/",
    "usr/share/systemd/user/",
    "etc/ld.so.conf.d/",
    "usr/lib/ld.so.conf.d/",
    "usr/share/polkit-1/actions/",
    "etc/pam.d/",
    "usr/lib/pam.d/",
    "etc/sysctl.conf",
    "etc/ld.so.conf",
    "etc/environment",
    "etc/user-tmpfiles.d/",
    "usr/share/user-tmpfiles.d/",
];

fn read_places() -> impl Iterator<Item = &'static str> {
    let places = PLACES.iter().map(|(place, _)| *place);
    places.chain(READ)
}

/// Whether `path` is a place that is judged, or a directory above one.
pub fn concerns(path: &str) -> bool {
    route_of(path).is_some() || read_places().any(|place| place == path) || leads_to(path)
}

/// Whether something read is `directory` or lies below it.
pub fn holds(directory: &str) -> bool {
    let inside = format!("{directory}/");
    read_places().any(|place| place.starts_with(&inside))
}

/// Whether `directory`, or something below it, is read.
pub fn leads_to(directory: &str) -> bool {
    let inside = format!("{directory}/");
    read_places().any(|place| {
        place.starts_with(&inside) || (place.ends_with('/') && inside.starts_with(place))
    })
}

/// The first entry that fits, so the narrower places come first in the table.
pub fn route_of(path: &str) -> Option<Route> {
    let fits = |place: &str| match place.ends_with('/') {
        true => path.starts_with(place),
        false => path == place,
    };
    PLACES
        .iter()
        .find(|(place, _)| fits(place))
        .map(|(_, route)| *route)
}

/// Links every Arch system has, with where they lead.
const ALIASES: [(&str, &str); 7] = [
    ("bin/", "usr/bin/"),
    ("sbin/", "usr/bin/"),
    ("usr/sbin/", "usr/bin/"),
    ("lib/", "usr/lib/"),
    ("lib64/", "usr/lib/"),
    ("var/run/", "run/"),
    // The systemd package's own link.
    ("etc/xdg/systemd/user/", "etc/systemd/user/"),
];

/// Where packages put files.
const TOPS: [&str; 7] = ["usr", "etc", "var", "opt", "srv", "boot", "efi"];

/// The path the file ends up at.
pub fn resolved(path: &str) -> String {
    let path = match path.strip_prefix("usr/lib64/") {
        Some(rest) => format!("usr/lib/{rest}"),
        None => path.into(),
    };
    for (link, target) in ALIASES {
        if let Some(rest) = path.strip_prefix(link) {
            return format!("{target}{rest}");
        }
    }
    path
}

/// Why `path`, as stored, is no usual place for a package's file.
pub fn unusual(path: &str) -> Option<&'static str> {
    if ALIASES.iter().any(|(link, _)| path.starts_with(link)) || path.starts_with("usr/lib64/") {
        return Some("goes through a link of the installed system");
    }
    let top = path.split('/').next().unwrap_or_default();
    let dot = path.starts_with('.');
    (!dot && !TOPS.contains(&top)).then_some("is outside the directories packages use")
}

#[cfg(test)]
#[path = "place_tests.rs"]
mod tests;
