//! Where code run as root can stay on a system, as data: the places compared
//! after an install. A final slash is left out; how deep to look is stated.

use std::path::{Path, PathBuf};

use super::walk::{Depth, Reading};

/// What a place is for. The order is the order of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    Preload,
    Sudo,
    Accounts,
    SshKeys,
    Ours,
    Service,
    Cron,
    PacmanHook,
    Shell,
    Autostart,
    Ssh,
    Login,
    Polkit,
    DBus,
    Kernel,
    Boot,
    PacmanSetup,
    Trust,
    Program,
}

/// What a path is relative to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    System,
    Home,
    /// `XDG_CONFIG_HOME`.
    Config,
    /// `XDG_DATA_HOME`.
    Data,
    /// `XDG_STATE_HOME`.
    State,
}

struct Place {
    base: Base,
    path: &'static str,
    depth: Depth,
    subject: Subject,
}

const fn place(base: Base, path: &'static str, depth: Depth, subject: Subject) -> Place {
    Place {
        base,
        path,
        depth,
        subject,
    }
}

const fn file(path: &'static str, subject: Subject) -> Place {
    place(Base::System, path, Depth::Entry, subject)
}

const fn tree(path: &'static str, subject: Subject) -> Place {
    place(Base::System, path, Depth::Tree, subject)
}

const fn flat(path: &'static str, subject: Subject) -> Place {
    place(Base::System, path, Depth::Flat, subject)
}

const fn home(path: &'static str, subject: Subject) -> Place {
    place(Base::Home, path, Depth::Entry, subject)
}

const fn config(path: &'static str, depth: Depth, subject: Subject) -> Place {
    place(Base::Config, path, depth, subject)
}

use Subject::{
    Autostart, Boot, Cron, DBus, Kernel, Login, Ours, PacmanHook, PacmanSetup, Polkit, Preload,
    Program, Service, Shell, Ssh, SshKeys, Sudo, Trust,
};

#[rustfmt::skip]
const PLACES: &[Place] = &[
    tree("etc/systemd", Service),
    tree("usr/lib/systemd/system", Service),
    tree("usr/lib/systemd/user", Service),
    tree("usr/local/lib/systemd", Service),
    tree("usr/share/systemd/user", Service),
    tree("run/systemd/system", Service),
    flat("run/systemd/transient", Service),
    tree("usr/lib/systemd/system-preset", Service),
    tree("usr/lib/systemd/user-preset", Service),
    tree("usr/lib/systemd/system-generators", Service),
    tree("usr/lib/systemd/user-generators", Service),
    tree("usr/lib/systemd/system-environment-generators", Service),
    tree("usr/lib/systemd/user-environment-generators", Service),
    tree("usr/lib/systemd/system-sleep", Service),
    tree("usr/lib/systemd/system-shutdown", Service),
    tree("usr/lib/systemd/system.conf.d", Service),
    tree("usr/lib/systemd/user.conf.d", Service),
    tree("etc/environment.d", Service),
    tree("usr/lib/environment.d", Service),
    file("etc/crontab", Cron),
    file("etc/anacrontab", Cron),
    tree("etc/cron.d", Cron),
    tree("etc/cron.hourly", Cron),
    tree("etc/cron.daily", Cron),
    tree("etc/cron.weekly", Cron),
    tree("etc/cron.monthly", Cron),
    tree("var/spool/cron", Cron),
    tree("var/spool/atd", Cron),
    tree("etc/xdg/autostart", Autostart),
    tree("etc/X11/xinit", Autostart),
    tree("usr/share/dbus-1/system-services", DBus),
    tree("usr/share/dbus-1/services", DBus),
    tree("usr/share/dbus-1/system.d", DBus),
    tree("usr/local/share/dbus-1", DBus),
    tree("usr/lib/dbus-1/system-services", DBus),
    tree("etc/dbus-1", DBus),
    file("etc/pacman.conf", PacmanSetup),
    flat("etc/pacman.d", PacmanSetup),
    file("etc/pacman.d/gnupg/pubring.gpg", PacmanSetup),
    file("etc/makepkg.conf", PacmanSetup),
    tree("etc/makepkg.conf.d", PacmanSetup),
    tree("etc/pacman.d/hooks", PacmanHook),
    tree("usr/share/libalpm/hooks", PacmanHook),
    tree("usr/share/libalpm/scripts", PacmanHook),
    file("etc/ld.so.preload", Preload),
    file("etc/ld.so.conf", Preload),
    tree("etc/ld.so.conf.d", Preload),
    tree("etc/pam.d", Login),
    tree("usr/lib/pam.d", Login),
    tree("usr/lib/security", Login),
    tree("etc/security", Login),
    file("etc/environment", Login),
    file("etc/nsswitch.conf", Login),
    // Their entries are compared as users; here only mode and owner.
    file("etc/passwd", Subject::Accounts),
    file("etc/group", Subject::Accounts),
    file("etc/shadow", Subject::Accounts),
    file("etc/gshadow", Subject::Accounts),
    tree("etc/userdb", Subject::Accounts),
    tree("usr/lib/userdb", Subject::Accounts),
    flat("var/lib/systemd/linger", Subject::Accounts),
    file("etc/sudoers", Sudo),
    tree("etc/sudoers.d", Sudo),
    file("etc/sudo.conf", Sudo),
    file("etc/doas.conf", Sudo),
    tree("etc/doas.d", Sudo),
    tree("usr/lib/sudo", Sudo),
    flat("root", Sudo),
    tree("etc/polkit-1", Polkit),
    tree("usr/share/polkit-1/rules.d", Polkit),
    tree("usr/share/polkit-1/actions", Polkit),
    file("etc/ssh/sshd_config", Ssh),
    tree("etc/ssh/sshd_config.d", Ssh),
    file("etc/ssh/ssh_config", Ssh),
    tree("etc/ssh/ssh_config.d", Ssh),
    file("etc/ssh/sshrc", Ssh),
    file("etc/gitconfig", Shell),
    file("etc/profile", Shell),
    tree("etc/profile.d", Shell),
    file("etc/bash.bashrc", Shell),
    file("etc/bash.bash_logout", Shell),
    tree("etc/bash.bashrc.d", Shell),
    tree("etc/zsh", Shell),
    tree("etc/fish", Shell),
    tree("usr/share/fish/vendor_conf.d", Shell),
    tree("etc/modprobe.d", Kernel),
    tree("usr/lib/modprobe.d", Kernel),
    tree("etc/modules-load.d", Kernel),
    tree("usr/lib/modules-load.d", Kernel),
    tree("etc/udev/rules.d", Kernel),
    tree("usr/lib/udev/rules.d", Kernel),
    tree("usr/local/lib/udev/rules.d", Kernel),
    tree("etc/tmpfiles.d", Kernel),
    tree("usr/lib/tmpfiles.d", Kernel),
    tree("etc/sysusers.d", Kernel),
    tree("usr/lib/sysusers.d", Kernel),
    file("etc/sysctl.conf", Kernel),
    tree("etc/sysctl.d", Kernel),
    tree("usr/lib/sysctl.d", Kernel),
    tree("etc/binfmt.d", Kernel),
    tree("usr/lib/binfmt.d", Kernel),
    file("etc/mkinitcpio.conf", Boot),
    tree("etc/mkinitcpio.conf.d", Boot),
    tree("etc/mkinitcpio.d", Boot),
    tree("etc/initcpio", Boot),
    tree("usr/lib/initcpio", Boot),
    tree("etc/kernel", Boot),
    tree("usr/lib/kernel/install.d", Boot),
    file("etc/default/grub", Boot),
    tree("etc/grub.d", Boot),
    tree("etc/NetworkManager/dispatcher.d", Boot),
    tree("usr/lib/NetworkManager/dispatcher.d", Boot),
    tree("etc/logrotate.d", Boot),
    tree("etc/acpi", Boot),
    tree("usr/lib/dhcpcd/dhcpcd-hooks", Boot),
    file("etc/dhcpcd.exit-hook", Boot),
    file("etc/dhcpcd.enter-hook", Boot),
    tree("etc/gdm", Login),
    file("etc/sddm.conf", Login),
    tree("etc/sddm.conf.d", Login),
    tree("usr/share/sddm/scripts", Login),
    tree("etc/lightdm", Login),
    tree("etc/greetd", Login),
    tree("etc/ca-certificates/trust-source", Trust),
    tree("usr/share/ca-certificates/trust-source", Trust),
    flat("usr/bin", Program),
    flat("usr/local/bin", Program),
    flat("usr/local/sbin", Program),
    file("etc/paru.conf", Ours),
    file("usr/bin/paru", Ours),
    file("usr/bin/sos-aur", Ours),
    config("paru", Depth::Flat, Ours),
    place(Base::State, "sos-aur", Depth::Tree, Ours),
    home(".local/bin/paru", Ours),
    home(".bashrc", Shell),
    home(".bash_profile", Shell),
    home(".bash_login", Shell),
    home(".bash_logout", Shell),
    home(".profile", Shell),
    home(".zshrc", Shell),
    home(".zshenv", Shell),
    home(".zprofile", Shell),
    home(".zlogin", Shell),
    home(".zlogout", Shell),
    home(".xinitrc", Shell),
    home(".xprofile", Shell),
    home(".xsession", Shell),
    home(".pam_environment", Shell),
    home(".makepkg.conf", Shell),
    home(".gitconfig", Shell),
    home(".ssh/authorized_keys", SshKeys),
    home(".ssh/authorized_keys2", SshKeys),
    home(".ssh/config", Ssh),
    home(".ssh/rc", Ssh),
    home(".ssh/environment", Ssh),
    config("fish", Depth::Tree, Shell),
    config("git/config", Depth::Entry, Shell),
    config("pacman/makepkg.conf", Depth::Entry, Shell),
    config("plasma-workspace/env", Depth::Tree, Shell),
    config("plasma-workspace/shutdown", Depth::Tree, Shell),
    config("environment.d", Depth::Tree, Shell),
    // Window managers run what their settings say at login.
    config("hypr", Depth::Tree, Autostart),
    config("sway", Depth::Tree, Autostart),
    config("i3", Depth::Tree, Autostart),
    config("openbox", Depth::Tree, Autostart),
    config("bspwm", Depth::Tree, Autostart),
    config("river", Depth::Tree, Autostart),
    config("autostart", Depth::Tree, Autostart),
    // Units, and the generators beside them.
    config("systemd", Depth::Tree, Service),
    place(Base::Data, "systemd", Depth::Tree, Service),
    place(Base::Data, "dbus-1/services", Depth::Tree, DBus),
    place(Base::Data, "fish/vendor_conf.d", Depth::Tree, Shell),
];

/// Where the places are on this system, for this user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    /// `/`, or the root of a made-up system.
    pub system: PathBuf,
    pub home: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub data: Option<PathBuf>,
    pub state: Option<PathBuf>,
    /// What only this run knows of: directories before `/usr/bin` in the search
    /// path, hook directories and files pacman.conf names, this program.
    pub more: Vec<Watched>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    pub path: PathBuf,
    pub depth: Depth,
    pub subject: Subject,
}

impl Watched {
    pub fn reading(&self) -> Reading {
        match self.subject {
            Program => Reading::Stamped,
            _ => Reading::Hashed,
        }
    }
}

impl Layout {
    /// Every place to read; one whose base is unknown is left out.
    pub fn watched(&self) -> Vec<Watched> {
        let listed = PLACES.iter().filter_map(|place| {
            Some(Watched {
                path: self.base(place.base)?.join(place.path),
                depth: place.depth,
                subject: place.subject,
            })
        });
        listed.chain(self.more.iter().cloned()).collect()
    }

    fn base(&self, base: Base) -> Option<&Path> {
        match base {
            Base::System => Some(&self.system),
            Base::Home => self.home.as_deref(),
            Base::Config => self.config.as_deref(),
            Base::Data => self.data.as_deref(),
            Base::State => self.state.as_deref(),
        }
    }
}

/// The subject of the narrowest place holding `path`.
pub fn subject_of(watched: &[Watched], path: &Path) -> Subject {
    watched
        .iter()
        .filter(|place| path.starts_with(&place.path))
        .max_by_key(|place| place.path.components().count())
        .map_or(Program, |place| place.subject)
}

#[cfg(test)]
#[path = "places_tests.rs"]
mod tests;
