//! What is said of one change: what happened, how to look, how to undo. A
//! command names only the one thing, is quoted, and is left out when the name
//! could change what it does.

use std::path::{Path, PathBuf};

use super::accounts::{AccountChange, User};
use super::diff::Change;
use super::finding::{Finding, Owner};
use super::item::{Item, Kind};
use super::places::Subject;
use crate::sanitize::printable;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advice {
    pub what: String,
    pub see: Option<String>,
    pub undo: Option<String>,
}

/// Where the system and the user's home are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Surroundings {
    pub system: PathBuf,
    pub home: Option<PathBuf>,
    pub config: Option<PathBuf>,
}

fn advice(what: String, see: Option<String>, undo: Option<String>) -> Advice {
    Advice { what, see, undo }
}

impl Surroundings {
    pub fn advise(&self, finding: &Finding) -> Advice {
        match finding {
            Finding::Entry {
                subject,
                change,
                owner,
            } => self.entry(*subject, change, owner),
            Finding::Keys { path, added } => keys(path, added),
            Finding::Account {
                change,
                declared_by,
            } => account(change, declared_by.as_deref()),
            Finding::Closed { path, ships, .. } => closed(path, ships),
            Finding::PasswordFile(path) => password(path),
            Finding::Stored { base, path } => stored(base, path),
        }
    }

    fn entry(&self, subject: Subject, change: &Change, owner: &Owner) -> Advice {
        let path = &change.path;
        if self.is_link_of_ours(path) {
            return shim(change);
        }
        if let Some(unit) = enabled(change).filter(|_| *owner == Owner::Nobody) {
            return self.enabled(&unit, path);
        }
        let what = format!(
            "{} {}: {}{}",
            happened(change),
            noun(subject),
            shown(path),
            details(change, owner)
        );
        match owner {
            Owner::Nobody => advice(what, look(change), self.removal(subject, change)),
            Owner::Altered(name) | Owner::Untouched(name) => of_package(what, name),
        }
    }

    /// Only what appeared is removed. A link or permissions are put back as
    /// they were; content is taken back by hand.
    fn removal(&self, subject: Subject, change: &Change) -> Option<String> {
        self.restore(change)
            .or_else(|| self.by_content(subject, change))
    }

    fn by_content(&self, subject: Subject, change: &Change) -> Option<String> {
        let path = &change.path;
        let command = |tool: &str| quoted(path).map(|path| format!("{tool} -- {path}"));
        let by_hand = format!("take it out of {} by hand", shown(path));
        match (&change.before, &change.after) {
            (None, Some(_)) => {
                let tool = if self.in_home(path) { "rm" } else { "sudo rm" };
                let unusual = "its name has unusual characters: remove it by hand";
                Some(command(tool).unwrap_or_else(|| unusual.into()))
            }
            (Some(_), Some(_)) if subject == Subject::Program => {
                Some("install it again from where you got it".into())
            }
            (Some(_), Some(_)) if self.in_home(path) => Some(by_hand),
            (Some(_), Some(_)) => Some(command("sudoedit").unwrap_or(by_hand)),
            _ => Some("put it back from a copy or a snapshot".into()),
        }
    }

    /// The exact command when only a link or the permissions differ.
    fn restore(&self, change: &Change) -> Option<String> {
        let old = change.before.as_ref()?;
        let path = quoted(&change.path)?;
        let sudo = if self.in_home(&change.path) {
            ""
        } else {
            "sudo "
        };
        let new = change.after.as_ref();
        match &old.kind {
            Kind::Link { to, .. } => relink(to, new, sudo, &path),
            _ => repermit(old, new.filter(|new| new.kind == old.kind)?, sudo, &path),
        }
    }

    fn enabled(&self, unit: &str, link: &Path) -> Advice {
        let what = format!("service enabled: {unit}, by the new link {}", shown(link));
        let Some((see, disable)) = self.systemctl(link) else {
            let remove = quoted(link).map(|link| format!("sudo rm -- {link}"));
            return advice(what, Some(format!("systemctl cat -- '{unit}'")), remove);
        };
        let see = format!("{see} -- '{unit}'");
        advice(what, Some(see), Some(format!("{disable} -- '{unit}'")))
    }

    /// How to look at and disable a unit enabled by a link there.
    fn systemctl(&self, link: &Path) -> Option<(&'static str, &'static str)> {
        let under = |dir: &str| link.starts_with(self.system.join(dir));
        let config = self.config.as_ref();
        if config.is_some_and(|config| link.starts_with(config.join("systemd/user"))) {
            Some(("systemctl --user cat", "systemctl --user disable --now"))
        } else if under("etc/systemd/user") {
            Some(("systemctl --user cat", "sudo systemctl --global disable"))
        } else if under("etc/systemd/system") {
            Some(("systemctl cat", "sudo systemctl disable --now"))
        } else {
            None
        }
    }

    fn in_home(&self, path: &Path) -> bool {
        self.home
            .as_ref()
            .is_some_and(|home| path.starts_with(home))
    }

    /// The `paru` link `enable` made.
    fn is_link_of_ours(&self, path: &Path) -> bool {
        self.home
            .as_ref()
            .is_some_and(|home| path == home.join(".local/bin/paru"))
    }
}

fn relink(to: &Path, new: Option<&Item>, sudo: &str, path: &str) -> Option<String> {
    let to = quoted_target(to)?;
    match new.map(|item| &item.kind) {
        None => Some(format!("{sudo}ln -sT -- {to} {path}")),
        Some(Kind::Link { .. }) => Some(format!("{sudo}ln -sfnT -- {to} {path}")),
        Some(_) => None,
    }
}

fn repermit(old: &Item, new: &Item, sudo: &str, path: &str) -> Option<String> {
    let mode = (new.mode != old.mode).then(|| format!("{sudo}chmod {:o} -- {path}", old.mode));
    let owner = ((new.uid, new.gid) != (old.uid, old.gid))
        .then(|| format!("sudo chown {}:{} -- {path}", old.uid, old.gid));
    let commands: Vec<String> = owner.into_iter().chain(mode).collect();
    (!commands.is_empty()).then(|| commands.join(" && "))
}

fn of_package(what: String, name: &str) -> Advice {
    let see = format!("pacman -Qkk -- {name}");
    let undo = format!("reinstalling {name} puts back the files it ships");
    advice(what, Some(see), Some(undo))
}

/// The unit a new link under a `.wants` or `.requires` directory enables.
fn enabled(change: &Change) -> Option<String> {
    let after = change.after.as_ref()?;
    let parent = change.path.parent()?.extension()?;
    let linked = matches!(after.kind, Kind::Link { .. });
    let enables = ["wants", "requires", "upholds"]
        .iter()
        .any(|end| parent == *end);
    if change.before.is_some() || !linked || !enables {
        return None;
    }
    let unit = change.path.file_name()?.to_str()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || ":_.@\\-".contains(c);
    (unit.chars().all(plain) && !unit.starts_with('-')).then(|| unit.into())
}

fn shim(change: &Change) -> Advice {
    let path = shown(&change.path);
    let what = format!("sos-aur's own paru link was {}: {path}", happened(change));
    let see = change.after.as_ref().and(look(change));
    let remove = quoted(&change.path).map(|path| format!("rm -- {path} && sos-aur enable"));
    let undo = match change.after {
        Some(_) => remove,
        None => Some("sos-aur enable".into()),
    };
    advice(what, see, undo)
}

fn happened(change: &Change) -> &'static str {
    match (&change.before, &change.after) {
        (None, _) => "new",
        (_, None) => "removed",
        _ => "changed",
    }
}

fn noun(subject: Subject) -> &'static str {
    match subject {
        Subject::Preload => "library preload",
        Subject::Sudo => "sudo or root file",
        Subject::Accounts => "account file",
        Subject::SshKeys => "SSH key file",
        Subject::Ours => "sos-aur or paru file",
        Subject::Service => "systemd file",
        Subject::Cron => "scheduled job",
        Subject::PacmanHook => "pacman hook",
        Subject::Shell => "shell or session startup",
        Subject::Autostart => "autostart entry",
        Subject::Ssh => "SSH setting",
        Subject::Login => "login setting",
        Subject::Polkit => "polkit rule",
        Subject::DBus => "D-Bus file",
        Subject::Kernel => "kernel, device or startup setting",
        Subject::Boot => "boot or network script",
        Subject::PacmanSetup => "pacman setting",
        Subject::Trust => "trusted certificate",
        Subject::Program => "program",
    }
}

fn details(change: &Change, owner: &Owner) -> String {
    let after = change.after.as_ref();
    let link = match after.map(|item| &item.kind) {
        Some(Kind::Link { to, .. }) => format!(" -> {}", shown(to)),
        _ => String::new(),
    };
    let rights = match after.is_some_and(runs_as_owner) {
        true => " (setuid: runs with its owner's rights)",
        false => "",
    };
    let owner = match owner {
        Owner::Nobody => " (in no package)".into(),
        Owner::Altered(name) => format!(" (not what {name} shipped)"),
        Owner::Untouched(name) => format!(" (belongs to {name}, not installed by this run)"),
    };
    format!("{link}{rights}{owner}")
}

fn runs_as_owner(item: &Item) -> bool {
    matches!(item.kind, Kind::File(_)) && item.mode & 0o4000 != 0
}

fn look(change: &Change) -> Option<String> {
    let after = change.after.as_ref()?;
    let tool = match after.kind {
        Kind::File(_) if after.mode & 0o111 == 0 => "less",
        Kind::Dir => "ls -ld",
        _ => "ls -l",
    };
    match quoted(&change.path) {
        Some(path) => Some(format!("{tool} -- {path}")),
        None => quoted(change.path.parent()?).map(|dir| format!("ls -lb -- {dir}")),
    }
}

fn keys(path: &Path, added: &[String]) -> Advice {
    advice(
        format!("new SSH key in {}: {}", shown(path), added.join(", ")),
        quoted(path).map(|path| format!("ssh-keygen -lf {path}")),
        Some("delete the line with that key from the file".into()),
    )
}

fn account(change: &AccountChange, declared_by: Option<&str>) -> Advice {
    let by = declared_by.map_or_else(String::new, |name| format!(" (declared by {name})"));
    match change {
        AccountChange::NewUser(user) => new_user(user, &by),
        AccountChange::ChangedUser(user) => advice(
            format!("user changed: {}{}", printable(&user.name), state(user)),
            plain_name(&user.name).map(|name| format!("getent passwd {name}")),
            Some("sudo vipw".into()),
        ),
        AccountChange::RemovedUser(name) => removed_user(name),
        AccountChange::NewMember { group, user } => member(group, user, &by),
        AccountChange::StrangeLine(file) => strange_line(file),
    }
}

fn removed_user(name: &str) -> Advice {
    let what = format!("user removed: {}", printable(name));
    let undo = "put it back from /etc/passwd- or a snapshot";
    advice(what, None, Some(undo.into()))
}

fn strange_line(file: &str) -> Advice {
    let what = format!("new line in {file} that sos-aur cannot read");
    advice(what, Some(format!("cat -- {file}")), None)
}

fn state(user: &User) -> String {
    let root = if user.uid == 0 {
        ", with root's rights (uid 0)"
    } else {
        ""
    };
    let login = if user.can_log_in() {
        ", can log in"
    } else {
        ""
    };
    let password = match user.password_elsewhere {
        true => "",
        false => ", password kept in /etc/passwd",
    };
    format!("{root}{login}{password}")
}

fn new_user(user: &User, by: &str) -> Advice {
    let name = plain_name(&user.name);
    // userdel refuses a second uid 0.
    let undo = match user.uid {
        0 => Some("remove its line with: sudo vipw".into()),
        _ => name.map(|name| format!("sudo userdel -- {name}")),
    };
    advice(
        format!("new user: {}{}{by}", printable(&user.name), state(user)),
        name.map(|name| format!("getent passwd {name}")),
        undo,
    )
}

fn member(group: &str, user: &str, by: &str) -> Advice {
    let names = plain_name(user).zip(plain_name(group));
    let (user_shown, group_shown) = (printable(user), printable(group));
    advice(
        format!("{user_shown} was added to the group {group_shown}{by}"),
        plain_name(user).map(|user| format!("id {user}")),
        names.map(|(user, group)| format!("sudo gpasswd -d {user} {group}")),
    )
}

fn closed(path: &Path, ships: &[String]) -> Advice {
    let ships = match ships {
        [] => String::new(),
        names => format!(" ({} ships files there)", names.join(", ")),
    };
    advice(
        format!(
            "something changed in {}, which needs root to read{ships}",
            shown(path)
        ),
        quoted(path).map(|path| format!("sudo ls -lac -- {path}")),
        None,
    )
}

fn password(path: &Path) -> Advice {
    let path = shown(path);
    advice(
        format!("{path} changed: a password or its settings (a new user does this too)"),
        Some("sudo passwd -S -a".into()),
        None,
    )
}

fn stored(base: &str, path: &Path) -> Advice {
    advice(
        format!("what sos-aur remembers about {} changed", printable(base)),
        quoted(path).map(|path| format!("less -- {path}")),
        quoted(path).map(|path| format!("rm -- {path}   (it then asks again)")),
    )
}

pub fn shown(path: &Path) -> String {
    printable(&path.display().to_string())
}

/// The path in single quotes, when nothing in it can mean something else.
fn quoted(path: &Path) -> Option<String> {
    quoted_target(path).filter(|_| path.is_absolute())
}

/// Where a link pointed, which need not be absolute.
fn quoted_target(to: &Path) -> Option<String> {
    let text = to.to_str()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || " ._@:+,=%/-".contains(c);
    (!text.is_empty() && text.chars().all(plain)).then(|| format!("'{text}'"))
}

/// A user or group name that needs no quoting and is no option.
fn plain_name(name: &str) -> Option<&str> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
    (!name.is_empty() && !name.starts_with('-') && name.chars().all(plain)).then_some(name)
}

#[cfg(test)]
#[path = "advice_tests.rs"]
mod tests;
