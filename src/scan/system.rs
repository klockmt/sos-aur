//! Entries of the watched places that no package owns. Having no owner is
//! normal for what the user and their tools make, so an entry is judged by what
//! it would run, except in the places that are nearly always empty.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::after::item::{Item, Kind};
use crate::after::pacman::Pacman;
use crate::after::places::{Subject, subject_of};
use crate::after::snapshot::{Snapshot, Sources};
use crate::verdict::{Finding, Severity};

use super::programs::{self, Command};
use super::reading::{closed, compiled, executable, text, user_owned, walked};

const TEMPORARY: [&str; 4] = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"];
/// Where packages put their files and administrators do not.
const VENDOR: [&str; 2] = ["usr/lib", "usr/share"];
/// Where an administrator puts their own programs.
const ADMINISTERED: [&str; 2] = ["usr/local", "opt"];
const SETUID: u32 = 0o6000;
/// Besides systemd's generators.
const RUN_ALL: [&str; 9] = [
    "system-sleep",
    "system-shutdown",
    "dispatcher.d",
    "cron.hourly",
    "cron.daily",
    "cron.weekly",
    "cron.monthly",
    "grub.d",
    "install.d",
];

/// What the entries showed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct System {
    pub findings: Vec<Finding>,
    /// What should have been read or asked and was not.
    pub unchecked: BTreeSet<String>,
    /// Only root can look there, which is normal: said, and no more.
    pub root_only: BTreeSet<String>,
    /// Programs no package owns that entries with nothing wrong run, and those
    /// entries.
    pub named: BTreeMap<String, BTreeSet<PathBuf>>,
    /// The same for programs of foreign packages: nothing says that the package
    /// did not make the entry, which outlives it.
    pub foreign: BTreeMap<String, BTreeSet<PathBuf>>,
    /// The other entries that start programs, belong to no package and need no
    /// line.
    pub unlisted: usize,
}

/// What traur calls malicious in a file, given by its path below the root and
/// its text.
pub type Reader<'a> = dyn Fn(&str, &str) -> Result<Vec<String>, String> + 'a;

/// The database entry of the package each file belongs to.
type Owners = BTreeMap<PathBuf, String>;

/// One unowned entry and what it would run.
struct Entry {
    path: PathBuf,
    /// The user's own, as opposed to the system's.
    user: bool,
    /// The `Restart=` that brings its program back.
    restarts: Option<&'static str>,
    commands: Vec<Command>,
    /// What to say of it whatever it runs.
    alone: Option<String>,
    text: String,
}

/// `foreign` has the database entries of the foreign packages.
pub fn judge(
    sources: &Sources,
    snapshot: &Snapshot,
    foreign: &BTreeSet<String>,
    traur: &Reader<'_>,
) -> System {
    let mut system = System::default();
    accounts(snapshot, &mut system);
    preload(sources, &mut system);
    closed(sources, snapshot, &mut system);
    walked(sources, snapshot, &mut system);
    let entries = entries(sources, snapshot, &mut system);
    match owned(sources, snapshot, &entries) {
        Ok(owned) => {
            for entry in &entries {
                if !one(sources, &owned, entry, traur, &mut system) {
                    quiet(sources, &owned, foreign, entry, &mut system);
                }
            }
        }
        Err(why) => {
            system.unchecked.insert(why);
        }
    }
    system
}

fn found(severity: Severity, message: String) -> Finding {
    Finding {
        id: "unowned".into(),
        severity,
        message,
        detail: None,
        rememberable: true,
        exact_only: false,
    }
}

fn accounts(snapshot: &Snapshot, system: &mut System) {
    let root = snapshot
        .accounts
        .users
        .iter()
        .filter(|u| u.uid == 0 && u.name != "root");
    system.findings.extend(root.map(|user| {
        let message = format!("the user {} has uid 0, so it is a second root", user.name);
        found(Severity::Dangerous, message)
    }));
    // glibc is more lenient than this reading.
    let strange = snapshot.accounts.strange.iter().map(|(file, _)| {
        format!("{file}: a line was not understood, so an account on it was not judged")
    });
    system.unchecked.extend(strange);
}

/// Anything in it is loaded into every program.
fn preload(sources: &Sources, system: &mut System) {
    let path = sources.layout.system.join("etc/ld.so.preload");
    let at = path.display();
    let Some(text) = text(sources, &path, system) else {
        return;
    };
    let lines = text.lines().map(str::trim);
    let loaded = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
    let loaded: Vec<&str> = loaded.collect();
    if !loaded.is_empty() {
        let message = format!("{at} loads {} into every program", loaded.join(", "));
        system.findings.push(found(Severity::Dangerous, message));
    }
}

/// The unowned files and links, with the programs of those that start some.
fn entries(sources: &Sources, snapshot: &Snapshot, system: &mut System) -> Vec<Entry> {
    let unowned = snapshot.items.iter().filter(|(path, item)| {
        // A fifo or socket where commands are read is told as not read.
        let file = matches!(item.kind, Kind::File(_) | Kind::Link { .. } | Kind::Special);
        file && !snapshot.owners.contains_key(*path)
    });
    unowned
        .filter_map(|(path, item)| entry(sources, snapshot, path, item, system))
        .collect()
}

fn entry(
    sources: &Sources,
    snapshot: &Snapshot,
    path: &Path,
    item: &Item,
    system: &mut System,
) -> Option<Entry> {
    // A link to nothing turns the entry off.
    if fs::canonicalize(path).is_ok_and(|to| to == Path::new("/dev/null")) {
        return None;
    }
    let (starts, alone) = match dropped_in(path) {
        Some(why) => (false, Some(why)),
        None => by_place(sources, snapshot, path, item, system),
    };
    // A binary already told for where it is has no lines to judge.
    let binary = alone.is_some() && compiled(path);
    let text = if starts && !binary {
        text(sources, path, system)
    } else {
        None
    };
    (text.is_some() || alone.is_some()).then(|| {
        let text = text.unwrap_or_default();
        let home = sources.layout.home.as_deref();
        Entry {
            path: path.into(),
            user: user_owned(sources, path),
            restarts: programs::restart(&text),
            commands: programs::commands(path, &text, home),
            alone,
            text,
        }
    })
}

/// Whether the entry is a file that says what to run, and what its place alone
/// says of it.
fn by_place(
    sources: &Sources,
    snapshot: &Snapshot,
    path: &Path,
    item: &Item,
    system: &mut System,
) -> (bool, Option<String>) {
    match subject_of(&snapshot.watched, path) {
        Subject::Program => (false, program(sources, path, item)),
        // `preload` has read the other file of this subject.
        Subject::Preload if !path.ends_with("etc/ld.so.preload") => {
            libraries(sources, path, system);
            (false, None)
        }
        Subject::Service
        | Subject::Cron
        | Subject::Autostart
        | Subject::PacmanHook
        | Subject::Kernel
        | Subject::DBus
        | Subject::Boot
        | Subject::Login
        | Subject::Shell => (true, vendor(sources, path)),
        _ => (false, vendor(sources, path)),
    }
}

/// A compiled program in a directory whose every program the system runs.
fn dropped_in(path: &Path) -> Option<String> {
    let mut dirs = path.parent()?.components();
    let run = dirs.any(|dir| {
        let name = dir.as_os_str().to_string_lossy();
        name.ends_with("-generators") || RUN_ALL.contains(&name.as_ref())
    });
    (run && executable(path) && compiled(path)).then(|| {
        let at = path.display();
        format!("{at} is a compiled program no package owns, where the system runs what it finds")
    })
}

/// Nothing puts an unowned file among the packaged programs on a normal system.
fn program(sources: &Sources, path: &Path, item: &Item) -> Option<String> {
    let at = path.display();
    if path.parent() == Some(&*sources.layout.system.join("usr/bin")) {
        return Some(format!(
            "{at} is a program in /usr/bin that no package owns"
        ));
    }
    let raised = item.mode & SETUID != 0 && !matches!(item.kind, Kind::Link { .. });
    raised.then(|| format!("{at} runs with more rights and no package owns it"))
}

fn vendor(sources: &Sources, path: &Path) -> Option<String> {
    let root = &sources.layout.system;
    let inside = VENDOR.iter().any(|dir| path.starts_with(root.join(dir)));
    let at = path.display();
    inside.then(|| format!("{at} is where only packages put files, and no package owns it"))
}

/// Libraries from a place anyone can write to.
fn libraries(sources: &Sources, path: &Path, system: &mut System) {
    let Some(text) = text(sources, path, system) else {
        return;
    };
    let lines = text.lines().map(str::trim);
    let odd = lines.filter(|line| {
        TEMPORARY.iter().any(|dir| line.starts_with(dir)) || line.starts_with("/home/")
    });
    let found_at: Vec<&str> = odd.collect();
    if !found_at.is_empty() {
        let (path, from) = (path.display(), found_at.join(", "));
        let message = format!("{path} makes libraries load from {from}");
        system.findings.push(found(Severity::Suspicious, message));
    }
}

/// Which of the entries, and of what they run, a package owns after all.
fn owned(sources: &Sources, snapshot: &Snapshot, entries: &[Entry]) -> Result<Owners, String> {
    let programs = entries.iter().flat_map(|entry| {
        let named = entry.commands.iter().flat_map(|c| c.paths.iter());
        let named = named.map(|path| on_system(sources, path));
        named.chain([entry.path.clone()])
    });
    let wanted: BTreeSet<PathBuf> = programs
        // One that cannot be followed is still asked about by its name.
        .map(|path| fs::canonicalize(&path).unwrap_or(path))
        .collect();
    let pacman: &Pacman = &sources.pacman;
    pacman.owners(&snapshot.installed, &wanted)
}

/// Whether the entry needs no more said: a package's after all, or told.
fn one(
    sources: &Sources,
    owned: &Owners,
    entry: &Entry,
    traur: &Reader<'_>,
    system: &mut System,
) -> bool {
    if owned.contains_key(&behind(&entry.path)) {
        return true;
    }
    let run = entry
        .commands
        .iter()
        .find_map(|command| wrong(sources, owned, entry, command));
    let mut said: Vec<String> = run.or_else(|| entry.alone.clone()).into_iter().collect();
    said.extend(read_by(traur, sources, entry, system));
    let told = !said.is_empty();
    let findings = said.into_iter();
    let findings = findings.map(|message| found(Severity::Suspicious, message));
    system.findings.extend(findings);
    told
}

fn behind(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.into())
}

/// An entry with nothing wrong: named under each program it runs that is
/// nobody's or a foreign package's, and only counted when it runs none.
fn quiet(
    sources: &Sources,
    owned: &Owners,
    foreign: &BTreeSet<String>,
    entry: &Entry,
    system: &mut System,
) {
    let mut named = false;
    for command in &entry.commands {
        for (index, path) in command.paths.iter().enumerate() {
            let programs = if unowned(sources, owned, command, index).is_some() {
                &mut system.named
            } else if of_foreign(sources, owned, foreign, path) {
                &mut system.foreign
            } else {
                continue;
            };
            let entries = programs.entry(path.clone()).or_default();
            entries.insert(behind(&entry.path));
            named = true;
        }
    }
    system.unlisted += usize::from(!named);
}

fn of_foreign(sources: &Sources, owned: &Owners, foreign: &BTreeSet<String>, path: &str) -> bool {
    let real = behind(&on_system(sources, path));
    let owner = owned.get(&real);
    owner.is_some_and(|package| foreign.contains(package)) && executable(&real)
}

/// Whether the program or script at `index` is where this user may not look, so
/// that only its name says whether a package owns it.
fn hidden(sources: &Sources, owned: &Owners, command: &Command, index: usize) -> bool {
    let program = index == 0 || (index == 1 && command.interpreted);
    let Some(path) = command.paths.get(index).filter(|_| program) else {
        return false;
    };
    let path = on_system(sources, path);
    let denied =
        fs::canonicalize(&path).is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
    denied && !owned.contains_key(&path) && !administered(sources, &path)
}

/// The file behind the path at `index` of `command`, when it is a program, or
/// a script handed to one, that no package owns.
fn unowned(sources: &Sources, owned: &Owners, command: &Command, index: usize) -> Option<PathBuf> {
    let path = command.paths.get(index)?;
    let real = fs::canonicalize(on_system(sources, path)).ok()?;
    let script = index > 0 && command.interpreted;
    let runs = !owned.contains_key(&real) && (script || executable(&real));
    runs.then_some(real)
}

/// What the entry itself does, which its places and programs do not show.
fn read_by(
    traur: &Reader<'_>,
    sources: &Sources,
    entry: &Entry,
    system: &mut System,
) -> Vec<String> {
    let root = &sources.layout.system;
    let below = entry.path.strip_prefix(root).unwrap_or(&entry.path);
    let mut below = below.to_string_lossy().into_owned();
    // A user's own unit is read like the system's.
    if entry.user && below.contains("systemd/") {
        let name = entry.path.file_name().unwrap_or_default();
        below = format!("etc/systemd/user/{}", name.to_string_lossy());
    }
    let at = entry.path.display();
    match traur(&below, &entry.text) {
        Ok(said) => said
            .into_iter()
            .map(|what| format!("{at}: {what}"))
            .collect(),
        Err(why) => {
            let why = format!("what entries no package owns do, the traur check failed: {why}");
            system.unchecked.insert(why);
            Vec::new()
        }
    }
}

/// What is wrong with one command line of `entry`, if anything.
fn wrong(sources: &Sources, owned: &Owners, entry: &Entry, command: &Command) -> Option<String> {
    let at = entry.path.display();
    command.paths.iter().enumerate().find_map(|(index, path)| {
        if TEMPORARY.iter().any(|dir| path.starts_with(dir)) {
            return Some(format!("{at} runs {path}, in a temporary directory"));
        }
        if !entry.user && hidden(sources, owned, command, index) {
            return Some(format!(
                "{at} runs {path}, which no package owns and only root can look at"
            ));
        }
        let real = unowned(sources, owned, command, index)?;
        let odd = match entry.user {
            true => entry.restarts.is_some() && compiled(&real),
            false => !administered(sources, &real),
        };
        odd.then(|| match entry.restarts.filter(|_| entry.user) {
            Some(restart) => format!(
                "{at} runs {path}, a compiled program no package owns, and restarts it \
                 (Restart={restart})"
            ),
            None => format!("{at} runs {path}, which no package owns"),
        })
    })
}

/// Where the path a command names is, which differs for a made-up system.
fn on_system(sources: &Sources, path: &str) -> PathBuf {
    let root = &sources.layout.system;
    match Path::new(path).starts_with(root) {
        true => path.into(),
        false => root.join(path.trim_start_matches('/')),
    }
}

fn administered(sources: &Sources, path: &Path) -> bool {
    let root = &sources.layout.system;
    ADMINISTERED
        .iter()
        .any(|dir| path.starts_with(root.join(dir)))
}

#[cfg(test)]
#[path = "system_tests.rs"]
mod tests;
