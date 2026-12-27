//! Entries of the watched places that no package owns. Having no owner is
//! normal for what the user and their tools make, so an entry is judged by what
//! it would run, except in the places that are nearly always empty.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::after::item::{Item, Kind};
use crate::after::pacman::Pacman;
use crate::after::places::{Subject, subject_of};
use crate::after::snapshot::{Snapshot, Sources};
use crate::sanitize::printable;
use crate::verdict::{Finding, Severity};

use super::programs::{self, Command};

/// Larger than any real unit or settings file.
const MAX_TEXT: u64 = 1 << 20;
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
    pub unchecked: BTreeSet<String>,
    /// Entries that start programs, belong to no package and need no line.
    pub unlisted: usize,
}

/// What traur calls malicious in a file, given by its path below the root and
/// its text.
pub type Reader<'a> = dyn Fn(&str, &str) -> Result<Vec<String>, String> + 'a;

/// One unowned entry and what it would run.
struct Entry {
    path: PathBuf,
    /// The user's own, as opposed to the system's.
    user: bool,
    restarts: bool,
    commands: Vec<Command>,
    /// What to say of it whatever it runs.
    alone: Option<String>,
    text: String,
}

pub fn judge(sources: &Sources, snapshot: &Snapshot, traur: &Reader<'_>) -> System {
    let mut system = System::default();
    accounts(snapshot, &mut system);
    preload(sources, &mut system);
    closed(sources, snapshot, &mut system);
    walked(snapshot, &mut system);
    let entries = entries(sources, snapshot, &mut system);
    match owned(sources, snapshot, &entries) {
        Ok(owned) => entries
            .iter()
            .for_each(|entry| one(sources, &owned, entry, traur, &mut system)),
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
}

/// Anything in it is loaded into every program.
fn preload(sources: &Sources, system: &mut System) {
    let path = sources.layout.system.join("etc/ld.so.preload");
    let at = path.display();
    let Some(text) = text(&path, system) else {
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

/// Directories this user cannot list. Outside the home that is normal, and
/// said in one line.
fn closed(sources: &Sources, snapshot: &Snapshot, system: &mut System) {
    let items = snapshot.items.iter();
    let closed = items.filter(|(_, item)| matches!(item.kind, Kind::Closed(_)));
    let (own, others): (Vec<&PathBuf>, Vec<&PathBuf>) = closed
        .map(|(path, _)| path)
        .partition(|path| user_owned(sources, path));
    let own = own
        .iter()
        .map(|path| format!("{}: cannot list it", path.display()));
    system.unchecked.extend(own);
    let others: Vec<String> = others
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    if !others.is_empty() {
        let why = format!("only root can list {}", others.join(", "));
        system.unchecked.insert(why);
    }
}

/// What the reading of the places missed (cut places, what pacman could not
/// say), less what the line of the closed directories already covers.
fn walked(snapshot: &Snapshot, system: &mut System) {
    let items = snapshot.items.iter();
    let closed: Vec<String> = items
        .filter(|(_, item)| matches!(item.kind, Kind::Closed(_)))
        .map(|(path, _)| format!("{}/", printable(&path.display().to_string())))
        .collect();
    let said = |note: &&String| closed.iter().any(|dir| note.starts_with(dir));
    let notes = snapshot.unchecked.iter().filter(|note| !said(note));
    system.unchecked.extend(notes.cloned());
}

fn read(path: &Path) -> io::Result<String> {
    let found = fs::metadata(path)?;
    if !found.is_file() {
        return Err(io::Error::other("not a plain file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_TEXT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TEXT {
        return Err(io::Error::other("larger than 1 MiB"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The unowned files and links, with the programs of those that start some.
fn entries(sources: &Sources, snapshot: &Snapshot, system: &mut System) -> Vec<Entry> {
    let unowned = snapshot.items.iter().filter(|(path, item)| {
        let file = matches!(item.kind, Kind::File(_) | Kind::Link { .. });
        file && !snapshot.owners.contains_key(*path) && !left_by_pacman(path)
    });
    unowned
        .filter_map(|(path, item)| entry(sources, snapshot, path, item, system))
        .collect()
}

fn left_by_pacman(path: &Path) -> bool {
    path.extension()
        .is_some_and(|end| end == "pacnew" || end == "pacsave")
}

fn user_owned(sources: &Sources, path: &Path) -> bool {
    let layout = &sources.layout;
    let own = [&layout.home, &layout.config, &layout.data, &layout.state];
    own.into_iter().flatten().any(|dir| path.starts_with(dir))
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
        text(path, system)
    } else {
        None
    };
    (text.is_some() || alone.is_some()).then(|| {
        let text = text.unwrap_or_default();
        let home = sources.layout.home.as_deref();
        Entry {
            path: path.into(),
            user: user_owned(sources, path),
            restarts: text.lines().any(|line| line.trim() == "Restart=always"),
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
            libraries(path, system);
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
fn libraries(path: &Path, system: &mut System) {
    let Some(text) = text(path, system) else {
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

/// What a file that says what to run says. It is read whatever it starts with:
/// systemd and shells skip a bad first line and go on.
fn text(path: &Path, system: &mut System) -> Option<String> {
    // A link to a directory: what is in it is judged file by file.
    if path.is_dir() {
        return None;
    }
    match read(path) {
        Ok(text) => Some(text),
        Err(error) => {
            unread(path, &error, system);
            None
        }
    }
}

/// Only what is not there may be left unsaid.
fn unread(path: &Path, error: &io::Error, system: &mut System) {
    let why = match error.kind() {
        io::ErrorKind::NotFound => return,
        io::ErrorKind::PermissionDenied => "only root can read it".into(),
        _ => format!("not read: {error}"),
    };
    let why = format!("{}: {why}", path.display());
    system.unchecked.insert(why);
}

/// Which of the entries, and of what they run, a package owns after all.
fn owned(
    sources: &Sources,
    snapshot: &Snapshot,
    entries: &[Entry],
) -> Result<BTreeSet<PathBuf>, String> {
    let programs = entries.iter().flat_map(|entry| {
        let named = entry.commands.iter().flat_map(|c| c.paths.iter());
        let named = named.map(|path| on_system(sources, path));
        named.chain([entry.path.clone()])
    });
    let wanted: BTreeSet<PathBuf> = programs
        .filter_map(|path| fs::canonicalize(path).ok())
        .collect();
    let pacman: &Pacman = &sources.pacman;
    let owners: BTreeMap<PathBuf, String> = pacman.owners(&snapshot.installed, &wanted)?;
    Ok(owners.into_keys().collect())
}

fn one(
    sources: &Sources,
    owned: &BTreeSet<PathBuf>,
    entry: &Entry,
    traur: &Reader<'_>,
    system: &mut System,
) {
    let target = fs::canonicalize(&entry.path).ok();
    if target.is_some_and(|to| owned.contains(&to)) {
        return;
    }
    let run = entry
        .commands
        .iter()
        .find_map(|command| run(sources, owned, entry, command));
    let mut said: Vec<String> = run.or_else(|| entry.alone.clone()).into_iter().collect();
    said.extend(read_by(traur, sources, entry, system));
    if said.is_empty() {
        system.unlisted += 1;
    }
    let said = said.into_iter();
    let findings = said.map(|message| found(Severity::Suspicious, message));
    system.findings.extend(findings);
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
fn run(
    sources: &Sources,
    owned: &BTreeSet<PathBuf>,
    entry: &Entry,
    command: &Command,
) -> Option<String> {
    let at = entry.path.display();
    command.paths.iter().enumerate().find_map(|(index, path)| {
        if TEMPORARY.iter().any(|dir| path.starts_with(dir)) {
            return Some(format!("{at} runs {path}, in a temporary directory"));
        }
        let real = fs::canonicalize(on_system(sources, path)).ok()?;
        let script = index > 0 && command.interpreted;
        if owned.contains(&real) || !(script || executable(&real)) {
            return None;
        }
        let odd = match entry.user {
            true => entry.restarts && compiled(&real),
            false => !administered(sources, &real),
        };
        let why = match entry.user {
            true => "a compiled program no package owns, and restarts it for ever",
            false => "which no package owns",
        };
        odd.then(|| format!("{at} runs {path}, {why}"))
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

fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn compiled(path: &Path) -> bool {
    // Opening a fifo would block.
    if !path.is_file() {
        return false;
    }
    let mut head = [0; 4];
    let read = fs::File::open(path).and_then(|mut file| file.read_exact(&mut head));
    read.is_ok() && head == *b"\x7fELF"
}

#[cfg(test)]
#[path = "system_tests.rs"]
mod tests;
