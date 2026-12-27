//! The one list of compromised AUR packages that Arch staff published: the note
//! kept during the June 2026 attack, which traur reads too. It names packages
//! and no versions, so a name alone proves nothing: it counts when the package
//! was built or installed while the attack ran.
//! <https://lists.archlinux.org/archives/list/aur-general@lists.archlinux.org/message/FCH7TT6IOVT7D477JKSVJALBKADAARSW>

use std::collections::BTreeSet;
use std::time::Duration;

use crate::aur_urls::{Transport, transport};
use crate::package_name;
use crate::runner::{Call, Runner};

use super::foreign::Installed;

pub const URL: &str = "https://md.archlinux.org/s/SxbqukK6IA/download";
const TIMEOUT: Duration = Duration::from_secs(30);
/// The note holds 1937 lines. One much shorter is not the one it was.
const FEWEST: usize = 1000;
const FENCE: &str = "```";
/// The first and last day of the attack. The list was last changed on the 15th.
const FIRST_DAY: &str = "2026-06-09";
const LAST_DAY: &str = "2026-06-15";
/// The same, in seconds since the epoch, the last one not included.
const SINCE: u64 = 1_780_963_200;
const BEFORE: u64 = 1_781_568_000;

const CURL: [&str; 13] = [
    // First, or curl reads the user's .curlrc before it gets here.
    "-q",
    "--silent",
    "--show-error",
    "--fail",
    "--globoff",
    "--max-time",
    "20",
    "--connect-timeout",
    "10",
    "--max-filesize",
    "1048576",
    "--user-agent",
    "sos-aur",
];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct List {
    names: BTreeSet<String>,
    /// Lines that are not a package name.
    pub unread: usize,
}

/// What the list says of one installed package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    No,
    /// Named, and built or installed while the attack ran: what shows it.
    During(String),
    /// Named, with nothing that dates it to the attack.
    Named,
}

/// Fetched once per run; nothing about this machine is sent.
pub fn fetch(runner: &dyn Runner, url: &str) -> Result<List, String> {
    let protocol = match transport(url)? {
        Transport::Https => ["--proto", "=https", "--noproxy", ""],
        Transport::Loopback => ["--proto", "=http", "--noproxy", "*"],
    };
    let args = CURL.into_iter().chain(protocol).chain(["--url", url]);
    let output = runner.run(&Call::new("curl", args, TIMEOUT))?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{url}: {}", why.trim()));
    }
    let text = String::from_utf8(output.stdout).map_err(|_| format!("{url}: not text"))?;
    parse(&text).map_err(|why| format!("{url}: {why}"))
}

/// The note is one Markdown code block of names.
fn parse(text: &str) -> Result<List, String> {
    let mut lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.first() != Some(&FENCE) || lines.last() != Some(&FENCE) || lines.len() < 2 {
        return Err("expected one code block of package names".into());
    }
    lines.pop();
    let list = named(&lines[1..]);
    if list.names.len() < FEWEST {
        let found = list.names.len();
        return Err(format!(
            "{found} names, expected at least {FEWEST}: it was cut down"
        ));
    }
    Ok(list)
}

fn named(lines: &[&str]) -> List {
    let mut list = List::default();
    for line in lines {
        match package_name::is_valid(line) {
            true => drop(list.names.insert(line.to_ascii_lowercase())),
            false => list.unread += 1,
        }
    }
    list
}

impl List {
    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// `log` is pacman's, which keeps the installs an upgrade has since
    /// replaced.
    pub fn judge(&self, package: &Installed, log: &str) -> Listed {
        let names = [&package.name, &package.base];
        if !names
            .iter()
            .any(|n| self.names.contains(&n.to_ascii_lowercase()))
        {
            return Listed::No;
        }
        let dated = |when: Option<u64>| when.is_some_and(|at| (SINCE..BEFORE).contains(&at));
        if dated(package.installed) {
            return Listed::During("it was installed while the attack ran".into());
        }
        if dated(package.built) {
            return Listed::During("it was built while the attack ran".into());
        }
        match logged(log, &package.name) {
            Some(line) => Listed::During(format!("pacman's log: {line}")),
            None => Listed::Named,
        }
    }
}

/// Whether the last install is older than the attack, so none fell in it.
pub fn last_before_the_attack(package: &Installed) -> bool {
    package.installed.is_some_and(|at| at < SINCE)
}

/// The first line that shows `name` going in during the attack. Scripts cannot
/// write `[ALPM]` lines.
fn logged<'a>(log: &'a str, name: &str) -> Option<&'a str> {
    const WENT_IN: [&str; 4] = ["installed", "upgraded", "reinstalled", "downgraded"];
    log.lines().find(|line| {
        let day = line.get(1..11).unwrap_or_default();
        let rest = line.split_once("] ").map_or("", |(_, rest)| rest);
        let Some(action) = rest.strip_prefix("[ALPM] ") else {
            return false;
        };
        let mut words = action.split(' ');
        let went_in = WENT_IN.contains(&words.next().unwrap_or_default());
        went_in && words.next() == Some(name) && (FIRST_DAY..=LAST_DAY).contains(&day)
    })
}

#[cfg(test)]
#[path = "listed_tests.rs"]
mod tests;
