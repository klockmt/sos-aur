//! `sos-aur check <package>`: the recipe checks on a fresh clone of the AUR
//! recipe. makepkg never runs; the only thing written is the record of a block,
//! so that `allow` can act on it.

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::approval::Memory;
use crate::aur_urls::{Transport, join, transport};
use crate::builtin::Outside;
use crate::checks::{Checks, Recipe};
use crate::digest::{Digests, recipe_digests};
use crate::git;
use crate::judge::describe;
use crate::package_name;
use crate::private_dir::PrivateDir;
use crate::sanitize::printable;
use crate::verdict::{Report, Verdict};

const CLONE_TIMEOUT: Duration = Duration::from_secs(120);
/// `--` last: what follows is never an option.
const CLONE: [&str; 5] = [
    "clone",
    "--quiet",
    "--no-recurse-submodules",
    "--template=",
    "--",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub verdict: Verdict,
    /// What to show the user.
    pub lines: Vec<String>,
}

pub fn check(
    name: &str,
    git_url: &str,
    outside: &Outside,
    checks: &Checks,
) -> Result<Checked, String> {
    if !package_name::is_valid(name) {
        return Err(format!("{name:?} is not a package name"));
    }
    let base = resolve_base(name, outside)?;
    examine(&base, git_url, outside, checks)
}

fn examine(
    base: &str,
    git_url: &str,
    outside: &Outside,
    checks: &Checks,
) -> Result<Checked, String> {
    let (_dir, clone_dir) = fetch_recipe(base, git_url, outside)?;
    let digests = recipe_digests(&clone_dir, outside.runner.as_ref());
    let report = checks.recipe_report(&Recipe {
        clone_dir: &clone_dir,
        package_base: base,
    });
    Ok(conclude(base, &report, digests, outside))
}

/// A fresh clone of the recipe, which is gone once the directory is dropped.
pub(crate) fn fetch_recipe(
    base: &str,
    git_url: &str,
    outside: &Outside,
) -> Result<(PrivateDir, PathBuf), String> {
    let dir = PrivateDir::create(&env::temp_dir())
        .map_err(|error| format!("no temporary directory: {error}"))?;
    let clone_dir = dir.path().join(base);
    clone(outside, git_url, base, &clone_dir)?;
    Ok((dir, clone_dir))
}

/// A split package is cloned under its base, which the RPC knows.
fn resolve_base(name: &str, outside: &Outside) -> Result<String, String> {
    let found = outside.rpc.info(&[name])?;
    let base = found.into_iter().find(|package| package.name == name);
    let base = base
        .ok_or_else(|| format!("{name} is not a package in the AUR"))?
        .base;
    if !package_name::is_valid(&base) {
        return Err(format!("the AUR names a base {base:?} for {name}"));
    }
    Ok(base)
}

fn clone(outside: &Outside, git_url: &str, base: &str, into: &Path) -> Result<(), String> {
    let plain_http = transport(git_url)? == Transport::Loopback;
    let url = join(git_url, &format!("{base}.git"));
    let mut args: Vec<OsString> = CLONE.map(Into::into).to_vec();
    args.extend([url.clone().into(), into.as_os_str().to_owned()]);
    let call = git::call(args, plain_http, CLONE_TIMEOUT);
    let output = outside.runner.run(&call)?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("cannot clone {url}: {}", why.trim()));
    }
    if !into.join("PKGBUILD").exists() {
        return Err(format!("{url} has no PKGBUILD"));
    }
    Ok(())
}

fn conclude(
    base: &str,
    report: &Report,
    digests: Result<Digests, String>,
    outside: &Outside,
) -> Checked {
    let name = printable(base);
    let verdict = report.verdict();
    let mut lines: Vec<String> = report
        .notices
        .iter()
        .map(|notice| format!("sos-aur: {name}: note: {}", printable(&notice.message)))
        .collect();
    lines.push(finding_lines(&name, report));
    if verdict == Verdict::Dangerous {
        lines.push(record_block(base, report, digests, outside));
    }
    Checked { verdict, lines }
}

fn finding_lines(name: &str, report: &Report) -> String {
    match report.verdict() {
        Verdict::Clean => {
            format!("sos-aur: {name}: clean: nothing known was found, which is not proof of safety")
        }
        Verdict::Suspicious => describe(name, "suspicious", report),
        Verdict::Dangerous => describe(name, "dangerous", report),
    }
}

fn save_block(
    base: &str,
    digests: &Digests,
    report: &Report,
    outside: &Outside,
) -> Result<(), String> {
    let records = outside.records.as_ref();
    Memory {
        records,
        base,
        digests,
    }
    .blocked(report)
}

/// Returns what to tell the user about allowing it.
fn record_block(
    base: &str,
    report: &Report,
    digests: Result<Digests, String>,
    outside: &Outside,
) -> String {
    let saved = digests.and_then(|digests| save_block(base, &digests, report, outside));
    let name = printable(base);
    match saved {
        Ok(()) => format!(
            "After reviewing it, `sos-aur allow {name}` lets exactly these findings through \
             for this recipe."
        ),
        Err(why) => format!("This block cannot be allowed: {}", printable(&why)),
    }
}

#[cfg(test)]
#[path = "check_command_tests.rs"]
mod tests;
