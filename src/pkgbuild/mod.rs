//! What a recipe tells makepkg to download, read from the PKGBUILD as text:
//! bash parses it and prints it back without running anything, and a closed
//! grammar reads that. `.SRCINFO` gives the same facts as the AUR shows them,
//! but makepkg never reads it.

mod bracket;
mod commands;
mod expand;
mod lexer;
mod param;
mod vars;
mod walk;
mod words;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::private_dir::PrivateDir;
use crate::runner::{Call, Runner};
use crate::srcinfo;
use vars::Vars;
use walk::Walker;

/// The checksum arrays of makepkg, by the name before `sums`.
pub const ALGORITHMS: [&str; 8] = [
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "b2", "ck",
];

const TIMEOUT: Duration = Duration::from_secs(10);
/// Parsing only. `--norc` also keeps bash from reading `~/.bashrc` when it
/// believes a remote shell started it.
const PRETTY_PRINT: [&str; 5] = ["--norc", "--noprofile", "--pretty-print", "-O", "extglob"];
/// Each makes bash run or change something before it parses.
const STARTUP_VARIABLES: [&str; 5] = [
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "POSIXLY_CORRECT",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The entry of `source`, such as `name::https://host/file`.
    pub entry: String,
    /// Algorithm and value of each checksum array that covers it.
    pub sums: Vec<(&'static str, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declared {
    /// `pkgbase` and every `pkgname`.
    pub names: Vec<String>,
    pub url: Option<String>,
    /// Whether the package is for any architecture.
    pub any_arch: bool,
    /// Whether it compiles anything: there is a `build()`.
    pub builds: bool,
    pub keys: Vec<String>,
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The text does not tell what it would download.
    Unreadable(String),
    /// The reading itself did not work.
    Failed(String),
}

fn unreadable<T>(why: String) -> Result<T, Failure> {
    Err(Failure::Unreadable(why))
}

/// Reads `clone_dir/PKGBUILD` as makepkg would on `arch`.
///
/// ```no_run
/// use std::path::Path;
/// use sos_aur::runner::SystemRunner;
/// let runner = SystemRunner::from_env();
/// let declared = sos_aur::pkgbuild::read(Path::new("."), &runner, "x86_64");
/// ```
pub fn read(clone_dir: &Path, runner: &dyn Runner, arch: &str) -> Result<Declared, Failure> {
    let text = srcinfo::read_small(clone_dir, "PKGBUILD")
        .map_err(Failure::Unreadable)?
        .ok_or_else(|| Failure::Unreadable("there is no PKGBUILD".into()))?;
    let Some(canonical) = pretty_print(&text, runner)? else {
        return unreadable("bash cannot parse it".into());
    };
    let parses = |part: &str| Ok(pretty_print(part, runner)?.is_some());
    let mut walker = Walker::new(&canonical, Vars::for_architecture(arch), &parses);
    walker.top()?;
    let builds = walker.functions.iter().any(|name| name == "build");
    declared(&walker.vars, arch, builds)
}

/// The text as bash understands it, `None` when bash does not.
fn pretty_print(text: &str, runner: &dyn Runner) -> Result<Option<String>, Failure> {
    let failed = |error: std::io::Error| Failure::Failed(format!("cannot read with bash: {error}"));
    let dir = PrivateDir::create(&env::temp_dir()).map_err(failed)?;
    let path = dir.path().join("PKGBUILD");
    fs::write(&path, text).map_err(failed)?;
    let mut args: Vec<OsString> = PRETTY_PRINT.map(Into::into).to_vec();
    args.push(path.into());
    let mut call = Call::new("bash", args, TIMEOUT);
    call.env = STARTUP_VARIABLES.map(|name| (name.into(), None)).to_vec();
    let output = runner.run(&call).map_err(Failure::Failed)?;
    let silent = output.status == 0 && output.stderr.is_empty();
    Ok(silent
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten())
}

fn declared(vars: &Vars, arch: &str, builds: bool) -> Result<Declared, Failure> {
    let mut sources = Vec::new();
    for suffix in [String::new(), format!("_{arch}")] {
        sources.extend(sources_of(vars, &suffix)?);
    }
    let lenient = |name: &str| list(vars, name).unwrap_or_default();
    let mut names = lenient("pkgbase");
    names.extend(lenient("pkgname"));
    Ok(Declared {
        names,
        url: list(vars, "url")
            .map_err(Failure::Unreadable)?
            .into_iter()
            .next(),
        any_arch: lenient("arch") == ["any"],
        builds,
        keys: list(vars, "validpgpkeys").map_err(Failure::Unreadable)?,
        sources,
    })
}

fn list(vars: &Vars, name: &str) -> Result<Vec<String>, String> {
    let value = vars.get(name);
    value.map_or(Ok(Vec::new()), |value| value.elements().map(<[_]>::to_vec))
}

fn sources_of(vars: &Vars, suffix: &str) -> Result<Vec<Source>, Failure> {
    let entries = list(vars, &format!("source{suffix}")).map_err(Failure::Unreadable)?;
    let mut sources: Vec<Source> = entries
        .into_iter()
        .map(|entry| Source {
            entry,
            sums: Vec::new(),
        })
        .collect();
    for algorithm in ALGORITHMS {
        let name = format!("{algorithm}sums{suffix}");
        let sums = list(vars, &name).map_err(Failure::Unreadable)?;
        if !sums.is_empty() && sums.len() != sources.len() {
            let (found, wanted) = (sums.len(), sources.len());
            return unreadable(format!("{name} has {found} entries, expected {wanted}"));
        }
        for (source, sum) in sources.iter_mut().zip(sums) {
            source.sums.push((algorithm, sum));
        }
    }
    Ok(sources)
}

/// The same facts from `.SRCINFO`, which shows no functions.
pub fn from_srcinfo(text: &str, arch: &str) -> Declared {
    let values = |key: &str| -> Vec<String> {
        let found = srcinfo::values(text).filter(|(name, _)| *name == key);
        found.map(|(_, value)| value.to_string()).collect()
    };
    let suffixes = [String::new(), format!("_{arch}")];
    let sources = suffixes
        .iter()
        .flat_map(|suffix| listed_sources(&values, suffix))
        .collect();
    let mut names = values("pkgbase");
    names.extend(values("pkgname"));
    Declared {
        names,
        url: values("url").into_iter().next(),
        any_arch: values("arch") == ["any"],
        builds: true,
        keys: values("validpgpkeys"),
        sources,
    }
}

fn listed_sources(values: &dyn Fn(&str) -> Vec<String>, suffix: &str) -> Vec<Source> {
    let sums = ALGORITHMS.map(|alg| (alg, values(&format!("{alg}sums{suffix}"))));
    let entries = values(&format!("source{suffix}")).into_iter().enumerate();
    let source = |(at, entry): (usize, String)| Source {
        entry,
        sums: sums
            .iter()
            .filter_map(|(alg, sums)| Some((*alg, sums.get(at)?.clone())))
            .collect(),
    };
    entries.map(source).collect()
}

#[cfg(test)]
mod hostile_tests;
#[cfg(test)]
mod tests;
