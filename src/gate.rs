//! Stands where paru expects makepkg. The recipe is decided before the first
//! real call, which already runs PKGBUILD code; archives are inspected once
//! they exist, including cached ones paru will not rebuild.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::after::attribute::Answer;
use crate::after::channel::Baseline;
use crate::after::snapshot::grants;
use crate::approval::{self, Memory};
use crate::checks::{Built, Checks, Recipe};
use crate::digest::recipe_digests;
use crate::judge::{Admitted, judge};
use crate::listing;
use crate::makepkg::Makepkg;
use crate::runner::Runner;
use crate::sanitize::printable;
use crate::session::{Decision, Session};
use crate::srcinfo;
use crate::store::Records;
use crate::terminal::Terminal;
use crate::verdict::{Report, Verdict};
use crate::vetted::Vetted;

const REJECTED: i32 = 1;

pub struct Gate<'a> {
    pub session: &'a Session,
    pub checks: &'a Checks,
    pub records: &'a dyn Records,
    pub runner: &'a dyn Runner,
    pub terminal: &'a mut dyn Terminal,
    pub makepkg: &'a mut dyn Makepkg,
    pub baseline: &'a dyn Baseline,
}

/// One clone directory.
struct Package<'a> {
    dir: &'a Path,
    base: &'a str,
}

impl Gate<'_> {
    /// Answers one makepkg call from paru and returns the exit status.
    /// Any internal error rejects the package.
    pub fn answer(&mut self, dir: &Path, args: &[OsString], stdout: &mut dyn Write) -> i32 {
        let Some(base) = dir.file_name().and_then(|name| name.to_str()) else {
            let shown = printable(&dir.display().to_string());
            self.terminal.tell(&format!(
                "sos-aur: {shown}: not a package directory, rejected"
            ));
            return REJECTED;
        };
        let package = Package { dir, base };
        self.handle(&package, args, stdout)
            .unwrap_or_else(|error| self.fail(&package, &error))
    }

    fn handle(
        &mut self,
        package: &Package<'_>,
        args: &[OsString],
        stdout: &mut dyn Write,
    ) -> io::Result<i32> {
        if !self.admit(package)? {
            return Ok(REJECTED);
        }
        if args.iter().any(|arg| arg == "--packagelist") {
            return self.list(package, args, stdout);
        }
        self.call(package, args)
    }

    /// The recipe decision, taken once per run.
    fn admit(&mut self, package: &Package<'_>) -> io::Result<bool> {
        if let Some(decision) = self.session.decision(package.dir)? {
            return Ok(decision == Decision::Approved);
        }
        self.take_digests(package)?;
        self.take_names(package)?;
        let report = self.checks.recipe_report(&Recipe {
            clone_dir: package.dir,
            package_base: package.base,
        });
        self.session.record_said(package.dir, &report.findings)?;
        if let Some(maintainer) = &report.maintainer {
            self.session.record_maintainer(package.dir, maintainer)?;
        }
        self.session.record_origins(package.dir, &report.origins)?;
        self.settle(package, report)
    }

    /// Before any recipe code runs, and before makepkg rewrites pkgver.
    fn take_digests(&mut self, package: &Package<'_>) -> io::Result<()> {
        match recipe_digests(package.dir, self.runner) {
            Ok(digests) => self.session.record_digests(package.dir, &digests),
            Err(why) => {
                let (name, why) = (printable(package.base), printable(&why));
                self.terminal.tell(&format!(
                    "sos-aur: {name}: cannot digest the recipe, so nothing is remembered: {why}"
                ));
                Ok(())
            }
        }
    }

    /// Also before any recipe code runs, which could rewrite `.SRCINFO`. One
    /// that cannot be read is already reported by the package name check.
    fn take_names(&mut self, package: &Package<'_>) -> io::Result<()> {
        let text = srcinfo::read(package.dir)
            .ok()
            .flatten()
            .unwrap_or_default();
        let names: Vec<String> = srcinfo::package_names(&text).map(String::from).collect();
        let keys: Vec<String> = srcinfo::valid_pgp_keys(&text).map(String::from).collect();
        self.session.record_keys(package.dir, &keys)?;
        self.session.record_names(package.dir, &names)
    }

    /// Judges what was not accepted before, and keeps what the outcome says to.
    fn settle(&mut self, package: &Package<'_>, report: Report) -> io::Result<bool> {
        let digests = self.session.digests(package.dir)?;
        let memory = digests.as_ref().map(|digests| Memory {
            records: self.records,
            base: package.base,
            digests,
        });
        let report = self.without_accepted(memory.as_ref(), report);
        let no_confirm = self.session.no_confirm();
        match judge(package.base, &report, no_confirm, self.terminal) {
            Ok(admitted) => self.accept(package, memory.as_ref(), admitted, &report),
            Err(reason) => self.reject(package, memory.as_ref(), &report, &reason),
        }
    }

    fn without_accepted(&mut self, memory: Option<&Memory<'_>>, report: Report) -> Report {
        let Some(memory) = memory else {
            return report;
        };
        let (report, accepted) = memory.uncovered(report);
        if accepted > 0 {
            let name = printable(memory.base);
            self.terminal.tell(&format!(
                "sos-aur: {name}: {accepted} finding(s) accepted before for this recipe"
            ));
        }
        report
    }

    fn accept(
        &mut self,
        package: &Package<'_>,
        memory: Option<&Memory<'_>>,
        admitted: Admitted,
        report: &Report,
    ) -> io::Result<bool> {
        if let Some(memory) = memory.filter(|_| admitted == Admitted::Confirmed) {
            self.keep_answer(package, memory, report)?;
        }
        self.session
            .record_decision(package.dir, Decision::Approved)?;
        Ok(true)
    }

    fn keep_answer(
        &mut self,
        package: &Package<'_>,
        memory: &Memory<'_>,
        report: &Report,
    ) -> io::Result<()> {
        match memory.answered(report) {
            // Told to the shim, so the report does not call it a change.
            Ok((before, after)) => {
                let answer = Answer {
                    from: grants(&before),
                    to: grants(&after),
                };
                self.session.record_answer(package.dir, answer)
            }
            Err(why) => {
                self.not_remembered(&why);
                Ok(())
            }
        }
    }

    fn reject(
        &mut self,
        package: &Package<'_>,
        memory: Option<&Memory<'_>>,
        report: &Report,
        reason: &str,
    ) -> io::Result<bool> {
        if let Some(memory) = memory.filter(|_| report.verdict() == Verdict::Dangerous) {
            self.keep_block(memory, report);
        }
        self.session
            .record_decision(package.dir, Decision::Rejected)?;
        self.session.record_skip(package.base, reason)?;
        let name = printable(package.base);
        self.terminal.tell(&format!("sos-aur: skipping {name}"));
        Ok(false)
    }

    fn keep_block(&mut self, memory: &Memory<'_>, report: &Report) {
        if let Err(why) = memory.blocked(report) {
            return self.not_remembered(&why);
        }
        let name = printable(memory.base);
        self.terminal.tell(&format!(
            "sos-aur: {name}: after reviewing it, `sos-aur allow {name}` lets exactly these \
             findings through for this recipe"
        ));
    }

    /// paru installs exactly what this prints, so it is checked before printing.
    fn list(
        &mut self,
        package: &Package<'_>,
        args: &[OsString],
        stdout: &mut dyn Write,
    ) -> io::Result<i32> {
        let (status, listed) = self.makepkg.capture(args)?;
        if status == 0 {
            let archives = listing::parse(&listed).map_err(io::Error::other)?;
            self.expect_in_package_dir(&archives)?;
            self.makepkg.claim(&archives)?;
            self.session.record_listing(package.dir, &listed)?;
            if !self.inspect(package, &existing(package.dir, &archives)?)? {
                return Ok(REJECTED);
            }
        }
        stdout.write_all(&listed)?;
        stdout.flush()?;
        Ok(status)
    }

    /// A recipe can set PKGDEST itself, and name any file for paru to install.
    fn expect_in_package_dir(&mut self, archives: &[PathBuf]) -> io::Result<()> {
        let dir = self.makepkg.package_dir()?;
        let outside = archives.iter().find(|path| path.parent() != Some(&*dir));
        match outside {
            Some(path) => fault(&format!(
                "archive list names {}, expected a file in {}",
                printable(&path.display().to_string()),
                dir.display()
            )),
            None => Ok(()),
        }
    }

    /// Any other call. After a listing it may have built the listed archives.
    fn call(&mut self, package: &Package<'_>, args: &[OsString]) -> io::Result<i32> {
        let listed = self.session.listing(package.dir)?;
        let builds = builds(args);
        if builds && listed.is_none() {
            return fault("build requested before any archive listing");
        }
        let status = self.makepkg.run(args)?;
        self.explain_failure(package, status);
        let Some(listed) = listed.filter(|_| status == 0) else {
            return Ok(status);
        };
        self.makepkg.publish(&listed)?;
        let archives = existing(package.dir, &listed)?;
        if builds && (archives.is_empty() || unbuilt(&listed, &archives)) {
            return fault("the build did not create every listed archive");
        }
        let admitted = self.inspect(package, &archives)?;
        Ok(if admitted { status } else { REJECTED })
    }

    /// A build can fail only because of what the isolation keeps from it. Not
    /// said for a signal, which is the user stopping it.
    fn explain_failure(&mut self, package: &Package<'_>, status: i32) {
        if status == 0 || status > 128 {
            return;
        }
        let name = printable(package.base);
        let proxy = self.makepkg.local_proxy().map(|variable| {
            format!(". {variable} points at this machine, which a build cannot reach")
        });
        self.terminal.tell(&format!(
            "sos-aur: {name}: makepkg ran isolated, without your files, session or variables; \
             if the build needs one of them, that is why it failed{}",
            proxy.unwrap_or_default()
        ));
    }

    /// What was said and seen of the recipe before the build.
    fn vetted(&self, dir: &Path) -> io::Result<Vetted> {
        let digests = self.session.digests(dir)?;
        Ok(Vetted {
            files: digests.map(|digests| digests.files).unwrap_or_default(),
            said: self.session.said(dir)?,
        })
    }

    fn inspect(&mut self, package: &Package<'_>, archives: &[PathBuf]) -> io::Result<bool> {
        if archives.is_empty() {
            return Ok(true);
        }
        let declared = self.session.names(package.dir)?;
        let vetted = self.vetted(package.dir)?;
        let report = self.checks.archive_report(&Built {
            package_base: package.base,
            declared: &declared,
            archives,
            vetted: &vetted,
        });
        let admitted = self.settle(package, report)?;
        if admitted {
            self.remember_admission(package)?;
            self.before_install(package)?;
        }
        Ok(admitted)
    }

    /// paru installs after this, so what the system looks like is noted now. It
    /// only reports, so a failure lets the package on.
    fn before_install(&mut self, package: &Package<'_>) -> io::Result<()> {
        self.session.record_install_point(package.dir)?;
        if let Err(error) = self.baseline.before_install() {
            let why = printable(&error.to_string());
            self.terminal.tell(&format!(
                "sos-aur: cannot note the system before the install: {why}"
            ));
        }
        Ok(())
    }

    /// paru installs after this, so the package counts as approved.
    fn remember_admission(&mut self, package: &Package<'_>) -> io::Result<()> {
        let maintainer = self.session.maintainer(package.dir)?;
        let origins = self.session.origins(package.dir)?;
        if let Err(why) = approval::admitted(self.records, package.base, maintainer, origins) {
            self.not_remembered(&why);
        }
        Ok(())
    }

    /// Only costs a repeated question, so the package still goes on.
    fn not_remembered(&mut self, why: &str) {
        let why = printable(why);
        self.terminal
            .tell(&format!("sos-aur: could not remember this: {why}"));
    }

    fn fail(&mut self, package: &Package<'_>, error: &io::Error) -> i32 {
        let reason = match error.kind() {
            io::ErrorKind::Unsupported => error.to_string(),
            _ => format!("could not be checked: {error}"),
        };
        let name = printable(package.base);
        let shown = printable(&reason);
        self.terminal
            .tell(&format!("sos-aur: skipping {name}: {shown}"));
        // Already rejecting; a failed record only loses the summary line.
        let _ = self.session.record_skip(package.base, &reason);
        REJECTED
    }
}

/// paru would install a listed file that only appears after this check.
fn unbuilt(listed: &[PathBuf], archives: &[PathBuf]) -> bool {
    listed
        .iter()
        .any(|path| !listing::is_debug(path) && !archives.contains(path))
}

fn fault<T>(message: &str) -> io::Result<T> {
    Err(io::Error::other(message))
}

/// Whether the call compiles and packages, as opposed to preparing sources.
fn builds(args: &[OsString]) -> bool {
    !args.iter().any(|arg| {
        let arg = arg.to_string_lossy();
        let prepares = ["--verifysource", "--nobuild", "--printsrcinfo"].contains(&&*arg);
        prepares || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('o'))
    })
}

/// The listed archives that exist; makepkg also lists ones it may never
/// create, such as `-debug`. pacman follows links and reads a `.sig` beside an
/// archive, so both must be plain files with no other name a build could write.
fn existing(clone: &Path, listed: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for path in listed {
        let mut signature = path.clone().into_os_string();
        signature.push(".sig");
        plain(clone, Path::new(&signature))?;
        if plain(clone, path)? {
            found.push(path.clone());
        }
    }
    Ok(found)
}

/// Whether there is a plain file. Anything else in the clone is the recipe's
/// doing and is removed, or paru would take it for a cached archive.
fn plain(clone: &Path, path: &Path) -> io::Result<bool> {
    let found = match fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if found.is_file() && found.nlink() == 1 {
        return Ok(true);
    }
    if path.starts_with(clone) && !found.is_dir() {
        fs::remove_file(path)?;
    }
    fault(&format!(
        "{} is a link or not a file, expected a built archive",
        printable(&path.display().to_string())
    ))
}

#[cfg(test)]
#[path = "gate_tests.rs"]
mod tests;
