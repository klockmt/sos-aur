//! What one paru run remembers between the separate gate processes. Anything
//! missing or malformed is an error, which the gate turns into a rejection.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::after::attribute::States;
use crate::aur_urls::AurUrls;
use crate::digest::Digests;
use crate::listing;
use crate::record;
use crate::sanitize::printable;
use crate::verdict::Finding;

/// Environment variable naming the session directory.
pub const VARIABLE: &str = "SOSAUR_SESSION";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approved,
    Rejected,
}

/// A package left out of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skip {
    pub package_base: String,
    pub reason: String,
}

#[derive(Debug)]
pub struct Session {
    root: PathBuf,
    no_confirm: bool,
}

impl Session {
    /// Prepares an empty private directory as the state of a new run.
    pub fn start(root: &Path, no_confirm: bool) -> io::Result<Self> {
        fs::create_dir(root.join("decisions"))?;
        fs::create_dir(root.join("listings"))?;
        fs::create_dir(root.join("maintainers"))?;
        fs::create_dir(root.join("origins"))?;
        fs::create_dir(root.join("digests"))?;
        fs::create_dir(root.join("names"))?;
        fs::create_dir(root.join("keys"))?;
        fs::create_dir(root.join("said"))?;
        fs::create_dir(root.join("installs"))?;
        fs::create_dir(root.join("answers"))?;
        let answer = if no_confirm { "yes" } else { "no" };
        fs::write(root.join("noconfirm"), answer)?;
        Ok(Self {
            root: root.to_path_buf(),
            no_confirm,
        })
    }

    /// Opens the state the shim prepared, refusing one somebody else could write.
    pub fn open(root: &Path) -> io::Result<Self> {
        check_private(root)?;
        let no_confirm = match fs::read_to_string(root.join("noconfirm"))?.as_str() {
            "yes" => true,
            "no" => false,
            other => {
                return Err(invalid(format!(
                    "noconfirm is {other:?}, expected yes or no"
                )));
            }
        };
        Ok(Self {
            root: root.to_path_buf(),
            no_confirm,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn no_confirm(&self) -> bool {
        self.no_confirm
    }

    /// The AUR paru was told to use.
    pub fn record_aur(&self, urls: &AurUrls) -> io::Result<()> {
        fs::write(self.root.join("aur"), format!("{}\n{}", urls.git, urls.rpc))
    }

    pub fn aur(&self) -> io::Result<AurUrls> {
        let stored = fs::read_to_string(self.root.join("aur"))?;
        let (git, rpc) = stored
            .split_once('\n')
            .ok_or_else(|| invalid(format!("aur is {stored:?}, expected two lines")))?;
        Ok(AurUrls {
            git: git.into(),
            rpc: rpc.into(),
        })
    }

    /// The recipe as it was before the first makepkg call.
    pub fn record_digests(&self, clone_dir: &Path, digests: &Digests) -> io::Result<()> {
        // JSON, as a file name may hold a line break.
        let files = serde_json::to_string(&digests.files)?;
        let lines = format!("{}\n{}\n{files}", digests.exact, digests.answer);
        fs::write(self.record("digests", clone_dir)?, lines)
    }

    pub fn digests(&self, clone_dir: &Path) -> io::Result<Option<Digests>> {
        let text = self.text("digests", clone_dir)?;
        let mut lines = text.as_deref().unwrap_or_default().lines();
        let Some((exact, answer)) = lines.next().zip(lines.next()) else {
            return Ok(None);
        };
        let files = serde_json::from_str(lines.next().unwrap_or("[]"))?;
        Ok(Some(Digests {
            exact: exact.into(),
            answer: answer.into(),
            files,
        }))
    }

    /// What the recipe stage found.
    pub fn record_said(&self, clone_dir: &Path, said: &[Finding]) -> io::Result<()> {
        let json = record::findings_to_json(said);
        fs::write(self.record("said", clone_dir)?, json)
    }

    pub fn said(&self, clone_dir: &Path) -> io::Result<Vec<Finding>> {
        let stored = read_optional(&self.record("said", clone_dir)?)?;
        let parsed = stored.map(|json| record::findings_from_json(&json).map_err(invalid));
        Ok(parsed.transpose()?.unwrap_or_default())
    }

    /// The package names `.SRCINFO` declared before any recipe code ran.
    pub fn record_names(&self, clone_dir: &Path, names: &[String]) -> io::Result<()> {
        fs::write(self.record("names", clone_dir)?, names.join("\n"))
    }

    pub fn names(&self, clone_dir: &Path) -> io::Result<Vec<String>> {
        let stored = self.text("names", clone_dir)?.unwrap_or_default();
        Ok(stored.lines().map(String::from).collect())
    }

    /// `validpgpkeys` from `.SRCINFO`, before any recipe code ran.
    pub fn record_keys(&self, clone_dir: &Path, keys: &[String]) -> io::Result<()> {
        fs::write(self.record("keys", clone_dir)?, keys.join("\n"))
    }

    pub fn keys(&self, clone_dir: &Path) -> io::Result<Vec<String>> {
        let stored = self.text("keys", clone_dir)?.unwrap_or_default();
        Ok(stored.lines().map(String::from).collect())
    }

    /// Where the run keeps each package's private build files.
    pub fn record_scratch(&self, scratch: &Path) -> io::Result<()> {
        fs::write(self.root.join("scratch"), scratch.as_os_str().as_bytes())
    }

    pub fn scratch(&self) -> io::Result<PathBuf> {
        let stored = fs::read(self.root.join("scratch"))?;
        let path = PathBuf::from(OsStr::from_bytes(&stored));
        if path.is_absolute() {
            return Ok(path);
        }
        Err(invalid(format!(
            "scratch is {path:?}, expected an absolute directory"
        )))
    }

    fn text(&self, kind: &str, clone_dir: &Path) -> io::Result<Option<String>> {
        let stored = read_optional(&self.record(kind, clone_dir)?)?;
        let text = |bytes| String::from_utf8(bytes).map_err(|error| invalid(error.to_string()));
        stored.map(text).transpose()
    }

    /// The maintainer to remember if the package gets admitted for good.
    pub fn record_maintainer(&self, clone_dir: &Path, name: &str) -> io::Result<()> {
        fs::write(self.record("maintainers", clone_dir)?, name)
    }

    pub fn maintainer(&self, clone_dir: &Path) -> io::Result<Option<String>> {
        self.text("maintainers", clone_dir)
    }

    /// Where the programs come from, to remember with the maintainer.
    pub fn record_origins(&self, clone_dir: &Path, origins: &[String]) -> io::Result<()> {
        fs::write(self.record("origins", clone_dir)?, origins.join("\n"))
    }

    pub fn origins(&self, clone_dir: &Path) -> io::Result<Vec<String>> {
        let stored = self.text("origins", clone_dir)?.unwrap_or_default();
        Ok(stored.lines().map(String::from).collect())
    }

    pub fn decision(&self, clone_dir: &Path) -> io::Result<Option<Decision>> {
        let Some(stored) = read_optional(&self.record("decisions", clone_dir)?)? else {
            return Ok(None);
        };
        let mut lines = stored.splitn(2, |byte| *byte == b'\n');
        let word = lines.next().unwrap_or_default();
        if lines.next() != Some(clone_dir.as_os_str().as_bytes()) {
            return Err(invalid(format!(
                "decision is not for {}",
                clone_dir.display()
            )));
        }
        match word {
            b"approved" => Ok(Some(Decision::Approved)),
            b"rejected" => Ok(Some(Decision::Rejected)),
            _ => Err(invalid("decision is neither approved nor rejected".into())),
        }
    }

    pub fn record_decision(&self, clone_dir: &Path, decision: Decision) -> io::Result<()> {
        let word: &[u8] = match decision {
            Decision::Approved => b"approved\n",
            Decision::Rejected => b"rejected\n",
        };
        let content = [word, clone_dir.as_os_str().as_bytes()].concat();
        fs::write(self.record("decisions", clone_dir)?, content)
    }

    /// The archives paru was told it will install for this recipe.
    pub fn listing(&self, clone_dir: &Path) -> io::Result<Option<Vec<PathBuf>>> {
        let stored = read_optional(&self.record("listings", clone_dir)?)?;
        stored
            .map(|bytes| listing::parse(&bytes).map_err(invalid))
            .transpose()
    }

    pub fn record_listing(&self, clone_dir: &Path, listed: &[u8]) -> io::Result<()> {
        fs::write(self.record("listings", clone_dir)?, listed)
    }

    /// The gate stored a yes in this package's record, which changed what it
    /// lets through from `from` to `to`.
    pub fn record_answer(&self, clone_dir: &Path, from: [u8; 32], to: [u8; 32]) -> io::Result<()> {
        let path = self.record("answers", clone_dir)?;
        let mut states = read_optional(&path)?.unwrap_or_default();
        // A chain only as long as nobody else wrote in between.
        if !states.ends_with(&from) {
            states = from.to_vec();
        }
        states.extend(to);
        fs::write(path, states)
    }

    pub fn answers(&self) -> io::Result<BTreeMap<String, States>> {
        let read = |base: String| {
            let stored = fs::read(self.root.join("answers").join(&base))?;
            let (states, rest) = stored.as_chunks::<32>();
            if !rest.is_empty() {
                return Err(invalid(format!(
                    "answers of {base}: expected 32-byte hashes"
                )));
            }
            Ok((base, states.to_vec()))
        };
        self.entries("answers")?.into_iter().map(read).collect()
    }

    /// paru may install this package from here on.
    pub fn record_install_point(&self, clone_dir: &Path) -> io::Result<()> {
        fs::write(self.record("installs", clone_dir)?, "")
    }

    /// The names of the packages paru may have installed, from their archive
    /// names; `None` when the gate let none get that far.
    pub fn installing(&self) -> io::Result<Option<BTreeSet<String>>> {
        let bases = self.entries("installs")?;
        let mut names = BTreeSet::new();
        for base in &bases {
            let listed = self.listing(Path::new(base))?.unwrap_or_default();
            names.extend(listed.iter().filter_map(|path| package_name_of(path)));
        }
        Ok((!bases.is_empty()).then_some(names))
    }

    /// The package bases the gate decided on.
    pub fn decided(&self) -> io::Result<BTreeSet<String>> {
        self.entries("decisions")
    }

    fn entries(&self, kind: &str) -> io::Result<BTreeSet<String>> {
        fs::read_dir(self.root.join(kind))?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect()
    }

    pub fn record_skip(&self, package_base: &str, reason: &str) -> io::Result<()> {
        let line = format!("{}\t{}\n", printable(package_base), printable(reason));
        let path = self.root.join("skipped");
        let mut file = OpenOptions::new().append(true).create(true).open(path)?;
        file.write_all(line.as_bytes())
    }

    pub fn skips(&self) -> io::Result<Vec<Skip>> {
        let stored = read_optional(&self.root.join("skipped"))?.unwrap_or_default();
        let text = String::from_utf8_lossy(&stored).into_owned();
        Ok(text.lines().filter_map(parse_skip).collect())
    }

    fn record(&self, kind: &str, clone_dir: &Path) -> io::Result<PathBuf> {
        let name = clone_dir
            .file_name()
            .ok_or_else(|| invalid(format!("{} has no directory name", clone_dir.display())))?;
        Ok(self.root.join(kind).join(name))
    }
}

/// `name` of `name-version-release-arch.pkg.tar.zst`.
fn package_name_of(archive: &Path) -> Option<String> {
    let file = archive.file_name()?.to_str()?;
    let stem = &file[..file.find(".pkg.tar").or_else(|| file.find(".tar"))?];
    stem.rsplitn(4, '-').nth(3).map(String::from)
}

fn parse_skip(line: &str) -> Option<Skip> {
    let (package_base, reason) = line.split_once('\t')?;
    Some(Skip {
        package_base: package_base.into(),
        reason: reason.into(),
    })
}

fn check_private(root: &Path) -> io::Result<()> {
    let found = fs::symlink_metadata(root)?;
    let own_uid = fs::metadata("/proc/self")?.uid();
    let mode = found.mode() & 0o777;
    if found.is_dir() && found.uid() == own_uid && mode == 0o700 {
        return Ok(());
    }
    Err(invalid(format!(
        "{} has mode {mode:o} and owner {}, expected a directory with mode 700 owned by {own_uid}",
        root.display(),
        found.uid()
    )))
}

fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
