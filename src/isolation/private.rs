//! The package's private files: a HOME its calls share during one run, the
//! account files, and the parts of the user's setup a build reads.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::bwrap::{Bind, CCACHE, CONFIG, HOME, KEYS, RUSTUP};
use crate::runner::{Call, Runner};

const SYSTEM_CONFIG: &str = "/etc/makepkg.conf";
const GPG_TIMEOUT: Duration = Duration::from_secs(60);
const PACMAN_CONF: &str = "/usr/bin/pacman-conf";
const PACMAN_TIMEOUT: Duration = Duration::from_secs(30);
/// The file in `KEYS` the sandbox imports before makepkg runs.
pub const KEY_FILE: &str = "pgp.gpg";

/// Who builds, and the variables of the caller.
pub struct User<'a> {
    pub uid: u32,
    pub gid: u32,
    pub home: &'a Path,
    pub variable: &'a dyn Fn(&str) -> Option<OsString>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Private {
    pub read_only: Vec<Bind>,
    pub writable: Vec<Bind>,
    pub environment: Vec<(OsString, OsString)>,
    /// Mounts under the user's directories, for the nesting check.
    pub fixed: Vec<PathBuf>,
    /// What stands where the clone's `.git` is.
    pub blank_git: PathBuf,
}

impl User<'_> {
    fn directory(&self, name: &str) -> Option<PathBuf> {
        (self.variable)(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    }
}

/// `dir` is the package's directory in the run's scratch space.
pub fn prepare(dir: &Path, user: &User<'_>) -> io::Result<Private> {
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let mut private = Private {
        blank_git: blank_repository(dir)?,
        ..Private::default()
    };
    private.writable.push(Bind::new(home, HOME));
    accounts(dir, user, &mut private)?;
    rustup(dir, user, &mut private)?;
    Ok(private)
}

/// A repository with no commit. Go, for one, stamps a version from the git
/// directory above the sources, and stops on one git cannot read.
fn blank_repository(dir: &Path) -> io::Result<PathBuf> {
    let git = dir.join("blank-git");
    for name in ["objects", "refs"] {
        fs::create_dir_all(git.join(name))?;
    }
    fs::write(git.join("HEAD"), "ref: refs/heads/sos-aur-blank\n")?;
    Ok(git)
}

/// Only the builder, so the host's accounts and hosts file stay out.
fn accounts(dir: &Path, user: &User<'_>, private: &mut Private) -> io::Result<()> {
    let (uid, gid) = (user.uid, user.gid);
    let passwd = format!(
        "root:x:0:0::/root:/usr/bin/nologin\n\
         builder:x:{uid}:{gid}::{HOME}:/usr/bin/bash\n\
         nobody:x:65534:65534::/:/usr/bin/nologin\n"
    );
    let group = format!("root:x:0:\nbuilder:x:{gid}:\nnobody:x:65534:\n");
    let hosts = "127.0.0.1 localhost sos-aur\n::1 localhost sos-aur\n".to_string();
    for (name, text) in [("passwd", passwd), ("group", group), ("hosts", hosts)] {
        let file = dir.join(name);
        fs::write(&file, text)?;
        private
            .read_only
            .push(Bind::new(file, format!("/etc/{name}")));
    }
    Ok(())
}

/// pacman's configuration as pacman reads it, in one file: the host's may
/// include any other file. makepkg asks pacman about dependencies, so the
/// database is there too, wherever it is. The user to download as is left out:
/// nothing downloads inside, and pacman stops on a name it cannot look up.
pub fn pacman(dir: &Path, runner: &dyn Runner, private: &mut Private) -> Result<(), String> {
    let none: [&str; 0] = [];
    let output = runner.run(&Call::new(PACMAN_CONF, none, PACMAN_TIMEOUT))?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("pacman-conf: {}", why.trim()));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let value = |line: &str, key: &str| {
        let (name, value) = line.split_once(" = ")?;
        (name == key).then(|| PathBuf::from(value))
    };
    let database = text.lines().find_map(|line| value(line, "DBPath"));
    let database = database.ok_or("pacman-conf names no DBPath, expected one")?;
    let kept = text
        .lines()
        .filter(|line| value(line, "DownloadUser").is_none());
    let kept: String = kept.map(|line| format!("{line}\n")).collect();
    let file = dir.join("pacman.conf");
    fs::write(&file, kept).map_err(|error| error.to_string())?;
    private.read_only.push(Bind::new(file, "/etc/pacman.conf"));
    private.read_only.push(Bind::same(&database));
    Ok(())
}

/// rustup's toolchains, without the rest: settings.toml also records the
/// directories the user works in. rustup creates directories in its home, even
/// with every toolchain there, so it gets a writable one of its own.
fn rustup(dir: &Path, user: &User<'_>, private: &mut Private) -> io::Result<()> {
    let root = user
        .directory("RUSTUP_HOME")
        .unwrap_or_else(|| user.home.join(".rustup"));
    let toolchains = root.join("toolchains");
    if !toolchains.is_dir() {
        return Ok(());
    }
    let own = dir.join("rustup");
    fs::create_dir_all(&own)?;
    private.writable.push(Bind::new(own, RUSTUP));
    let inside = Path::new(RUSTUP);
    private
        .read_only
        .push(Bind::new(toolchains, inside.join("toolchains")));
    let settings = root.join("settings.toml");
    if settings.is_file() {
        let copy = dir.join("rustup-settings.toml");
        fs::write(&copy, top_level(&fs::read_to_string(&settings)?))?;
        private
            .read_only
            .push(Bind::new(copy, inside.join("settings.toml")));
    }
    private
        .environment
        .push(("RUSTUP_HOME".into(), RUSTUP.into()));
    private.fixed.push(root);
    Ok(())
}

/// The keys of a TOML file before its first section.
fn top_level(toml: &str) -> String {
    toml.lines()
        .take_while(|line| !line.trim_start().starts_with('['))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// The configuration makepkg will read inside, where HOME is private. `custom`
/// replaces the system one, as `--config` does.
pub fn makepkg_config(custom: Option<&Path>, user: &User<'_>, private: &mut Private) {
    if let Some(custom) = custom.filter(|path| *path != Path::new(SYSTEM_CONFIG)) {
        return same_place(custom, private);
    }
    let config = user
        .directory("XDG_CONFIG_HOME")
        .unwrap_or_else(|| user.home.join(".config"))
        .join("pacman/makepkg.conf");
    let found = [config, user.home.join(".makepkg.conf")]
        .into_iter()
        .find(|path| path.is_file());
    if let Some(found) = found {
        let target = Path::new(CONFIG).join("pacman/makepkg.conf");
        private.read_only.push(Bind::new(found, target));
    }
}

/// A relative one lies in the clone, which is there already.
fn same_place(config: &Path, private: &mut Private) {
    let mut drop_ins = config.as_os_str().to_os_string();
    drop_ins.push(".d");
    for path in [config, Path::new(&drop_ins)] {
        if path.is_absolute() && path.exists() {
            private.read_only.push(Bind::same(path));
            private.fixed.push(path.to_path_buf());
        }
    }
}

/// A shared compiler cache would let one recipe plant object code for another.
pub fn ccache(base: &str, user: &User<'_>, private: &mut Private) -> io::Result<()> {
    let cache = user
        .directory("XDG_CACHE_HOME")
        .unwrap_or_else(|| user.home.join(".cache"));
    let older = user.home.join(".ccache");
    let root = user.directory("CCACHE_DIR").unwrap_or_else(|| {
        if older.is_dir() {
            older
        } else {
            cache.join("ccache")
        }
    });
    let part = root.join("sos-aur").join(base);
    fs::create_dir_all(&part)?;
    private.writable.push(Bind::new(part, CCACHE));
    private
        .environment
        .push(("CCACHE_DIR".into(), CCACHE.into()));
    Ok(())
}

/// Gives the sandbox the public keys the recipe names, and no others: the whole
/// keyring would show who the user knows, and no private key is ever read.
pub fn keys(
    dir: &Path,
    named: &[String],
    runner: &dyn Runner,
    private: &mut Private,
) -> Result<(), String> {
    let named: Vec<&str> = named
        .iter()
        .map(String::as_str)
        .filter(|k| is_key(k))
        .collect();
    if named.is_empty() {
        return Ok(());
    }
    let options = ["--batch", "--no-tty", "--no-auto-check-trustdb", "--export"];
    let words = options.into_iter().chain(named);
    let output = runner.run(&Call::new("gpg", words, GPG_TIMEOUT))?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("gpg --export: {}", why.trim()));
    }
    if output.stdout.is_empty() {
        return Ok(());
    }
    let file = dir.join(KEY_FILE);
    fs::write(&file, output.stdout).map_err(|error| error.to_string())?;
    let target = Path::new(KEYS).join(KEY_FILE);
    private.read_only.push(Bind::new(file, target));
    Ok(())
}

/// A key id or fingerprint, never an option.
fn is_key(word: &str) -> bool {
    (16..=64).contains(&word.len()) && word.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
#[path = "private_tests.rs"]
mod tests;
