//! The paru.conf settings we care about (those that would get a build past the
//! gate, and the AUR in use), found the way paru finds them: PARU_CONF alone, or /etc then the user file, with
//! Include followed. Anything that cannot be followed is an error.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::aur_urls::AurSettings;

const MAX_INCLUDE_DEPTH: usize = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParuConf {
    pub chroot: bool,
    /// `Makepkg` from `[bin]`.
    pub makepkg: Option<String>,
    /// `AurUrl` and `AurRpcUrl`.
    pub aur: AurSettings,
}

/// Where paru looks, taken from the process environment.
pub struct Sources<'a> {
    pub system: &'a Path,
    pub variable: &'a dyn Fn(&str) -> Option<String>,
}

struct Reader<'a> {
    sources: &'a Sources<'a>,
    conf: ParuConf,
    section: String,
    /// The system file once read, and the section it ended in.
    system_read: Option<(PathBuf, String)>,
}

pub fn load(sources: &Sources<'_>) -> Result<ParuConf, String> {
    let mut reader = Reader {
        sources,
        conf: ParuConf::default(),
        section: String::new(),
        system_read: None,
    };
    match (sources.variable)("PARU_CONF") {
        Some(path) => reader.file(Path::new(&path), 0)?,
        None => reader.default_files()?,
    }
    Ok(reader.conf)
}

impl Reader<'_> {
    fn default_files(&mut self) -> Result<(), String> {
        let system = self.sources.system;
        if system
            .try_exists()
            .map_err(|error| broken(system, &error))?
        {
            self.file(system, 0)?;
            let canonical = system
                .canonicalize()
                .map_err(|error| broken(system, &error))?;
            self.system_read = Some((canonical, self.section.clone()));
        }
        let user = self.user_file()?;
        if user.exists() && !self.is_system(&user) {
            self.section.clear();
            self.file(&user, 0)?;
        }
        Ok(())
    }

    fn user_file(&self) -> Result<PathBuf, String> {
        let variable = self.sources.variable;
        let xdg = variable("XDG_CONFIG_HOME").map(PathBuf::from);
        let base = match xdg.filter(|path| path.is_absolute()) {
            Some(path) => path,
            None => PathBuf::from(variable("HOME").ok_or("HOME is not set, expected a directory")?)
                .join(".config"),
        };
        Ok(base.join("paru/paru.conf"))
    }

    fn file(&mut self, path: &Path, depth: usize) -> Result<(), String> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(format!(
                "{}: more than {MAX_INCLUDE_DEPTH} nested includes",
                path.display()
            ));
        }
        let text = fs::read_to_string(path).map_err(|error| broken(path, &error))?;
        text.lines().try_for_each(|line| self.line(line, depth))
    }

    fn line(&mut self, line: &str, depth: usize) -> Result<(), String> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            self.section = name.to_string();
            return Ok(());
        }
        let (key, value) = match line.split_once('=') {
            Some((key, value)) => (key.trim_end(), Some(value.trim_start())),
            None => (line, None),
        };
        self.directive(key, value, depth)
    }

    fn directive(&mut self, key: &str, value: Option<&str>, depth: usize) -> Result<(), String> {
        match (self.section.as_str(), key, value) {
            (_, "Include", Some(value)) => self.include(value, depth)?,
            ("options", "Chroot", _) => self.conf.chroot = true,
            ("options", "NoChroot", _) => self.conf.chroot = false,
            ("options", "AurUrl", Some(value)) => self.conf.aur.git = Some(value.into()),
            ("options", "AurRpcUrl", Some(value)) => self.conf.aur.rpc = Some(value.into()),
            ("bin", "Makepkg", Some(value)) => {
                self.conf.makepkg = Some(expand(value, self.sources.variable)?);
            }
            _ => (),
        }
        Ok(())
    }

    fn include(&mut self, value: &str, depth: usize) -> Result<(), String> {
        let path = PathBuf::from(expand(value, self.sources.variable)?);
        if let Some((_, section)) = self.system_read.as_ref().filter(|_| self.is_system(&path)) {
            self.section = section.clone();
            return Ok(());
        }
        self.file(&path, depth + 1)
    }

    fn is_system(&self, path: &Path) -> bool {
        self.system_read
            .as_ref()
            .is_some_and(|(system, _)| path.canonicalize().is_ok_and(|path| path == *system))
    }
}

/// `$NAME` and `${NAME}`. paru's backslash escapes are refused, not guessed.
fn expand(value: &str, variable: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    if value.contains('\\') {
        return Err(format!("{value:?}: backslashes are not supported"));
    }
    let mut pieces = value.split('$');
    let mut expanded = pieces.next().unwrap_or_default().to_string();
    for piece in pieces {
        let (name, rest) = split_name(piece)?;
        if name.is_empty() {
            expanded.push('$');
        } else {
            let found = variable(name).ok_or_else(|| format!("{value:?}: ${name} is not set"))?;
            expanded.push_str(&found);
        }
        expanded.push_str(rest);
    }
    Ok(expanded)
}

fn split_name(piece: &str) -> Result<(&str, &str), String> {
    if let Some(braced) = piece.strip_prefix('{') {
        return braced
            .split_once('}')
            .ok_or_else(|| format!("${piece:?}: expected a closing brace"));
    }
    let end = piece
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(piece.len());
    Ok(piece.split_at(end))
}

fn broken(path: &Path, error: &io::Error) -> String {
    format!("cannot read {}: {error}", path.display())
}

#[cfg(test)]
#[path = "paru_conf_tests.rs"]
mod tests;
