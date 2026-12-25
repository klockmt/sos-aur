//! `makepkg --packagelist`, which paru installs from. A recipe can print into
//! it, and paru reads it leniently (trims lines, lets a later line for the same
//! package win), so anything makepkg would not print itself is refused.

use std::path::{Path, PathBuf};

/// One absolute archive path per line, no package twice.
///
/// ```
/// let listed = sos_aur::listing::parse(b"/b/a-1-1-any.pkg.tar.zst\n")?;
/// assert_eq!(listed.len(), 1);
/// # Ok::<(), String>(())
/// ```
pub fn parse(bytes: &[u8]) -> Result<Vec<PathBuf>, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| format!("archive list: {error}"))?;
    let mut names = Vec::new();
    let mut paths = Vec::new();
    for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
        let name = checked_name(line)?;
        if names.contains(&name) {
            return Err(refused(line, "a package listed only once"));
        }
        names.push(name);
        paths.push(PathBuf::from(line));
    }
    Ok(paths)
}

/// The package name in `name-version-release-arch.ext`.
pub fn package_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?.rsplitn(4, '-').nth(3)?;
    (!name.is_empty()).then_some(name)
}

/// makepkg lists `-debug` archives it may never create.
pub fn is_debug(path: &Path) -> bool {
    package_name(path).is_some_and(|name| name.ends_with("-debug"))
}

fn checked_name(line: &str) -> Result<&str, String> {
    if line.trim() != line || line.chars().any(char::is_control) {
        return Err(refused(line, "no control characters or outer spaces"));
    }
    if !Path::new(line).is_absolute() {
        return Err(refused(line, "an absolute path"));
    }
    // paru takes the text after the last slash, which `Path` would not for "x/".
    let file = line.rsplit('/').next().unwrap_or_default();
    package_name(Path::new(file)).ok_or_else(|| refused(line, "name-version-release-arch.ext"))
}

fn refused(line: &str, expected: &str) -> String {
    format!("archive list line {line:?}, expected {expected}")
}

#[cfg(test)]
#[path = "listing_tests.rs"]
mod tests;
