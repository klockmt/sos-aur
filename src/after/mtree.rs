//! What a package shipped, from the list pacman keeps of it.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::archive::unescaped;
use crate::runner::{Call, Runner};

/// By its own path: the user's `PATH` may hold what is being looked for.
const GZIP: &str = "/usr/bin/gzip";
const TIMEOUT: Duration = Duration::from_secs(60);
/// More than the largest packages list.
const MAX_LIST: u64 = 256 << 20;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shipped {
    /// `file`, `dir` or `link`.
    pub kind: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// The modification time, in whole seconds.
    pub time: i64,
    /// Lower-case hex.
    pub sha256: String,
    pub link: PathBuf,
}

/// Every entry of the list at `path`, by its place below `root`.
pub fn read(
    runner: &dyn Runner,
    path: &Path,
    root: &Path,
) -> Result<BTreeMap<PathBuf, Shipped>, String> {
    let args = ["-dc".as_ref(), "--".as_ref(), path.as_os_str()];
    // Streamed: a large package's list is longer than a command's usual answer.
    let mut text = Vec::new();
    let output = runner.stream(&Call::new(GZIP, args, TIMEOUT), &mut |stdout| {
        stdout.take(MAX_LIST).read_to_end(&mut text).map(drop)
    })?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("cannot read {}: {}", path.display(), why.trim()));
    }
    Ok(parse(&text, root))
}

/// A line that cannot be understood is left out, so what it describes does not
/// count as shipped.
/// The entry a line describes; a `/set` line changes the defaults instead.
fn parse_line(line: &[u8], defaults: &mut Shipped, root: &Path) -> Option<(PathBuf, Shipped)> {
    let mut words = line.split(|byte| *byte == b' ').filter(|w| !w.is_empty());
    let first = words.next()?;
    if first == b"/set" {
        words.for_each(|word| set(defaults, word));
        return None;
    }
    let name = first.strip_prefix(b"./").and_then(unescaped)?;
    let mut entry = defaults.clone();
    words.for_each(|word| set(&mut entry, word));
    Some((root.join(OsString::from_vec(name)), entry))
}

fn parse(text: &[u8], root: &Path) -> BTreeMap<PathBuf, Shipped> {
    let mut defaults = Shipped::default();
    let mut entries = BTreeMap::new();
    for line in text.split(|byte| *byte == b'\n') {
        entries.extend(parse_line(line, &mut defaults, root));
    }
    entries
}

fn set(entry: &mut Shipped, word: &[u8]) {
    let Some(at) = word.iter().position(|byte| *byte == b'=') else {
        return;
    };
    let (key, value) = (&word[..at], &word[at + 1..]);
    let text = String::from_utf8_lossy(value);
    match key {
        b"type" => entry.kind = text.into_owned(),
        b"mode" => entry.mode = u32::from_str_radix(&text, 8).unwrap_or(u32::MAX),
        b"uid" => entry.uid = text.parse().unwrap_or(u32::MAX),
        b"gid" => entry.gid = text.parse().unwrap_or(u32::MAX),
        b"sha256digest" => entry.sha256 = text.into_owned(),
        b"time" => {
            let seconds = text.split('.').next().unwrap_or_default();
            entry.time = seconds.parse().unwrap_or(i64::MIN);
        }
        b"link" => entry.link = OsString::from_vec(unescaped(value).unwrap_or_default()).into(),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fakes::FakeRunner;

    #[test]
    fn entries_take_the_defaults_and_their_own_words() {
        let text = "#mtree\n/set type=file uid=0 gid=0 mode=644\n\
            ./.PKGINFO size=1 sha256digest=aa\n\
            ./etc time=1.0 mode=755 type=dir\n\
            ./etc/a\\040b mode=4755 gid=5 sha256digest=bb\n\
            ./etc/l mode=777 type=link link=a\\040b\n\
            odd line\n";
        let found = parse(text.as_bytes(), Path::new("/r"));
        let spaced = &found[Path::new("/r/etc/a b")];
        assert_eq!(
            (spaced.kind.as_str(), spaced.mode, spaced.uid, spaced.gid),
            ("file", 0o4755, 0, 5)
        );
        assert_eq!(spaced.sha256, "bb");
        assert_eq!(found[Path::new("/r/etc")].time, 1);
        assert_eq!(found[Path::new("/r/etc")].kind, "dir");
        assert_eq!(found[Path::new("/r/etc/l")].link, Path::new("a b"));
        assert_eq!(found.len(), 4, "{:?}", found.keys());
    }

    #[test]
    fn gzip_is_run_by_its_own_path_and_its_failure_is_an_error() {
        let runner = FakeRunner::answering(1, "");
        let error = read(&runner, Path::new("/db/mtree"), Path::new("/"));
        assert!(error.is_err_and(|why| why.contains("/db/mtree")));
        assert_eq!(runner.calls()[0].program, "/usr/bin/gzip");
    }
}
