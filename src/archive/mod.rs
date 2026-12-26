//! Reads a package archive as pacman would, without writing any of it out.
//! libarchive, which pacman uses, unpacks the compression (`bsdcat`); the tar
//! inside is walked here, strictly; and libarchive's own list of names must
//! agree (`bsdtar -t`).

#[cfg(test)]
pub(crate) mod fixture;
mod format;
mod header;
mod mtree;
mod names;
pub(crate) use names::unescaped;
mod pax;
mod tar;

use std::ffi::OsStr;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::runner::{Call, Runner};
use tar::{Limits, Member};

/// Unpacking several GiB takes a while on a slow machine.
const TIMEOUT: Duration = Duration::from_secs(900);
/// The longest text a check reads; translated polkit policies reach hundreds
/// of KiB.
pub const MAX_TEXT: u64 = 4 << 20;
const HEAD: usize = 4;
/// All the text held for one archive.
const MAX_TEXTS: u64 = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Symlink,
    Hardlink,
}

/// Why an archive was not read to the end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Something makepkg does not write.
    Malformed(String),
    /// A limit, a missing program or a form this reader does not take.
    Unchecked(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The name as stored.
    pub raw: Vec<u8>,
    /// The name in a printable form no other name has, without a final slash.
    pub path: String,
    pub kind: Kind,
    pub link: String,
    /// The link target as stored.
    pub link_raw: Vec<u8>,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub xattrs: Vec<(String, Vec<u8>)>,
    pub size: u64,
    /// SHA-256 of a file's content, empty for the rest.
    pub hash: String,
    /// The content, when asked for and at most `MAX_TEXT` long.
    pub text: Option<Vec<u8>>,
    /// The first bytes of the content, always kept: they tell a binary from a
    /// script too large to hold.
    pub head: Vec<u8>,
}

impl Entry {
    pub fn is_binary(&self) -> bool {
        self.head.starts_with(b"\x7fELF")
    }
}

/// The members read, and what stopped the reading if something did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Contents {
    pub entries: Vec<Entry>,
    pub failure: Option<Failure>,
}

/// Which files to keep the text of, by path.
pub type Wanted<'a> = dyn Fn(&str) -> bool + 'a;

pub fn read(path: &Path, runner: &dyn Runner, wanted: &Wanted<'_>) -> Contents {
    let mut entries = Vec::new();
    let failure = unpack(path, runner, wanted, &mut entries)
        .and_then(|()| names::compare(path, runner, &entries))
        .and_then(|()| mtree::compare(runner, &entries))
        .err();
    Contents { entries, failure }
}

fn unpack(
    path: &Path,
    runner: &dyn Runner,
    wanted: &Wanted<'_>,
    entries: &mut Vec<Entry>,
) -> Result<(), Failure> {
    let format = format::of(path)?;
    if let Some((program, args)) = format.test {
        intact(runner, program, args, path)?;
    }
    walk(path, runner, wanted, entries)
}

fn walk(
    path: &Path,
    runner: &dyn Runner,
    wanted: &Wanted<'_>,
    entries: &mut Vec<Entry>,
) -> Result<(), Failure> {
    let mut walked = Ok(());
    let unpacked = runner.stream(&call("bsdcat", &[path.as_os_str()]), &mut |stream| {
        walked = collect(stream, wanted, entries);
        // An error ends the program: nothing more of it is wanted.
        let stopped = walked.as_ref().map_err(|_| io::Error::other("stopped"));
        stopped.map(|_| ())
    });
    walked?;
    let output = unpacked.map_err(Failure::Unchecked)?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(Failure::Malformed(format!("bsdcat: {}", why.trim())));
    }
    Ok(())
}

fn collect(
    stream: &mut dyn Read,
    wanted: &Wanted<'_>,
    entries: &mut Vec<Entry>,
) -> Result<(), Failure> {
    let mut texts = 0;
    tar::walk(stream, Limits::default(), &mut |member, content| {
        entries.push(entry(member, content, wanted, &mut texts)?);
        Ok(())
    })
}

/// gzip, bzip2 and lz4 ignore junk after their stream inside libarchive, and
/// say so only when run by themselves.
fn intact(
    runner: &dyn Runner,
    program: &'static str,
    args: &[&str],
    path: &Path,
) -> Result<(), Failure> {
    let mut args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    args.push(path.as_os_str());
    let output = runner
        .run(&call(program, &args))
        .map_err(Failure::Unchecked)?;
    if output.status != 0 || !output.stderr.is_empty() {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(Failure::Malformed(format!("{program} -t: {}", why.trim())));
    }
    Ok(())
}

/// A fixed locale, so listings are escaped the same way everywhere, and none
/// of the option variables bsdtar and the compressors read.
fn call(program: &'static str, args: &[&OsStr]) -> Call {
    let mut call = Call::new(program, args, TIMEOUT);
    call.env = vec![("LC_ALL".into(), Some("C.UTF-8".into()))];
    for unset in ["TAR_READER_OPTIONS", "GZIP", "BZIP", "BZIP2"] {
        call.env.push((unset.into(), None));
    }
    call
}

fn entry(
    member: Member,
    content: &mut dyn Read,
    wanted: &Wanted<'_>,
    texts: &mut u64,
) -> io::Result<Entry> {
    let path = shown(member.name.strip_suffix(b"/").unwrap_or(&member.name));
    let mut entry = described(member, path);
    if entry.kind == Kind::File {
        // `.MTREE` is what pacman lists; see `mtree`.
        let asked = entry.path == ".MTREE" || wanted(&entry.path);
        let keep = entry.size <= MAX_TEXT && asked;
        hold(texts, if keep { entry.size } else { 0 })?;
        let mut kept = Kept::default();
        entry.hash = hashed(content, keep, &mut kept)?;
        (entry.head, entry.text) = (kept.head, keep.then_some(kept.text));
    }
    Ok(entry)
}

/// The member before its content is read.
fn described(member: Member, path: String) -> Entry {
    Entry {
        path,
        link: shown(&member.link),
        link_raw: member.link,
        raw: member.name,
        kind: member.kind,
        mode: member.mode,
        uid: member.uid,
        gid: member.gid,
        xattrs: member.xattrs,
        size: member.size,
        hash: String::new(),
        text: None,
        head: Vec::new(),
    }
}

fn hold(texts: &mut u64, more: u64) -> io::Result<()> {
    *texts += more;
    if *texts > MAX_TEXTS {
        return Err(io::Error::other("over the limit on text held in memory"));
    }
    Ok(())
}

/// What of a member's content stays in memory.
#[derive(Default)]
struct Kept {
    head: Vec<u8>,
    text: Vec<u8>,
}

fn hashed(content: &mut dyn Read, keep: bool, kept: &mut Kept) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let read = content.read(&mut buffer)?;
        if read == 0 {
            return Ok(hex(&hasher.finalize()));
        }
        let bytes = &buffer[..read];
        hasher.update(bytes);
        let missing = HEAD.saturating_sub(kept.head.len());
        kept.head.extend_from_slice(&bytes[..missing.min(read)]);
        if keep {
            kept.text.extend_from_slice(bytes);
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Escapes backslashes, control characters and bytes that are not UTF-8, so
/// that two names never look alike.
pub(crate) fn shown(bytes: &[u8]) -> String {
    let mut shown = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for character in chunk.valid().chars() {
            match character {
                '\\' => shown.push_str("\\\\"),
                c if c.is_control() => shown.extend(c.escape_unicode()),
                c => shown.push(c),
            }
        }
        for byte in chunk.invalid() {
            shown.push_str(&format!("\\x{byte:02x}"));
        }
    }
    shown
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
