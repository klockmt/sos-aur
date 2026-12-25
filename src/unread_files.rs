//! Reads one recipe file for the second scan, or says why no scan can. Links
//! are not followed out of the recipe, and a pipe or device is never opened.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;

/// The largest local source traur reads.
pub const MAX_SIZE: u64 = 256 * 1024;

/// The largest image whose text is taken out.
pub const MAX_MEDIA: u64 = 8 * 1024 * 1024;

/// Shorter runs of printable bytes in an image are noise.
const RUN: usize = 6;

/// How much of an oversized file says whether it is binary.
const HEAD: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Text {
        text: String,
    },
    /// An image that nothing marks as runnable. A shell still runs the lines
    /// of one, so its printable runs are scanned.
    Media {
        strings: String,
    },
    /// A link to a recipe file, which is read under its own name.
    ReadElsewhere,
    Unreadable {
        why: String,
        /// Whether the recipe digest covers what was not read, so that a yes
        /// can be remembered.
        covered_by_digest: bool,
    },
}

/// `relative` below `root`, which must be canonical. `recipe` is every recipe
/// file.
pub fn read(root: &Path, relative: &Path, recipe: &BTreeSet<PathBuf>) -> Content {
    let path = root.join(relative);
    match path.canonicalize() {
        Ok(real) if real == path => {
            read_file(&path).unwrap_or_else(|error| outside(format!("cannot be read: {error}")))
        }
        Ok(real) => link(root, &real, recipe),
        Err(error) => outside(format!("cannot be read: {error}")),
    }
}

fn link(root: &Path, target: &Path, recipe: &BTreeSet<PathBuf>) -> Content {
    let Ok(inside) = target.strip_prefix(root) else {
        return outside("a symlink leaving the recipe".into());
    };
    if recipe.contains(inside) {
        return Content::ReadElsewhere;
    }
    outside("a symlink to something that is not a recipe file".into())
}

/// The digest does not cover what these point at.
fn outside(why: String) -> Content {
    Content::Unreadable {
        why,
        covered_by_digest: false,
    }
}

fn unreadable(why: &str) -> Content {
    Content::Unreadable {
        why: why.into(),
        covered_by_digest: true,
    }
}

fn read_file(path: &Path) -> io::Result<Content> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(outside("not a regular file".into()));
    }
    // Should the file be swapped after the look above.
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)?;
    let found = file.metadata()?;
    if !found.is_file() {
        return Ok(outside("not a regular file".into()));
    }
    let mut bytes = Vec::new();
    file.take(MAX_MEDIA + 1).read_to_end(&mut bytes)?;
    Ok(classify(bytes, found.permissions().mode() & 0o111 != 0))
}

/// Text is always scanned, whatever it starts with. Only what is not text can
/// pass as media.
fn classify(bytes: Vec<u8>, executable: bool) -> Content {
    let oversized = bytes.len() as u64 > MAX_SIZE;
    let text_start = bytes.get(..HEAD).is_some_and(is_text);
    if oversized && text_start {
        return unreadable("larger than 256 KiB");
    }
    if !oversized {
        return match String::from_utf8(bytes) {
            Ok(text) => Content::Text { text },
            Err(error) => binary(error.as_bytes(), executable, "not UTF-8 text"),
        };
    }
    binary(&bytes, executable, "larger than 256 KiB")
}

fn binary(bytes: &[u8], executable: bool, why: &str) -> Content {
    if executable || !is_media(bytes) {
        return unreadable(why);
    }
    if bytes.len() as u64 > MAX_MEDIA {
        return unreadable("an image larger than 8 MiB");
    }
    let strings = printable_runs(bytes);
    if strings.len() as u64 > MAX_SIZE {
        return unreadable("an image holding more than 256 KiB of text");
    }
    Content::Media { strings }
}

/// One run per line, like `strings`.
fn printable_runs(bytes: &[u8]) -> String {
    bytes
        .split(|byte| !(byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t')))
        .filter(|run| run.len() >= RUN)
        .map(|run| format!("{}\n", String::from_utf8_lossy(run)))
        .collect()
}

/// A cut in the middle of a character still counts as text.
fn is_text(head: &[u8]) -> bool {
    !head.contains(&0)
        && std::str::from_utf8(head).map_or_else(|e| e.error_len().is_none(), |_| true)
}

fn is_media(bytes: &[u8]) -> bool {
    const MAGIC: [&[u8]; 6] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"\x00\x00\x01\x00",
        b"\x00\x00\x02\x00",
    ];
    let webp = bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP");
    webp || MAGIC.iter().any(|magic| bytes.starts_with(magic))
}

#[cfg(test)]
#[path = "unread_files_tests.rs"]
mod tests;
