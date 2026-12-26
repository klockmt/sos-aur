//! The files a recipe has makepkg fetch, and which of them are programs built
//! somewhere else.

use std::collections::BTreeSet;

use crate::pkgbuild::{Declared, Source};

use super::url::{self, Place, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Program,
    /// Text and pictures, by name.
    Data,
    Signature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    /// The name makepkg saves it under.
    pub file: String,
    pub url: Url,
    /// Checksums other than `SKIP`.
    pub sums: Vec<(&'static str, String)>,
    pub kind: Kind,
}

const SIGNATURES: [&str; 3] = [".sig", ".asc", ".sign"];
const DATA: [&str; 14] = [
    ".txt", ".md", ".png", ".svg", ".ico", ".jpg", ".desktop", ".xml", ".json", ".conf", ".pdf",
    ".license", ".patch", ".diff",
];
const DATA_PREFIXES: [&str; 3] = ["license", "copying", "readme"];
/// Formats that hold programs already built.
const BUILT_FORMATS: [&str; 17] = [
    ".deb",
    ".rpm",
    ".appimage",
    ".snap",
    ".flatpak",
    ".apk",
    ".msi",
    ".exe",
    ".dmg",
    ".jar",
    ".whl",
    ".run",
    ".bin",
    ".nupkg",
    ".vsix",
    ".pkg.tar.zst",
    ".pkg.tar.xz",
];
/// In a file name, a machine or system it was built for.
const PLATFORMS: [&str; 15] = [
    "x86_64", "x86-64", "amd64", "x64", "aarch64", "arm64", "armv7", "armv7h", "armhf", "i386",
    "i686", "linux64", "win64", "linux", "windows",
];

pub fn downloads(sources: &[Source]) -> Vec<Download> {
    sources.iter().filter_map(download).collect()
}

/// The downloads of a prebuilt recipe. With nothing else to be the program, what
/// its name calls data is one: a payload named `x.png` must not pass unjudged.
pub fn judged(sources: &[Source]) -> Vec<Download> {
    let mut all = downloads(sources);
    if all.iter().all(|one| one.kind != Kind::Program) {
        let data = all.iter_mut().filter(|one| one.kind == Kind::Data);
        data.for_each(|one| one.kind = Kind::Program);
    }
    all
}

fn download(source: &Source) -> Option<Download> {
    let (renamed, address) = match source.entry.split_once("::") {
        Some((name, address)) => (Some(name), address),
        None => (None, source.entry.as_str()),
    };
    let url = url::parse(address)?;
    let last = url.path.last().map_or("", String::as_str);
    let file = renamed.unwrap_or(last).to_string();
    let kind = kind(&file, last);
    let pinned = |(_, sum): &&(&str, String)| sum != "SKIP";
    Some(Download {
        sums: source.sums.iter().filter(pinned).cloned().collect(),
        file,
        url,
        kind,
    })
}

/// A file is data only if both its names say so: renaming alone must not hide
/// a program.
fn kind(file: &str, in_url: &str) -> Kind {
    let (file, in_url) = (file.to_ascii_lowercase(), in_url.to_ascii_lowercase());
    let ends = |name: &str, list: &[&str]| list.iter().any(|end| name.ends_with(end));
    let data =
        |name: &str| ends(name, &DATA) || DATA_PREFIXES.iter().any(|start| name.starts_with(start));
    if ends(&file, &SIGNATURES) && ends(&in_url, &SIGNATURES) {
        Kind::Signature
    } else if data(&file) && data(&in_url) {
        Kind::Data
    } else {
        Kind::Program
    }
}

/// Whether a file name says it is already built.
fn built(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if BUILT_FORMATS.iter().any(|end| name.ends_with(end)) {
        return true;
    }
    PLATFORMS.iter().any(|platform| {
        name.match_indices(platform).any(|(at, found)| {
            let before = name[..at].chars().next_back();
            let after = name[at + found.len()..].chars().next();
            let apart = |c: Option<char>| c.is_none_or(|c| !c.is_ascii_alphanumeric());
            // `linux-6.1.tar.xz` is the source of Linux.
            let system = ["linux", "windows"].contains(platform);
            apart(before) && apart(after) && (!system || before.is_some())
        })
    })
}

/// Whether the recipe packages something built elsewhere: by its name, by the
/// names of its downloads, or by compiling nothing for one architecture.
pub fn is_prebuilt(base: &str, declared: &Declared) -> bool {
    let fetched = |d: &Download| d.kind != Kind::Signature && !d.url.vcs;
    let names = declared.names.iter().map(String::as_str).chain([base]);
    let named = |name: &str| name.ends_with("-bin") || name.ends_with("-appimage");
    let downloads = downloads(&declared.sources);
    let program = |d: &&Download| d.kind == Kind::Program && !d.url.vcs;
    names.into_iter().any(named)
        || downloads
            .iter()
            .filter(program)
            .any(|d| built(&d.file) || d.url.path.last().is_some_and(|last| built(last)))
        || (!declared.builds && !declared.any_arch && downloads.iter().any(fetched))
}

/// Where the programs come from.
pub fn places(downloads: &[Download]) -> BTreeSet<Place> {
    let programs = downloads.iter().filter(|d| d.kind == Kind::Program);
    programs.map(|d| d.url.place()).collect()
}

#[cfg(test)]
#[path = "download_tests.rs"]
mod tests;
