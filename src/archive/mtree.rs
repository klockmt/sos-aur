//! pacman records as a package's files what `.MTREE` lists, not what it
//! unpacks, and extracts nothing the list lacks. A name only listed there is
//! still claimed, and deleted when the package goes.

use std::env;
use std::fs;

use super::names::unescaped;
use super::{Entry, Failure, call, shown};
use crate::private_dir::PrivateDir;
use crate::runner::Runner;

/// The list must name exactly the members. bsdtar reads it with libarchive, as
/// pacman does.
pub fn compare(runner: &dyn Runner, entries: &[Entry]) -> Result<(), Failure> {
    let Some(mtree) = entries.iter().find(|entry| entry.path == ".MTREE") else {
        // pacman then lists what it unpacks.
        return Ok(());
    };
    let Some(packed) = &mtree.text else {
        return Err(Failure::Unchecked("its .MTREE is too large".into()));
    };
    let mut listed = names(runner, packed)?;
    let mut held: Vec<Vec<u8>> = installed(entries.iter().map(|entry| entry.raw.as_slice()));
    listed.sort();
    held.sort();
    match difference(&listed, &held) {
        None => Ok(()),
        Some(name) => Err(Failure::Malformed(format!(
            "its .MTREE lists other files than it holds: {}",
            shown(name)
        ))),
    }
}

fn names(runner: &dyn Runner, packed: &[u8]) -> Result<Vec<Vec<u8>>, Failure> {
    let failed = |error: std::io::Error| Failure::Unchecked(format!(".MTREE: {error}"));
    let dir = PrivateDir::create(&env::temp_dir()).map_err(failed)?;
    let file = dir.path().join("mtree");
    fs::write(&file, packed).map_err(failed)?;
    let output = runner
        .run(&call("bsdtar", &["-tf".as_ref(), file.as_os_str()]))
        .map_err(Failure::Unchecked)?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(Failure::Malformed(format!(".MTREE: {}", why.trim())));
    }
    let lines = output.stdout.split(|byte| *byte == b'\n');
    let names: Option<Vec<_>> = lines.filter(|l| !l.is_empty()).map(unescaped).collect();
    let names = names.ok_or_else(|| Failure::Unchecked(".MTREE: an unreadable name".into()))?;
    let stripped = names
        .iter()
        .map(|name| name.strip_prefix(b"./").unwrap_or(name));
    Ok(installed(stripped))
}

/// As pacman counts them: without a final slash, and without what starts with
/// a dot, which is metadata.
fn installed<'a>(names: impl Iterator<Item = &'a [u8]>) -> Vec<Vec<u8>> {
    names
        .map(|name| name.strip_suffix(b"/").unwrap_or(name))
        .filter(|name| !name.starts_with(b"."))
        .map(<[u8]>::to_vec)
        .collect()
}

/// The first name one sorted list has and the other lacks.
fn difference<'a>(listed: &'a [Vec<u8>], held: &'a [Vec<u8>]) -> Option<&'a [u8]> {
    let mut pairs = listed.iter().zip(held);
    let differing = pairs.find(|(one, other)| one != other);
    let first = differing.map(|(one, other)| one.min(other));
    let shorter = listed.len().min(held.len());
    let longer = if listed.len() > held.len() {
        listed
    } else {
        held
    };
    first.or_else(|| longer.get(shorter)).map(Vec::as_slice)
}
