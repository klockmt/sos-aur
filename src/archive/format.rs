//! Which compression an archive claims by its name and shows by its first
//! bytes. libarchive goes by the bytes alone, so the two must agree, and only
//! the forms makepkg writes and libarchive unpacks itself are read.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use super::Failure;

#[derive(Debug, PartialEq, Eq)]
pub struct Format {
    pub extension: &'static str,
    offset: usize,
    magic: &'static [u8],
    /// A second program, for the filters that skip trailing junk silently.
    pub test: Option<(&'static str, &'static [&'static str])>,
}

const FORMATS: [Format; 6] = [
    format(".pkg.tar.zst", 0, b"\x28\xb5\x2f\xfd", None),
    format(".pkg.tar.xz", 0, b"\xfd7zXZ\0", None),
    format(".pkg.tar", 257, b"ustar", None),
    format(".pkg.tar.gz", 0, b"\x1f\x8b", Some(("gzip", &["-t", "--"]))),
    format(".pkg.tar.bz2", 0, b"BZh", Some(("bzip2", &["-t", "--"]))),
    format(
        ".pkg.tar.lz4",
        0,
        b"\x04\x22\x4d\x18",
        Some(("lz4", &["-q", "-t", "--"])),
    ),
];

const fn format(
    extension: &'static str,
    offset: usize,
    magic: &'static [u8],
    test: Option<(&'static str, &'static [&'static str])>,
) -> Format {
    Format {
        extension,
        offset,
        magic,
        test,
    }
}

/// The format of the regular file at `path`.
pub fn of(path: &Path) -> Result<&'static Format, Failure> {
    let name = path.file_name().and_then(|name| name.to_str());
    let format = name.and_then(|name| {
        FORMATS
            .iter()
            .find(|format| name.ends_with(format.extension))
    });
    let format = format.ok_or_else(|| {
        let known: Vec<_> = FORMATS.iter().map(|format| format.extension).collect();
        Failure::Unchecked(format!("expected a name ending in {}", known.join(", ")))
    })?;
    let start = start_of(path).map_err(|error| Failure::Unchecked(error.to_string()))?;
    let found = start.get(format.offset..).unwrap_or_default();
    if !found.starts_with(format.magic) {
        return Err(Failure::Malformed(format!(
            "it is named {} but does not hold that format",
            format.extension
        )));
    }
    Ok(format)
}

fn start_of(path: &Path) -> io::Result<Vec<u8>> {
    // Opening a FIFO would wait for a writer that never comes.
    if !path.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut start = Vec::new();
    File::open(path)?.take(512).read_to_end(&mut start)?;
    Ok(start)
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;

    use super::*;
    use crate::archive::fixture::{Member, tar};
    use crate::private_dir::PrivateDir;

    fn found(name: &str, bytes: &[u8]) -> Result<&'static str, Failure> {
        let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
        let path = dir.path().join(name);
        fs::write(&path, bytes).expect("write");
        of(&path).map(|format| format.extension)
    }

    #[test]
    fn the_name_and_the_first_bytes_must_agree() {
        assert_eq!(
            found("a.pkg.tar.zst", b"\x28\xb5\x2f\xfd.."),
            Ok(".pkg.tar.zst")
        );
        let plain = tar(&[Member::file("a", b"")]);
        assert_eq!(found("a.pkg.tar", &plain), Ok(".pkg.tar"));
        for (name, bytes) in [("a.pkg.tar.zst", &plain[..]), ("a.pkg.tar", b"PK\x03\x04")] {
            assert!(
                matches!(found(name, bytes), Err(Failure::Malformed(_))),
                "{name}"
            );
        }
    }

    #[test]
    fn other_forms_and_other_files_are_not_read() {
        let zip = found("a.pkg.tar.lrz", b"LRZI");
        assert!(matches!(zip, Err(Failure::Unchecked(why)) if why.contains(".pkg.tar.zst")));
        let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
        let folder = dir.path().join("a.pkg.tar");
        fs::create_dir(&folder).expect("mkdir");
        assert!(matches!(of(&folder), Err(Failure::Unchecked(_))));
        assert!(matches!(
            of(&dir.path().join("b.pkg.tar")),
            Err(Failure::Unchecked(_))
        ));
    }

    #[test]
    fn the_lenient_filters_are_tested_apart() {
        let tested: Vec<_> = FORMATS
            .iter()
            .filter(|format| format.test.is_some())
            .collect();
        let names: Vec<_> = tested.iter().map(|format| format.extension).collect();
        assert_eq!(names, [".pkg.tar.gz", ".pkg.tar.bz2", ".pkg.tar.lz4"]);
    }
}
