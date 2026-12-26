//! libarchive's own list of member names, which must be the list this reader
//! saw. A difference would mean pacman reads the archive another way.

use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use super::{Entry, Failure, call};
use crate::runner::Runner;

pub fn compare(path: &Path, runner: &dyn Runner, entries: &[Entry]) -> Result<(), Failure> {
    let mut same = true;
    let list = call("bsdtar", &["-tf".as_ref(), path.as_os_str()]);
    let output = runner
        .stream(&list, &mut |names| {
            same = matches(names, entries)?;
            Ok(())
        })
        .map_err(Failure::Unchecked)?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(Failure::Unchecked(format!("bsdtar: {}", why.trim())));
    }
    if !same {
        return Err(Failure::Malformed(
            "libarchive lists other names than this reader".into(),
        ));
    }
    Ok(())
}

fn matches(names: &mut dyn Read, entries: &[Entry]) -> io::Result<bool> {
    let mut expected = entries.iter();
    for line in BufReader::new(names).split(b'\n') {
        let line = line?;
        let found = unescaped(&line);
        let next = expected.next().map(|entry| without_slash(&entry.raw));
        if found.as_deref().map(without_slash) != next {
            return Ok(false);
        }
    }
    Ok(expected.next().is_none())
}

/// libarchive adds a slash to a directory stored without one.
fn without_slash(name: &[u8]) -> &[u8] {
    name.strip_suffix(b"/").unwrap_or(name)
}

/// Undoes bsdtar's escaping of what it will not print: `\\`, `\n` and the
/// like, and three octal digits.
fn unescaped(line: &[u8]) -> Option<Vec<u8>> {
    let mut name = Vec::new();
    let mut rest = line;
    while let Some((&first, tail)) = rest.split_first() {
        rest = tail;
        if first != b'\\' {
            name.push(first);
            continue;
        }
        let (&code, tail) = rest.split_first()?;
        rest = tail;
        name.push(match code {
            b'\\' => b'\\',
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            b'0'..=b'3' => {
                let digits = std::str::from_utf8(rest.get(..2)?).ok()?;
                rest = &rest[2..];
                u8::from_str_radix(&format!("{}{digits}", char::from(code)), 8).ok()?
            }
            _ => return None,
        });
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undoes_the_escapes_of_a_listing() {
        let cases: [(&[u8], &[u8]); 4] = [
            (b"a\\nb", b"a\nb"),
            (b"c\\\\d\\te", b"c\\d\te"),
            (b"e\\033f\\377", b"e\x1bf\xff"),
            ("café".as_bytes(), "café".as_bytes()),
        ];
        for (line, name) in cases {
            assert_eq!(unescaped(line).as_deref(), Some(name));
        }
        for broken in [&b"a\\"[..], b"a\\q", b"a\\01"] {
            assert_eq!(unescaped(broken), None, "{broken:?}");
        }
    }
}
