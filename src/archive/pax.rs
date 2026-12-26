//! A pax extended header: `length key=value` records that override the ustar
//! fields of the member after it. Only the keys makepkg's bsdtar writes are
//! accepted; sparse maps and anything else are refused.

/// What a pax header says about the next member.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pax {
    pub path: Option<Vec<u8>>,
    pub linkpath: Option<Vec<u8>>,
    pub size: Option<u64>,
    pub uid: Option<u64>,
    pub gid: Option<u64>,
    /// Every value given for every extended attribute: pacman applies them in
    /// turn, so none of them may be left unseen.
    pub xattrs: Vec<(String, Vec<u8>)>,
}

/// Times, owner names and filesystem details, which pacman does not act on.
const UNUSED: [&str; 12] = [
    "atime",
    "ctime",
    "mtime",
    "uname",
    "gname",
    "hdrcharset",
    "LIBARCHIVE.creationtime",
    "SCHILY.dev",
    "SCHILY.ino",
    "SCHILY.nlink",
    "SCHILY.devmajor",
    "SCHILY.devminor",
];

pub fn parse(mut bytes: &[u8]) -> Result<Pax, String> {
    let mut pax = Pax::default();
    let mut seen: Vec<&[u8]> = Vec::new();
    while !bytes.is_empty() {
        let Record { key, value, rest } = record(bytes)?;
        if seen.contains(&key) {
            return Err(format!("a pax header says {} twice", shown(key)));
        }
        seen.push(key);
        apply(&mut pax, key, value)?;
        bytes = rest;
    }
    Ok(pax)
}

struct Record<'a> {
    key: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

fn record(bytes: &[u8]) -> Result<Record<'_>, String> {
    let bad = || "a pax record is not `length key=value`".to_string();
    let space = bytes
        .iter()
        .position(|byte| *byte == b' ')
        .ok_or_else(bad)?;
    let length = usize::try_from(number(&bytes[..space])?).map_err(|_| bad())?;
    let record = bytes.get(space + 1..length).ok_or_else(bad)?;
    let record = record.strip_suffix(b"\n").ok_or_else(bad)?;
    let equals = record
        .iter()
        .position(|byte| *byte == b'=')
        .ok_or_else(bad)?;
    Ok(Record {
        key: &record[..equals],
        value: &record[equals + 1..],
        rest: &bytes[length..],
    })
}

fn apply(pax: &mut Pax, key: &[u8], value: &[u8]) -> Result<(), String> {
    let key = std::str::from_utf8(key).map_err(|_| "a pax key is not text")?;
    match key {
        "path" => pax.path = Some(value.to_vec()),
        "linkpath" => pax.linkpath = Some(value.to_vec()),
        "size" => pax.size = Some(number(value)?),
        "uid" => pax.uid = Some(number(value)?),
        "gid" => pax.gid = Some(number(value)?),
        key if UNUSED.contains(&key) || key.starts_with("SCHILY.acl.") => (),
        key => pax.xattrs.push(xattr(key, value)?),
    }
    Ok(())
}

/// bsdtar writes each attribute twice: raw, and with an encoded name and
/// value. Both are decoded here.
fn xattr(key: &str, value: &[u8]) -> Result<(String, Vec<u8>), String> {
    if let Some(name) = key.strip_prefix("SCHILY.xattr.") {
        return Ok((name.into(), value.to_vec()));
    }
    let name = key
        .strip_prefix("LIBARCHIVE.xattr.")
        .ok_or_else(|| format!("unknown pax key {}", shown(key.as_bytes())))?;
    let name = String::from_utf8(percent_decoded(name.as_bytes())?)
        .map_err(|_| "an attribute name is not text")?;
    Ok((name, base64_decoded(value)?))
}

fn percent_decoded(mut bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::new();
    while let Some((&first, rest)) = bytes.split_first() {
        bytes = rest;
        if first != b'%' {
            decoded.push(first);
            continue;
        }
        let digits = rest.get(..2).ok_or("an attribute name ends in %")?;
        let digits = std::str::from_utf8(digits).map_err(|error| error.to_string())?;
        decoded.push(u8::from_str_radix(digits, 16).map_err(|error| error.to_string())?);
        bytes = &rest[2..];
    }
    Ok(decoded)
}

/// Standard alphabet; libarchive leaves the padding out.
fn base64_decoded(text: &[u8]) -> Result<Vec<u8>, String> {
    let (mut decoded, mut pending, mut bits) = (Vec::new(), 0u32, 0u32);
    for byte in text.iter().filter(|byte| **byte != b'=') {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("{byte} is not a base64 digit")),
        };
        pending = (pending << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push((pending >> bits) as u8);
            pending &= (1 << bits) - 1;
        }
    }
    Ok(decoded)
}

fn number(digits: &[u8]) -> Result<u64, String> {
    let text = std::str::from_utf8(digits).ok();
    let digits_only = |text: &&str| text.bytes().all(|byte| byte.is_ascii_digit());
    text.filter(digits_only)
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| format!("{} is not a number", shown(digits)))
}

fn shown(bytes: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::fixture::pax_record;

    fn parsed(records: &[(&str, &[u8])]) -> Result<Pax, String> {
        let bytes: Vec<u8> = records
            .iter()
            .flat_map(|(key, value)| pax_record(key, value))
            .collect();
        parse(&bytes)
    }

    #[test]
    fn overrides_names_sizes_and_ids() {
        let pax = parsed(&[
            ("path", b"a\nb=c"),
            ("linkpath", b"d"),
            ("size", b"9000000000"),
            ("uid", b"70000000"),
            ("gid", b"3"),
            ("mtime", b"1.5"),
        ])
        .expect("pax");
        assert_eq!(pax.path.as_deref(), Some(&b"a\nb=c"[..]));
        assert_eq!(pax.linkpath.as_deref(), Some(&b"d"[..]));
        assert_eq!(pax.size, Some(9_000_000_000));
        assert_eq!((pax.uid, pax.gid), (Some(70_000_000), Some(3)));
    }

    #[test]
    fn decodes_both_forms_of_an_attribute() {
        let pax = parsed(&[
            ("LIBARCHIVE.xattr.security%2Ecapability", b"AQAAAgAg"),
            ("SCHILY.xattr.security.capability", b"\x01\0\0\x02\0 "),
        ])
        .expect("pax");
        let value = b"\x01\0\0\x02\0 ".to_vec();
        let both = ("security.capability".to_string(), value);
        assert_eq!(pax.xattrs, [both.clone(), both]);
    }

    #[test]
    fn refuses_what_makepkg_would_not_write() {
        for key in ["GNU.sparse.major", "SCHILY.fflags", "comment", "charset"] {
            assert!(parsed(&[(key, b"1")]).is_err(), "{key}");
        }
        assert!(parsed(&[("path", b"a"), ("path", b"b")]).is_err());
        assert!(parsed(&[("size", b"-1")]).is_err());
        for bytes in [&b"8 path=a\n"[..], b"x path=a\n", b"3 p\n", b"999999 a=b\n"] {
            assert!(parse(bytes).is_err(), "{bytes:?}");
        }
    }
}
