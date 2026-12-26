use super::*;
use crate::archive::fixture::{Member as Built, tar};

type Seen = Vec<(Member, Vec<u8>)>;

/// The members seen and how the walk ended.
fn walked(bytes: &[u8], limits: Limits) -> (Seen, Result<(), Failure>) {
    let mut seen = Vec::new();
    let mut input = bytes;
    let result = walk(&mut input, limits, &mut |member, content| {
        let mut data = Vec::new();
        content.read_to_end(&mut data)?;
        seen.push((member, data));
        Ok(())
    });
    (seen, result)
}

fn names(seen: &[(Member, Vec<u8>)]) -> Vec<String> {
    let name = |(member, _): &(Member, Vec<u8>)| String::from_utf8_lossy(&member.name).into();
    seen.iter().map(name).collect()
}

fn malformed(bytes: &[u8]) -> String {
    match walked(bytes, Limits::default()).1 {
        Err(Failure::Malformed(why)) => why,
        other => panic!("{other:?}"),
    }
}

#[test]
fn reads_every_kind_with_its_content() {
    let long = "usr/share/".to_string() + &"d".repeat(120);
    let members = [
        Built::file(".PKGINFO", &[b'a'; 600]),
        Built::dir("usr/"),
        Built::symlink("usr/link", "target"),
        Built::hardlink("usr/hard", ".PKGINFO"),
        Built::file(&long, b"long"),
    ];
    // bsdtar pads the archive to whole records after the end marker.
    let mut bytes = tar(&members);
    bytes.resize(bytes.len() + 4096, 0);
    let (seen, result) = walked(&bytes, Limits::default());
    assert_eq!(result, Ok(()));
    let kinds: Vec<Kind> = seen.iter().map(|(member, _)| member.kind).collect();
    use Kind::{Directory, File, Hardlink, Symlink};
    assert_eq!(kinds, [File, Directory, Symlink, Hardlink, File]);
    assert_eq!(seen[0].1.len(), 600);
    assert_eq!(seen[2].0.link, b"target");
    assert_eq!(seen[4].0.name, long.as_bytes());
}

#[test]
fn data_after_the_end_is_refused_after_what_came_before_is_seen() {
    let one = tar(&[Built::file("usr/a", b"a")]);
    let hidden = tar(&[Built::file("usr/hidden", b"h")]);
    let both = [one.clone(), hidden.clone()].concat();
    let (seen, result) = walked(&both, Limits::default());
    assert_eq!(names(&seen), ["usr/a"]);
    assert!(matches!(result, Err(Failure::Malformed(why)) if why.contains("after the end")));
    // libarchive stops at a single zero block too.
    let single = [&one[..one.len() - BLOCK], &hidden].concat();
    assert!(malformed(&single).contains("after the end"));
    let garbage = [one, b"x".to_vec()].concat();
    assert!(malformed(&garbage).contains("after the end"));
}

#[test]
fn a_cut_archive_is_refused_wherever_it_is_cut() {
    let whole = tar(&[Built::file("usr/a", &[b'a'; 900])]);
    for length in [100, BLOCK, BLOCK + 10, BLOCK * 2 + 400, BLOCK * 3] {
        assert!(
            malformed(&whole[..length]).contains("ends in the middle"),
            "{length}"
        );
    }
}

#[test]
fn refuses_types_and_shapes_makepkg_does_not_write() {
    let mut data_on_a_link = Built::hardlink("usr/b", "usr/a");
    data_on_a_link.data = b"evil".to_vec();
    let mut sized = Built::hardlink("usr/b", "usr/a");
    sized.pax = vec![("size".into(), b"4".to_vec())];
    let cases = [
        Built::new("dev/null", b'3'),
        Built::new("run/pipe", b'6'),
        Built::new("usr/sparse", b'S'),
        Built::new("././@LongLink", b'L'),
        Built::new("usr/global", b'g'),
        Built::file("usr/looks-like-a-dir/", b""),
        data_on_a_link,
        sized,
        Built::new("", b'0'),
    ];
    for case in cases {
        assert!(!malformed(&tar(std::slice::from_ref(&case))).is_empty());
    }
    let mut twice = Built::file("usr/a", b"");
    twice.pax = vec![("path".into(), b"usr/b".to_vec())];
    let pax_twice = [&twice.bytes()[..BLOCK * 2], &twice.bytes(), &[0; BLOCK * 2]].concat();
    assert!(malformed(&pax_twice).contains("type 'x'"));
}

#[test]
fn a_crossed_limit_is_not_a_malformed_archive() {
    let bytes = tar(&[Built::file("a", &[1; 2000]), Built::file("b", b"")]);
    let small = |bytes, members, text| Limits {
        bytes,
        members,
        text,
    };
    for limits in [
        small(1000, 9, 99),
        small(1 << 20, 1, 99),
        small(1 << 20, 9, 1),
    ] {
        let result = walked(&bytes, limits).1;
        assert!(matches!(result, Err(Failure::Unchecked(_))), "{limits:?}");
    }
    let mut huge = Built::file("PaxHeader", &[]);
    huge.typeflag = b'x';
    let mut header = huge.header();
    header[124..136].copy_from_slice(b"00010000000 ");
    header[148..156].fill(b' ');
    let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let result = walked(&header, Limits::default()).1;
    assert!(matches!(result, Err(Failure::Unchecked(why)) if why.contains("pax header")));
}
