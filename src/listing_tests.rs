use super::*;

const GOOD: &str = "/c/a-1-1-any.pkg.tar.zst";

#[test]
fn accepts_what_makepkg_prints() {
    let text = format!("{GOOD}\n/c/a-debug-1:2.0-1-x86_64.pkg.tar.zst\n");
    let listed = parse(text.as_bytes()).expect("listing");
    assert_eq!(listed.len(), 2);
    assert!(!is_debug(&listed[0]) && is_debug(&listed[1]));
    assert_eq!(package_name(&listed[1]), Some("a-debug"));
}

#[test]
fn refuses_whatever_paru_would_read_differently() {
    let hostile = [
        "",
        "\n",
        "/c/b-1-1-any.pkg.tar.zst\r",
        " /c/b-1-1-any.pkg.tar.zst",
        "/c/b-1-1-any.pkg.tar.zst ",
        "/c/b-1-1-any.pkg.tar.zst\u{a0}",
        "/c/b\t-1-1-any.pkg.tar.zst",
        "/c/b-1-1-any.pkg.tar.zst\x1b[2K",
        "b-1-1-any.pkg.tar.zst",
        "/c/noise",
        "/c/b-1-1-any.pkg.tar.zst/",
        "/c/-1-1-any.pkg.tar.zst",
        "/other/a-9-1-any.pkg.tar.zst",
        "==> printed by the recipe",
    ];
    for line in hostile {
        let text = format!("{GOOD}\n{line}\n");
        assert!(parse(text.as_bytes()).is_err(), "{line:?}");
    }
}

#[test]
fn refuses_no_listing_and_bytes_that_are_not_utf8() {
    assert!(parse(b"").is_err());
    assert!(parse(b"/c/\xff-1-1-any.pkg.tar.zst\n").is_err());
}
