use super::*;

fn place(text: &str) -> String {
    parse(text).expect("a URL").place().to_string()
}

#[test]
fn every_route_into_a_project_is_that_project() {
    for url in [
        "https://github.com/Owner/Repo/releases/download/v1/a.deb",
        "https://GitHub.com./owner/repo.git",
        "git+https://github.com/owner/repo.git#tag=v1",
        "https://raw.githubusercontent.com/owner/repo/v1/LICENSE",
        "https://codeload.github.com/owner/repo/tar.gz/v1",
        "https://api.github.com/repos/owner/repo/tarball/v1",
    ] {
        assert_eq!(place(url), "github.com/owner/repo", "{url}");
    }
    for (url, expected) in [
        (
            "https://gitlab.com/g/sub/p/-/releases/v1/x",
            "gitlab.com/g/sub/p",
        ),
        (
            "https://downloads.sourceforge.net/project/p/x.zip",
            "sourceforge.net/p",
        ),
        ("https://www.Example.com:443/a", "example.com"),
        ("https://github.com/only", "github.com"),
    ] {
        assert_eq!(place(url), expected, "{url}");
    }
}

#[test]
fn a_user_name_is_not_the_host() {
    let url = parse("https://github.com@evil.example/owner/repo/x").expect("a URL");
    assert_eq!(url.host, "evil.example");
    assert_eq!(url.flaws(), [Flaw::Odd]);
}

#[test]
fn flaws_are_about_the_address() {
    for (url, expected) in [
        ("https://github.com/a/b/x", vec![]),
        ("http://example.com/x", vec![Flaw::Unencrypted]),
        ("git://example.com/x", vec![Flaw::Unencrypted]),
        ("https://203.0.113.7/x", vec![Flaw::BareAddress]),
        ("https://[2001:db8::1]:8/x", vec![Flaw::BareAddress]),
        (
            "https://gist.githubusercontent.com/u/i/raw/x",
            vec![Flaw::Anyone],
        ),
        ("https://files.catbox.moe/x", vec![Flaw::Anyone]),
        ("https://a.trycloudflare.com/x", vec![Flaw::Temporary]),
        ("https://xn--gthub-cta.com/x", vec![Flaw::Punycode]),
        ("https://github.com/a/b/../../c/d/x", vec![Flaw::Odd]),
        ("https://github.com/a/%2E%2e/x", vec![Flaw::Odd]),
        ("https://github.com/{a,b}/c", vec![Flaw::Odd]),
    ] {
        assert_eq!(parse(url).expect("a URL").flaws(), expected, "{url}");
    }
    assert_eq!(parse("local.patch"), None);
}

#[test]
fn a_home_covers_its_account_or_subdomains_only() {
    let home = |url: &str| parse(url).expect("a URL").place();
    let covers = |a: &str, b: &str| home(a).covers(&home(b));
    assert!(covers(
        "https://www.example.com",
        "https://dl.example.com/x"
    ));
    assert!(covers(
        "https://github.com/o/app",
        "https://github.com/o/app-releases/x"
    ));
    assert!(!covers("https://example.com", "https://notexample.com/x"));
    assert!(!covers("https://dl.example.com", "https://example.com/x"));
    assert!(!covers(
        "https://github.com/o/app",
        "https://github.com/0/app/x"
    ));
    assert!(!covers("https://o.github.io", "https://github.com/o/app/x"));
    assert!(!covers(
        "https://github.com/o/app",
        "https://codeberg.org/o/app/x"
    ));
    let other = home("https://github.com/o/a").other_account(&home("https://github.com/p/a"));
    assert_eq!(other, Some(true));
}
