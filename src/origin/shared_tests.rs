use super::*;
use crate::origin::url::parse;

fn of(url: &str) -> Author {
    author(&parse(url).expect("a URL"))
}

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

#[test]
fn attachments_and_pull_requests_are_anyones() {
    for url in [
        "https://github.com/o/r/files/123/tool.tar.gz",
        "https://github.com/o/r/assets/1/0a1b",
        "https://github.com/user-attachments/files/1/tool.zip",
        "https://user-images.githubusercontent.com/1/2.bin",
        "https://github.com/o/r/pull/3.patch",
        "https://github.com/o/r/compare/main...x:y.diff",
        "https://github.com/o/r/archive/refs/pull/3/head.tar.gz",
        "https://raw.githubusercontent.com/o/r/refs/pull/3/head/tool",
        "https://codeload.github.com/o/r/tar.gz/refs/pull/3/merge",
        "https://api.github.com/repos/o/r/pulls/3",
        "git+https://github.com/o/r#tag=refs/pull/3/head",
    ] {
        assert_eq!(of(url), Author::Anyone, "{url}");
    }
}

#[test]
fn the_same_on_gitlab_and_codeberg() {
    for url in [
        "https://gitlab.com/g/p/uploads/0a1b/tool.tar.gz",
        "https://gitlab.com/-/project/5/uploads/0a1b/tool",
        "https://gitlab.com/g/p/-/merge_requests/3.patch",
        "https://codeberg.org/attachments/0a1b",
        "https://codeberg.org/o/r/attachments/0a1b",
        "https://codeberg.org/o/r/pulls/3.patch",
        "git+https://gitlab.com/g/p#commit=refs/merge-requests/3/head",
    ] {
        assert_eq!(of(url), Author::Anyone, "{url}");
    }
}

#[test]
fn a_bare_commit_may_be_a_forks() {
    for url in [
        format!("https://github.com/o/r/archive/{SHA}.tar.gz"),
        format!("https://github.com/o/r/raw/{SHA}/tool"),
        format!("https://github.com/o/r/commit/{SHA}.patch"),
        format!("https://github.com/o/r/tarball/{SHA}"),
        format!("https://raw.githubusercontent.com/o/r/{SHA}/tool"),
        format!("https://codeload.github.com/o/r/tar.gz/{SHA}"),
        format!("https://api.github.com/repos/o/r/git/blobs/{SHA}"),
        "https://github.com/o/r/archive/1a2b3c4.zip".into(),
        format!("https://gitlab.com/g/p/-/archive/{SHA}/p.tar.gz"),
        format!("https://codeberg.org/o/r/archive/{SHA}.tar.gz"),
        format!("https://codeberg.org/o/r/raw/commit/{SHA}/tool"),
        format!("git+https://github.com/o/r.git#commit={SHA}"),
        "git+https://github.com/o/r.git?signed#commit=1a2b3c4".into(),
    ] {
        assert_eq!(of(&url), Author::MaybeFork, "{url}");
    }
}

#[test]
fn what_takes_write_access_is_the_owners() {
    for url in [
        "https://github.com/o/r/releases/download/v1/tool",
        "https://github.com/o/r/releases/download/1234567/tool",
        "https://github.com/o/r/archive/refs/tags/v1.tar.gz",
        "https://github.com/o/r/archive/v1.2.3.tar.gz",
        "https://github.com/o/r/archive/20260101.tar.gz",
        "https://raw.githubusercontent.com/o/r/main/tool",
        "git+https://github.com/o/r#tag=v1",
        "git+https://github.com/o/r",
        "https://example.org/o/r/files/1/x",
        "https://gitlab.com/g/p/-/releases/v1/downloads/tool",
    ] {
        assert_eq!(of(url), Author::Owner, "{url}");
    }
}
