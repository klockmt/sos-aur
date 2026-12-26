//! Who can have put a file under a project's address. On GitHub, GitLab and
//! Codeberg not only the owner can: anyone attaches files, opens pull requests,
//! and the commits of a fork are served under the address of the project.

use super::url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Author {
    /// As far as the address tells, someone with write access.
    Owner,
    /// An attachment or a pull request.
    Anyone,
    /// Named only by a commit, which may be a fork's.
    MaybeFork,
}

/// ```
/// use sos_aur::origin::shared::{Author, author};
/// use sos_aur::origin::url::parse;
/// let url = parse("https://github.com/o/r/files/1/tool").unwrap();
/// assert_eq!(author(&url), Author::Anyone);
/// ```
pub fn author(url: &Url) -> Author {
    let host = url.host.strip_prefix("www.").unwrap_or(&url.host);
    if host.ends_with("user-images.githubusercontent.com") {
        return Author::Anyone;
    }
    let path: Vec<&str> = url.path.iter().map(String::as_str).collect();
    let Some(forge) = forge_of(host) else {
        return Author::Owner;
    };
    if anyones(forge, &path) || pull_reference(&url.fragment) {
        return Author::Anyone;
    }
    let pinned = url.vcs && url.fragment.starts_with("commit=");
    let named = named_by(host, forge, &path).is_some_and(is_commit);
    if pinned || (!url.vcs && named) {
        return Author::MaybeFork;
    }
    Author::Owner
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Forge {
    GitHub,
    GitHubApi,
    GitLab,
    Codeberg,
}

fn forge_of(host: &str) -> Option<Forge> {
    match host {
        "github.com" | "codeload.github.com" | "raw.githubusercontent.com" => Some(Forge::GitHub),
        "api.github.com" => Some(Forge::GitHubApi),
        "gitlab.com" => Some(Forge::GitLab),
        "codeberg.org" => Some(Forge::Codeberg),
        _ => None,
    }
}

/// `refs/pull/…` and `refs/merge-requests/…`, which a clone of the project
/// fetches too.
fn pull_reference(text: &str) -> bool {
    ["pull/", "merge-requests/"]
        .iter()
        .any(|part| text.contains(part))
}

fn anyones(forge: Forge, path: &[&str]) -> bool {
    let referred = path
        .windows(2)
        .any(|pair| pair[0] == "refs" && ["pull", "merge-requests"].contains(&pair[1]));
    let third = |known: &[&str]| path.get(2).is_some_and(|part| known.contains(part));
    referred
        || match forge {
            Forge::GitHub => {
                path.first() == Some(&"user-attachments")
                    || third(&["files", "assets", "pull", "compare"])
            }
            Forge::GitHubApi => path.get(3).is_some_and(|p| ["pulls", "issues"].contains(p)),
            Forge::GitLab => path.contains(&"uploads") || path.contains(&"merge_requests"),
            Forge::Codeberg => {
                path.first() == Some(&"attachments") || third(&["attachments", "pulls"])
            }
        }
}

/// The part of the path that names a tree, a commit or a blob.
fn named_by<'a>(host: &str, forge: Forge, path: &[&'a str]) -> Option<&'a str> {
    match forge {
        Forge::GitHub if host == "raw.githubusercontent.com" => path.get(2).copied(),
        Forge::GitHub if host == "codeload.github.com" => path.get(3).copied(),
        Forge::GitHub => after_marker(path),
        // `repos/o/r/tarball/X` and `repos/o/r/git/blobs/X`.
        Forge::GitHubApi => match path.get(3..)? {
            ["tarball" | "zipball", name, ..] | ["git", "blobs", name] => Some(name),
            _ => None,
        },
        Forge::GitLab => after_dash(path),
        Forge::Codeberg => match path.get(2..)? {
            ["raw" | "media", "commit", name, ..] | ["archive", name] => Some(name),
            _ => None,
        },
    }
}

/// `o/r/archive/X` and the like on github.com.
fn after_marker<'a>(path: &[&'a str]) -> Option<&'a str> {
    let markers = ["archive", "raw", "tarball", "zipball", "commit"];
    let at = path.iter().skip(2).position(|p| markers.contains(p))?;
    path.get(at + 3).copied()
}

/// `group/project/-/archive/X` and the like on gitlab.com.
fn after_dash<'a>(path: &[&'a str]) -> Option<&'a str> {
    let at = path.iter().position(|p| *p == "-")?;
    let known = ["archive", "raw", "commit"].contains(path.get(at + 1)?);
    path.get(at + 2).copied().filter(|_| known)
}

/// A commit id, whole or short, with or without an extension; not a tag that
/// happens to be a number.
fn is_commit(name: &str) -> bool {
    let id = name.split('.').next().unwrap_or(name);
    let hex = id.chars().all(|c| c.is_ascii_hexdigit());
    let mixed = id.contains(|c: char| c.is_ascii_digit()) && id.contains(char::is_alphabetic);
    hex && (id.len() == 40 || ((7..40).contains(&id.len()) && mixed))
}

#[cfg(test)]
#[path = "shared_tests.rs"]
mod tests;
