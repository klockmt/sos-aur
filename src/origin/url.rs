//! Where a download URL really goes, and what is wrong with going there.

use std::fmt;
use std::net::IpAddr;

use super::shared::{Author, author};

/// The account or host a file comes from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    /// A project on a forge, lower case: `github.com` and `owner/repo`.
    Repo { forge: &'static str, path: String },
    /// Any other host, without `www.`.
    Host(String),
}

impl fmt::Display for Place {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Repo { forge, path } => write!(formatter, "{forge}/{path}"),
            Self::Host(host) => formatter.write_str(host),
        }
    }
}

impl Place {
    fn account(&self) -> Option<(&str, &str)> {
        match self {
            Self::Repo { forge, path } => Some((*forge, path.split('/').next()?)),
            Self::Host(_) => None,
        }
    }

    /// Whether a recipe or package naming `self` as home names `download` too:
    /// the same project or account, or the host and its subdomains.
    pub fn covers(&self, download: &Place) -> bool {
        match (self, download) {
            (Self::Host(home), Self::Host(host)) => {
                host == home || host.ends_with(&format!(".{home}"))
            }
            _ => self == download || self.other_account(download) == Some(false),
        }
    }

    /// `Some(true)` for two accounts of one forge.
    pub fn other_account(&self, download: &Place) -> Option<bool> {
        let (forge, owner) = self.account()?;
        let (other_forge, other_owner) = download.account()?;
        (forge == other_forge).then_some(owner != other_owner)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// Without the version control prefix: `https` for `git+https`.
    pub scheme: String,
    pub host: String,
    pub path: Vec<String>,
    pub vcs: bool,
    /// What follows `#`, which tells makepkg what to check out.
    pub fragment: String,
    /// What makes the URL say one thing and fetch maybe another.
    pub odd: bool,
}

const VCS: [&str; 5] = ["git", "svn", "hg", "bzr", "fossil"];

/// `None` for a file the recipe ships itself.
pub fn parse(text: &str) -> Option<Url> {
    let (protocol, rest) = text.split_once("://")?;
    let protocol = protocol.to_ascii_lowercase();
    let (vcs, scheme) = split_vcs(&protocol);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    // What precedes the last `@` is a user name, however much it looks like a host.
    let (user, address) = authority.rsplit_once('@').unwrap_or(("", authority));
    let tail = &tail[..tail.find(['?', '#']).unwrap_or(tail.len())];
    let path = segments(tail);
    let host = host_of(address);
    let odd = !user.is_empty() || host.is_empty() || rewritten(rest, tail, &path);
    let fragment = fragment_of(rest).into();
    Some(Url {
        scheme: scheme.into(),
        host,
        path,
        vcs,
        fragment,
        odd,
    })
}

/// What follows `#`, up to a `?`.
fn fragment_of(rest: &str) -> &str {
    let after = rest.split_once('#').map_or("", |(_, fragment)| fragment);
    after.split('?').next().unwrap_or_default()
}

/// Whether the protocol is a version control one, and what carries it.
fn split_vcs(protocol: &str) -> (bool, &str) {
    match protocol.split_once('+') {
        Some((_, carrier)) => (true, carrier),
        None => (VCS.contains(&protocol), protocol),
    }
}

fn segments(path: &str) -> Vec<String> {
    let filled = path.split('/').filter(|segment| !segment.is_empty());
    filled.map(String::from).collect()
}

/// curl removes dot segments and expands braces and brackets.
fn rewritten(rest: &str, tail: &str, path: &[String]) -> bool {
    path.iter().any(|segment| is_dots(segment))
        || rest.contains(['{', '}', '\\', ' '])
        || tail.contains('[')
}

fn is_dots(segment: &str) -> bool {
    let decoded = segment.to_ascii_lowercase().replace("%2e", ".");
    decoded == "." || decoded == ".."
}

fn host_of(address: &str) -> String {
    let host = match address.strip_prefix('[') {
        Some(six) => six.split(']').next().unwrap_or_default(),
        None => address.split(':').next().unwrap_or_default(),
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

impl Url {
    pub fn place(&self) -> Place {
        let host = self.host.strip_prefix("www.").unwrap_or(&self.host);
        let found = match host {
            "github.com" | "codeload.github.com" | "raw.githubusercontent.com" => {
                self.project("github.com", 0)
            }
            "api.github.com" if self.path.first().is_some_and(|s| s == "repos") => {
                self.project("github.com", 1)
            }
            "codeberg.org" => self.project("codeberg.org", 0),
            "bitbucket.org" => self.project("bitbucket.org", 0),
            "gitlab.com" => self.gitlab_project(),
            "sourceforge.net" | "downloads.sourceforge.net" | "master.dl.sourceforge.net" => {
                self.sourceforge_project()
            }
            _ => None,
        };
        found.unwrap_or_else(|| Place::Host(host.into()))
    }

    /// The `owner/repo` that starts at segment `at`.
    fn project(&self, forge: &'static str, at: usize) -> Option<Place> {
        let parts = self.path.get(at..at + 2)?;
        let path = parts.join("/").to_ascii_lowercase();
        let path = path.strip_suffix(".git").map(String::from).unwrap_or(path);
        Some(Place::Repo { forge, path })
    }

    fn sourceforge_project(&self) -> Option<Place> {
        let named = matches!(self.path.first()?.as_str(), "project" | "projects");
        let name = self.path.get(usize::from(named))?;
        Some(Place::Repo {
            forge: "sourceforge.net",
            path: name.to_ascii_lowercase(),
        })
    }

    /// GitLab nests groups; what follows `-` is not part of the project.
    fn gitlab_project(&self) -> Option<Place> {
        let end = self.path.iter().position(|s| s == "-" || s == "uploads");
        let parts = &self.path[..end.unwrap_or(self.path.len().min(2))];
        (parts.len() >= 2 && parts[0] != "api").then(|| Place::Repo {
            forge: "gitlab.com",
            path: parts
                .join("/")
                .trim_end_matches(".git")
                .to_ascii_lowercase(),
        })
    }
}

/// A reason not to trust what a URL delivers, whoever it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Flaw {
    Unencrypted,
    BareAddress,
    Shortener,
    Anyone,
    /// An attachment or a pull request, on a project's own address.
    Upload,
    Temporary,
    Punycode,
    Odd,
}

const SHORTENERS: [&str; 11] = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
    "t.ly",
];
/// Hosts where anybody can put a file, at an address that names no project.
const ANYONE: [&str; 17] = [
    "gist.github.com",
    "gist.githubusercontent.com",
    "pastebin.com",
    "paste.rs",
    "paste.ee",
    "hastebin.com",
    "transfer.sh",
    "0x0.st",
    "catbox.moe",
    "temp.sh",
    "mega.nz",
    "mediafire.com",
    "dropbox.com",
    "dropboxusercontent.com",
    "drive.google.com",
    "cdn.discordapp.com",
    "ipfs.io",
];
/// Names that point at whoever holds them today.
const TEMPORARY: [&str; 7] = [
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "duckdns.org",
    "loca.lt",
    "serveo.net",
    "onion",
];

impl Url {
    /// ```
    /// use sos_aur::origin::url::{Flaw, parse};
    /// let url = parse("http://bit.ly/x").unwrap();
    /// assert_eq!(url.flaws(), [Flaw::Unencrypted, Flaw::Shortener]);
    /// ```
    pub fn flaws(&self) -> Vec<Flaw> {
        let host = self.host.strip_prefix("www.").unwrap_or(&self.host);
        let punycode = host.split('.').any(|label| label.starts_with("xn--"));
        let found = [
            (
                Flaw::Unencrypted,
                !["https", "ssh"].contains(&self.scheme.as_str()),
            ),
            (Flaw::BareAddress, host.parse::<IpAddr>().is_ok()),
            (Flaw::Shortener, SHORTENERS.contains(&host)),
            (Flaw::Anyone, under(host, &ANYONE)),
            (Flaw::Upload, author(self) == Author::Anyone),
            (Flaw::Temporary, under(host, &TEMPORARY)),
            (Flaw::Punycode, punycode),
            (Flaw::Odd, self.odd),
        ];
        let present = found.into_iter().filter(|(_, present)| *present);
        present.map(|(flaw, _)| flaw).collect()
    }
}

/// Whether `host` is one of `domains` or lies under one.
fn under(host: &str, domains: &[&str]) -> bool {
    domains
        .iter()
        .any(|name| host == *name || host.ends_with(&format!(".{name}")))
}

#[cfg(test)]
#[path = "url_tests.rs"]
mod tests;
