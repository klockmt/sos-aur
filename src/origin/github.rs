//! The SHA-256 GitHub publishes for each file of a release, asked with one
//! request per release through curl.
//!
//! This is the only host contacted about a recipe, and it is fixed: of the
//! forges, only GitHub computes and publishes a hash per file. Redirects are not
//! followed, and nothing about the user is sent.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use serde_json::Value;

use crate::aur_urls::{Transport, transport};
use crate::runner::{Call, Runner};

pub const API: &str = "https://api.github.com";

/// Above curl's own limit, which reports better.
const TIMEOUT: Duration = Duration::from_secs(20);
const CURL: [&str; 18] = [
    // First, or curl reads the user's .curlrc before it gets here.
    "-q",
    "--silent",
    "--show-error",
    "--globoff",
    "--max-time",
    "10",
    "--connect-timeout",
    "5",
    "--max-filesize",
    "4194304",
    "--user-agent",
    "sos-aur",
    "--header",
    "Accept: application/vnd.github+json",
    "--header",
    "X-GitHub-Api-Version: 2022-11-28",
    "--write-out",
    "\n%{http_code}",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    /// `None` for files uploaded before GitHub computed hashes (June 2025).
    pub sha256: Option<String>,
    /// `YYYY-MM-DD...`
    pub uploaded: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub published: Option<String>,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unavailable {
    /// GitHub says there is no such release.
    Missing,
    /// No answer to compare with, and why.
    Unanswered(String),
}

type Answer = Result<Rc<Release>, Unavailable>;

const LIMIT: &str =
    "GitHub's limit of requests without an account is used up; it resets within an hour";

pub struct Releases {
    runner: Rc<dyn Runner>,
    api: String,
    seen: RefCell<HashMap<String, Answer>>,
    /// Set once GitHub refuses for asking too much: asking on only makes it
    /// last longer.
    spent: Cell<bool>,
}

impl Releases {
    pub fn new(runner: Rc<dyn Runner>, api: String) -> Self {
        Self {
            runner,
            api,
            seen: RefCell::default(),
            spent: Cell::default(),
        }
    }

    /// The release tagged `tag` of `repo`, which is `owner/name`.
    pub fn release(&self, repo: &str, tag: &str) -> Answer {
        let path = path(repo, tag).map_err(Unavailable::Unanswered)?;
        if let Some(known) = self.seen.borrow().get(&path) {
            return known.clone();
        }
        if self.spent.get() {
            return Err(Unavailable::Unanswered(LIMIT.into()));
        }
        let answer = self.ask(&format!("{}{path}", self.api));
        self.seen.borrow_mut().insert(path, answer.clone());
        answer
    }

    fn ask(&self, url: &str) -> Answer {
        let unanswered = Unavailable::Unanswered;
        let call = call(url).map_err(unanswered)?;
        let output = self.runner.run(&call).map_err(unanswered)?;
        if output.status != 0 {
            let why = String::from_utf8_lossy(&output.stderr);
            return Err(unanswered(format!("no answer from GitHub: {}", why.trim())));
        }
        // `--write-out` puts the status on a line of its own at the end.
        let text = String::from_utf8_lossy(&output.stdout);
        let (body, code) = text.rsplit_once('\n').unwrap_or(("", &text));
        let limited = code.trim() == "429" || (code.trim() == "403" && body.contains("rate limit"));
        self.spent.set(self.spent.get() || limited);
        answer(code.trim(), body)
    }
}

fn answer(code: &str, body: &str) -> Answer {
    let why = match code {
        "200" => return parse(body).map(Rc::new).map_err(Unavailable::Unanswered),
        "404" => return Err(Unavailable::Missing),
        "403" | "429" => LIMIT,
        "301" | "302" | "307" => "GitHub says the repository was renamed or moved",
        other => {
            let why = format!("GitHub answered HTTP {other}");
            return Err(Unavailable::Unanswered(why));
        }
    };
    Err(Unavailable::Unanswered(why.into()))
}

fn call(url: &str) -> Result<Call, String> {
    let protocol = match transport(url)? {
        Transport::Https => ["--proto", "=https", "--noproxy", ""],
        Transport::Loopback => ["--proto", "=http", "--noproxy", "*"],
    };
    let args = CURL.into_iter().chain(protocol).chain(["--url", url]);
    Ok(Call::new("curl", args, TIMEOUT))
}

/// The API path, refusing names that would point somewhere else.
fn path(repo: &str, tag: &str) -> Result<String, String> {
    let named = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    // Dots alone would climb the path.
    let part = |part: &str| !part.trim_matches('.').is_empty() && part.chars().all(named);
    let parts: Vec<&str> = repo.split('/').collect();
    if parts.len() != 2 || !parts.iter().all(|p| part(p)) {
        return Err(format!("{repo:?} is not owner/name"));
    }
    if tag.is_empty() || tag.split('/').any(|part| part == "." || part == "..") {
        return Err(format!("{tag:?} is not a tag name"));
    }
    let encoded: String = tag.bytes().map(encode).collect();
    Ok(format!("/repos/{repo}/releases/tags/{encoded}"))
}

fn encode(byte: u8) -> String {
    if byte.is_ascii_alphanumeric() || b"-_.~+".contains(&byte) {
        return char::from(byte).to_string();
    }
    format!("%{byte:02X}")
}

fn parse(body: &str) -> Result<Release, String> {
    let value: Value =
        serde_json::from_str(body).map_err(|error| format!("GitHub sent bad JSON: {error}"))?;
    let assets = value["assets"]
        .as_array()
        .ok_or_else(|| format!("assets {}, expected a list", value["assets"]))?;
    let text = |value: &Value| value.as_str().map(String::from);
    let asset = |found: &Value| {
        Some(Asset {
            name: text(&found["name"])?,
            sha256: found["digest"]
                .as_str()
                .and_then(|digest| digest.strip_prefix("sha256:"))
                .map(str::to_ascii_lowercase),
            uploaded: text(&found["created_at"]),
        })
    };
    Ok(Release {
        published: text(&value["published_at"]),
        assets: assets.iter().filter_map(asset).collect(),
    })
}

#[cfg(test)]
#[path = "github_tests.rs"]
mod tests;
