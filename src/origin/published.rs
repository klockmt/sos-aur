//! A recipe's checksum against the hash GitHub publishes for the same release
//! file. Nothing is downloaded: makepkg verifies what it fetches against the
//! recipe's checksum, so two equal hashes mean the published file.

use super::download::Download;
use super::github::{Release, Releases, Unavailable};
use super::url::Url;

/// A file added later than this after its release was published is pointed out.
const LATE_DAYS: i64 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comparison {
    /// Equal to what `repo` publishes. `late` for a file added long after the
    /// release.
    Same { repo: String, late: bool },
    Differs {
        repo: String,
        tag: String,
        recipe: String,
        published: String,
    },
    /// The release has no such file.
    Absent { repo: String, tag: String },
    /// There is nothing to compare, and why.
    Nothing(String),
    /// There may be, but it could not be asked for.
    Unchecked(String),
}

struct Asset {
    repo: String,
    tag: String,
    name: String,
}

pub fn compare(download: &Download, releases: &Releases) -> Comparison {
    let nothing = |why: &str| Comparison::Nothing(why.into());
    let Some(asset) = asset(&download.url) else {
        return nothing("only files attached to a GitHub release can be compared");
    };
    if asset.tag == "latest" {
        return nothing("the URL asks for whatever release is latest");
    }
    let sha256 = download
        .sums
        .iter()
        .find(|(algorithm, _)| *algorithm == "sha256");
    let Some((_, sum)) = sha256 else {
        return no_sha256(&download.sums);
    };
    match releases.release(&asset.repo, &asset.tag) {
        Ok(release) => against(&release, asset, &sum.to_ascii_lowercase()),
        Err(Unavailable::Missing) => absent(asset),
        Err(Unavailable::Unanswered(why)) => Comparison::Unchecked(why),
    }
}

fn absent(asset: Asset) -> Comparison {
    Comparison::Absent {
        repo: asset.repo,
        tag: asset.tag,
    }
}

fn no_sha256(sums: &[(&str, String)]) -> Comparison {
    let names: Vec<String> = sums.iter().map(|(alg, _)| format!("{alg}sums")).collect();
    Comparison::Nothing(match names.as_slice() {
        [] => "the recipe pins no checksum: whatever the server sends is installed".into(),
        names => format!(
            "GitHub publishes SHA-256 and the recipe has only {}",
            names.join(" and ")
        ),
    })
}

fn against(release: &Release, asset: Asset, sum: &str) -> Comparison {
    let Some(found) = release.assets.iter().find(|found| found.name == asset.name) else {
        return absent(asset);
    };
    let Some(published) = &found.sha256 else {
        let why = "GitHub has no hash for this file, which was uploaded before June 2025";
        return Comparison::Nothing(why.into());
    };
    if published != sum {
        return Comparison::Differs {
            repo: asset.repo,
            tag: asset.tag,
            recipe: sum.into(),
            published: published.clone(),
        };
    }
    let late = days_between(release.published.as_deref(), found.uploaded.as_deref());
    Comparison::Same {
        repo: asset.repo,
        late: late.is_some_and(|days| days > LATE_DAYS),
    }
}

/// `github.com/owner/repo/releases/download/tag/name`; `latest` stands for the
/// tag of `releases/latest/download/name`.
fn asset(url: &Url) -> Option<Asset> {
    let host = url.host.strip_prefix("www.").unwrap_or(&url.host);
    let path: Vec<String> = url.path.iter().map(|segment| decoded(segment)).collect();
    let [owner, repo, releases, rest @ ..] = path.as_slice() else {
        return None;
    };
    if host != "github.com" || releases != "releases" || url.odd {
        return None;
    }
    let (tag, name) = tag_and_name(rest)?;
    Some(Asset {
        repo: format!("{owner}/{repo}"),
        tag,
        name,
    })
}

fn tag_and_name(rest: &[String]) -> Option<(String, String)> {
    match rest {
        [latest, download, name] if latest == "latest" && download == "download" => {
            Some(("latest".into(), name.clone()))
        }
        [download, tag @ .., name] if download == "download" && !tag.is_empty() => {
            Some((tag.join("/"), name.clone()))
        }
        _ => None,
    }
}

fn decoded(segment: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = segment.as_bytes();
    while let Some((first, tail)) = rest.split_first() {
        let hex = (*first == b'%').then(|| tail.get(..2)).flatten();
        let value = hex
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        bytes.push(value.unwrap_or(*first));
        rest = &tail[if value.is_some() { 2 } else { 0 }..];
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Whole days from one `YYYY-MM-DD...` to a later one.
fn days_between(from: Option<&str>, to: Option<&str>) -> Option<i64> {
    Some(day(to?)? - day(from?)?)
}

/// Days since a fixed origin, by the civil calendar.
fn day(stamp: &str) -> Option<i64> {
    let mut parts = stamp.get(..10)?.split('-').map(str::parse::<i64>);
    let (year, month, day) = (
        parts.next()?.ok()?,
        parts.next()?.ok()?,
        parts.next()?.ok()?,
    );
    // Count years from March, so that the leap day comes last.
    let (year, month) = if month < 3 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let leap_days = year / 4 - year / 100 + year / 400;
    Some(year * 365 + leap_days + (month * 153 + 2) / 5 + day)
}

#[cfg(test)]
#[path = "published_tests.rs"]
mod tests;
