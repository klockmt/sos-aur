//! Where earlier versions of a recipe downloaded from. The AUR refuses forced
//! pushes, so whoever takes a package over can add to this but not rewrite it.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use crate::git;
use crate::pkgbuild;
use crate::runner::Runner;

use super::download::{judged, places};
use super::url::Place;

const TIMEOUT: Duration = Duration::from_secs(30);
/// shortcut: older versions are not looked at; raise it if a package ever
/// hides a change behind more commits than this.
const COMMITS: &str = "--max-count=500";
/// Marks where one version starts.
const MARK: char = '\u{1}';

/// One commit of the recipe: when, and where its programs came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub date: u64,
    pub places: BTreeSet<Place>,
}

/// The versions of `.SRCINFO`, newest first, those without a program left out.
pub fn past(runner: &dyn Runner, clone_dir: &Path, arch: &str) -> Result<Vec<Version>, String> {
    Ok(versions(&log(runner, clone_dir)?, arch))
}

/// `.SRCINFO` as each commit left it, newest first.
pub(crate) fn texts(runner: &dyn Runner, clone_dir: &Path) -> Result<Vec<String>, String> {
    let log = log(runner, clone_dir)?;
    let patches = log.split(MARK).filter_map(|chunk| chunk.split_once('\n'));
    Ok(patches.map(|(_, patch)| new_side(patch)).collect())
}

fn log(runner: &dyn Runner, clone_dir: &Path) -> Result<String, String> {
    let call = git::call(log_of(clone_dir), false, TIMEOUT);
    let output = runner.run(&call)?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("cannot read the recipe's history: {}", why.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn log_of(clone_dir: &Path) -> Vec<OsString> {
    let log = [
        "log",
        "--first-parent",
        "--no-textconv",
        "--no-ext-diff",
        "--no-color",
        "--patch",
        // A .gitattributes in the recipe can call the file binary.
        "--text",
        // Enough context to show the whole file.
        "--unified=100000",
        "--format=%x01%ct",
        COMMITS,
        "--",
        ".SRCINFO",
    ];
    let at = [OsString::from("-C"), clone_dir.into()];
    at.into_iter().chain(log.map(OsString::from)).collect()
}

fn versions(log: &str, arch: &str) -> Vec<Version> {
    let mut versions: Vec<Version> = log
        .split(MARK)
        .filter_map(|chunk| version(chunk, arch))
        .collect();
    // Whoever commits writes the date, so none counts as older than the one
    // before it.
    let mut newest = 0;
    for version in versions.iter_mut().rev() {
        newest = version.date.max(newest);
        version.date = newest;
    }
    versions
}

fn version(chunk: &str, arch: &str) -> Option<Version> {
    let (date, patch) = chunk.split_once('\n')?;
    let text = new_side(patch);
    let places = places(&judged(&pkgbuild::from_srcinfo(&text, arch).sources));
    let date = date.trim().parse().ok()?;
    (!places.is_empty()).then_some(Version { date, places })
}

/// The file as one commit left it: what its patch keeps or adds.
fn new_side(patch: &str) -> String {
    let hunks = patch.lines().skip_while(|line| !line.starts_with("@@"));
    let kept = hunks.filter_map(|line| line.strip_prefix([' ', '+']));
    kept.map(|line| format!("{line}\n")).collect()
}

/// Whether `place` entered the recipe at `since` or later: the versions naming
/// it, counted back from the newest, start there and an older one does not.
pub fn added_since(versions: &[Version], place: &Place, since: u64) -> bool {
    let naming = |version: &Version| {
        let related = |other: &Place| other.covers(place) || place.covers(other);
        version.places.iter().any(related)
    };
    let run = versions.iter().take_while(|v| naming(v)).count();
    if run == versions.len() && run > 0 {
        return false;
    }
    // None naming it, or none to look at: it has not been seen before.
    run == 0 || versions[run - 1].date >= since
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;
    use crate::runner::SystemRunner;
    use crate::test_fakes::FakeRunner;

    const LOG: &str = "\u{1}300\n\ndiff --git a/.SRCINFO b/.SRCINFO\n--- a/.SRCINFO\n\
        +++ b/.SRCINFO\n@@ -1,3 +1,3 @@\n pkgbase = a\n-\tsource = https://github.com/old/a/x\n\
        +\tsource = https://github.com/new/a/x\n\u{1}900\n\ndiff --git a/.SRCINFO b/.SRCINFO\n\
        new file mode 100644\n--- /dev/null\n+++ b/.SRCINFO\n@@ -0,0 +1,3 @@\n+pkgbase = a\n\
        +\tsource = https://github.com/old/a/x\n\u{1}100\n";

    fn place(url: &str) -> Place {
        crate::origin::url::parse(url).expect("a URL").place()
    }

    fn version(date: u64, urls: &[&str]) -> Version {
        Version {
            date,
            places: urls.iter().map(|url| place(url)).collect(),
        }
    }

    #[test]
    fn gives_each_version_and_no_date_older_than_its_parent() {
        let runner = FakeRunner::answering(0, LOG);
        let found = past(&runner, Path::new("/clone"), "x86_64").expect("history");
        let expected = [
            version(900, &["https://github.com/new/a"]),
            version(900, &["https://github.com/old/a"]),
        ];
        assert_eq!(found, expected);
        let call = &runner.calls()[0];
        assert_eq!(call.program, "git");
        assert!(call.args.contains(&"/clone".into()));
    }

    #[test]
    fn only_a_late_arrival_counts_as_added() {
        let (old, new) = ("https://github.com/old/a", "https://github.com/new/a");
        let versions = [
            version(50, &[new]),
            version(40, &[new]),
            version(10, &[old]),
        ];
        assert!(added_since(&versions, &place(new), 40));
        assert!(!added_since(&versions, &place(new), 41));
        assert!(
            !added_since(&versions[..2], &place(new), 0),
            "it was always there"
        );
        let unseen = place("https://evil.example/x");
        assert!(added_since(&versions, &unseen, 1000), "shown by no version");
        let hosts = [
            version(50, &["https://z.us/a"]),
            version(10, &["https://cdn.z.us/a"]),
        ];
        assert!(!added_since(&hosts, &place("https://z.us/a"), 0));
    }

    #[test]
    fn a_failing_git_is_an_error() {
        let runner = FakeRunner::answering(128, "");
        assert!(past(&runner, Path::new("/clone"), "x86_64").is_err());
    }

    fn git(dir: &Path, args: &[&str]) {
        let setup = ["-c", "user.name=t", "-c", "user.email=t@localhost"];
        let status = std::process::Command::new("git")
            .args(setup)
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status();
        assert!(status.is_ok_and(|status| status.success()), "{args:?}");
    }

    fn commit(dir: &Path, name: &str, content: &str) {
        std::fs::write(dir.join(name), content).expect("write");
        git(dir, &["add", name]);
        git(dir, &["commit", "-q", "-m", name]);
    }

    #[test]
    fn attributes_in_the_recipe_cannot_hide_its_history() {
        for attribute in ["-diff", "binary"] {
            let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
            let repo = dir.path();
            git(repo, &["init", "-q"]);
            let srcinfo = |owner| format!("source = https://github.com/{owner}/a/x\n");
            commit(repo, ".SRCINFO", &srcinfo("old"));
            commit(repo, ".gitattributes", &format!(".SRCINFO {attribute}\n"));
            commit(repo, ".SRCINFO", &srcinfo("new"));
            let found = past(&SystemRunner::from_env(), repo, "x86_64").expect("history");
            let places: Vec<_> = found.iter().map(|version| &version.places).collect();
            let of = |owner| [place(&format!("https://github.com/{owner}/a"))].into();
            assert_eq!(places, [&of("new"), &of("old")], "{attribute}");
        }
    }

    #[test]
    fn a_recipe_with_no_version_to_look_at_has_only_just_named_it() {
        assert!(added_since(&[], &place("https://h.example/x"), 0));
    }
}
