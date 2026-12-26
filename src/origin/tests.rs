//! The whole check over a recipe on disk. bash is the real one, which only
//! parses; pacman, git and GitHub are stood in for.

use std::cell::RefCell;
use std::fs;

use super::*;
use crate::aur_rpc::AurRpc;
use crate::origin::github::API;
use crate::private_dir::PrivateDir;
use crate::record::Record;
use crate::runner::{Call, Output, SystemRunner};
use crate::test_fakes::{FakeRecords, rpc_reply};
use crate::verdict::Verdict;

/// One old version of the recipe, naming every host these tests download from.
const HISTORY: &str = "\u{1}100\n@@ -0,0 +1,3 @@\n\
    +source = https://github.com/o/tool/x\n\
    +source = https://h.example/x\n\
    +source = https://203.0.113.9/x\n\
    +source = https://evil.example/x\n";

/// pacman knows no package, the AUR says the package is old, and GitHub
/// publishes `published` for `tool.deb`.
struct FakeOutside {
    bash: SystemRunner,
    published: &'static str,
    calls: RefCell<Vec<&'static str>>,
}

impl Runner for FakeOutside {
    fn run(&self, call: &Call) -> Result<Output, String> {
        self.calls.borrow_mut().push(call.program);
        let says = |status, stdout: String| {
            Ok(Output {
                status,
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            })
        };
        match call.program {
            "bash" => self.bash.run(call),
            "pacman" => says(0, String::new()),
            "git" => says(0, HISTORY.into()),
            "curl" if call.args.iter().any(|a| a == "type=info") => {
                says(0, rpc_reply("tool-bin", "tool-bin", Some("m"), 1))
            }
            "curl" => says(
                0,
                format!(
                    r#"{{"assets":[{{"name":"tool.deb","digest":"sha256:{}"}}]}}{}"#,
                    self.published, "\n200"
                ),
            ),
            other => Err(format!("unexpected {other}")),
        }
    }
}

const URL: &str = "https://github.com/o/tool/releases/download/v1/tool.deb";

fn pkgbuild(url: &str, sum: &str) -> String {
    format!(
        "pkgname=tool-bin\nurl=https://github.com/o/tool\narch=(x86_64)\n\
         source=('{url}')\nsha256sums=('{sum}')\n"
    )
}

struct Checked {
    report: Report,
    calls: Vec<&'static str>,
}

impl Checked {
    fn ids(&self) -> Vec<&str> {
        self.report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    fn notes(&self) -> String {
        let notes = self.report.notices.iter().map(|n| n.message.as_str());
        notes.collect::<Vec<_>>().join("\n")
    }
}

fn checked(files: &[(&str, &str)], published: &'static str, record: Record) -> Checked {
    checked_as("tool-bin", files, published, record)
}

fn checked_as(
    base: &str,
    files: &[(&str, &str)],
    published: &'static str,
    record: Record,
) -> Checked {
    let dir = PrivateDir::create(&std::env::temp_dir()).expect("dir");
    for (name, content) in files {
        fs::write(dir.path().join(name), content).expect("write");
    }
    let outside = Rc::new(FakeOutside {
        bash: SystemRunner::from_env(),
        published,
        calls: RefCell::default(),
    });
    let records = Rc::new(FakeRecords::default());
    records.save(base, &record).expect("save");
    let origin = Origin {
        runner: outside.clone(),
        rpc: Rc::new(AurRpc::new(outside.clone(), "https://aur/rpc".into())),
        records,
        releases: Releases::new(outside.clone(), API.into()),
        now: 1 << 40,
    };
    let recipe = Recipe {
        clone_dir: dir.path(),
        package_base: base,
    };
    let report = origin.check(&recipe).expect("checked");
    let calls = outside.calls.borrow().clone();
    Checked { report, calls }
}

fn srcinfo(url: &str) -> String {
    format!("pkgbase = tool-bin\n\tsource = {url}\n\tsha256sums = aa\n")
}

#[test]
fn an_equal_hash_is_a_note_that_claims_no_more_than_that() {
    let files = [
        ("PKGBUILD", &*pkgbuild(URL, "aa")),
        (".SRCINFO", &srcinfo(URL)),
    ];
    let found = checked(&files, "aa", Record::default());
    assert_eq!(found.report.verdict(), Verdict::Clean, "{:?}", found.report);
    let notes = found.notes();
    assert!(
        notes.contains("nothing independent of the recipe confirms"),
        "{notes}"
    );
    assert!(notes.contains("tool.deb: same SHA-256 as github.com/o/tool publishes"));
    assert!(notes.contains("does not make it safe"));
    assert_eq!(found.report.origins, ["github.com/o/tool"]);
}

#[test]
fn a_differing_hash_is_dangerous() {
    let found = checked(
        &[("PKGBUILD", &pkgbuild(URL, "aa"))],
        "bb",
        Record::default(),
    );
    assert_eq!(found.report.verdict(), Verdict::Dangerous);
    assert_eq!(found.ids(), ["hash-differs"]);
}

#[test]
fn a_srcinfo_showing_another_origin_does_not_decide() {
    let evil = "https://evil.example/tool.deb";
    let files = [
        ("PKGBUILD", &*pkgbuild(evil, "aa")),
        (".SRCINFO", &srcinfo(URL)),
    ];
    let found = checked(&files, "aa", Record::default());
    assert_eq!(found.ids(), ["origin-srcinfo", "origin-outside-home"]);
    assert!(found.report.findings[0].message.contains("evil.example"));
    // Nothing was compared with what .SRCINFO claims.
    assert!(!found.notes().contains("same SHA-256"));
}

#[test]
fn what_the_pkgbuild_does_not_tell_is_said_and_never_matched() {
    let text = format!("{}_x=$(id)\n", pkgbuild(URL, "aa"));
    let files = [("PKGBUILD", &*text), (".SRCINFO", &srcinfo(URL))];
    let found = checked(&files, "aa", Record::default());
    assert_eq!(found.ids(), ["origin-unreadable"]);
    assert!(found.notes().is_empty(), "{}", found.notes());
}

#[test]
fn a_move_after_an_accepted_version_is_asked_about() {
    let record = Record {
        origins: vec!["github.com/was/tool".into()],
        ..Record::default()
    };
    let found = checked(&[("PKGBUILD", &pkgbuild(URL, "aa"))], "aa", record);
    assert_eq!(found.ids(), ["origin-changed"]);
    let calls = &found.calls;
    assert!(
        !calls.contains(&"git") && !calls.contains(&"pacman"),
        "{calls:?}"
    );
}

#[test]
fn a_recipe_that_compiles_its_sources_hears_nothing() {
    let text = "pkgname=tool\nurl=https://h\narch=(x86_64)\n\
                source=(http://h/tool-1.tar.gz)\nsha256sums=(SKIP)\nbuild() { :; }\n";
    let found = checked_as("tool", &[("PKGBUILD", text)], "aa", Record::default());
    assert_eq!(found.report, Report::default());
    assert_eq!(found.calls, ["bash", "bash"]);
}

#[test]
fn a_bad_address_is_asked_about_unless_a_strong_checksum_covers_http() {
    // url= names no repository, so only the address itself is judged.
    let at = |url: &str, sum: &str| {
        pkgbuild(url, sum).replace("https://github.com/o/tool\n", "https://h.example\n")
    };
    let pinned = at("http://h.example/tool.deb", "aa");
    let found = checked(&[("PKGBUILD", &pinned)], "aa", Record::default());
    assert_eq!(found.ids(), Vec::<&str>::new());
    let unpinned = at("http://203.0.113.9/tool.deb", "SKIP");
    let found = checked(&[("PKGBUILD", &unpinned)], "aa", Record::default());
    assert_eq!(found.ids(), ["origin-unencrypted", "origin-address"]);
    assert!(found.notes().contains("pins no checksum") || found.notes().contains("GitHub release"));
}

#[test]
fn a_signature_is_reported_as_what_it_is() {
    let text = "pkgname=tool-bin\nvalidpgpkeys=(ABCD)\n\
                source=(https://h.example/tool.deb{,.asc})\nsha256sums=(aa SKIP)\n";
    let found = checked(&[("PKGBUILD", text)], "aa", Record::default());
    assert!(
        found.notes().contains("a key the recipe chose"),
        "{}",
        found.notes()
    );
    assert_eq!(found.report.origins, ["h.example", "key:ABCD"]);
}

#[test]
fn a_missing_pkgbuild_is_not_silence() {
    let found = checked(&[(".SRCINFO", &srcinfo(URL))], "aa", Record::default());
    assert_eq!(found.ids(), ["origin-unreadable"]);
}

#[test]
fn a_file_anyone_could_add_to_the_project_is_asked_about() {
    let attached = "https://github.com/o/tool/files/123/tool.deb";
    let files = [("PKGBUILD", &*pkgbuild(attached, "aa"))];
    let found = checked(&files, "aa", Record::default());
    assert_eq!(found.ids(), ["origin-upload"]);
}

#[test]
fn a_bare_commit_is_noted_as_possibly_a_forks() {
    let commit = "1a2b3c4d5e1a2b3c4d5e1a2b3c4d5e1a2b3c4d5e";
    for url in [
        format!("https://github.com/o/tool/archive/{commit}.tar.gz"),
        format!("git+https://github.com/o/tool#commit={commit}"),
    ] {
        let files = [("PKGBUILD", &*pkgbuild(&url, "SKIP"))];
        let found = checked(&files, "aa", Record::default());
        assert_eq!(found.ids(), Vec::<&str>::new(), "{url}");
        let notes = found.notes();
        assert!(
            notes.contains("anybody's fork of github.com/o/tool"),
            "{notes}"
        );
    }
}

#[test]
fn a_payload_named_like_a_picture_is_still_judged() {
    let files = [("PKGBUILD", &*pkgbuild("https://evil.example/x.png", "aa"))];
    let found = checked(&files, "aa", Record::default());
    assert_eq!(found.ids(), ["origin-outside-home"]);
    let notes = found.notes();
    assert!(notes.contains("x.png: not compared"), "{notes}");
}

#[test]
fn a_place_only_data_comes_from_is_named() {
    let text = pkgbuild(URL, "aa")
        .replace("source=(", "source=(https://evil.example/x.png ")
        .replace("sha256sums=(", "sha256sums=(SKIP ");
    let found = checked(&[("PKGBUILD", &text)], "aa", Record::default());
    let notes = found.notes();
    assert!(
        notes.contains("data by name, from evil.example, which no program comes from: x.png"),
        "{notes}"
    );
}
