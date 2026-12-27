use std::cell::{Cell, RefCell};
use std::fs;
use std::rc::Rc;

use super::*;
use crate::after::snapshot::grants;
use crate::checks::{ArchiveCheck, Built, CheckError, RecipeCheck};
use crate::private_dir::PrivateDir;
use crate::test_fakes::{FakeBaseline, FakeMakepkg, FakeRecords, FakeRunner, FakeTerminal, report};
use crate::verdict::Severity;

const VERIFY: &str = "--verifysource -Af -Cc";
const PREPARE: &str = "-ofA -C";
const LIST: &str = "--packagelist --ignorearch";
const BUILD: &str = "-feA --noconfirm --noprepare --holdver -c";

/// Answers with a fixed severity and counts how often it ran.
#[derive(Clone)]
struct FakeCheck {
    severity: Option<Severity>,
    runs: Rc<Cell<usize>>,
    /// What the archive check was told the recipe stage said.
    vetted: Rc<RefCell<Vetted>>,
}

impl FakeCheck {
    fn new(severity: Option<Severity>) -> Self {
        Self {
            severity,
            runs: Rc::default(),
            vetted: Rc::default(),
        }
    }

    fn answer(&self) -> Result<Report, CheckError> {
        self.runs.set(self.runs.get() + 1);
        Ok(self
            .severity
            .map_or_else(Report::default, |severity| report(severity, "odd")))
    }
}

impl RecipeCheck for FakeCheck {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn check(&self, _recipe: &Recipe<'_>) -> Result<Report, CheckError> {
        self.answer()
    }
}

impl ArchiveCheck for FakeCheck {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn check(&self, built: &Built<'_>) -> Result<Report, CheckError> {
        self.vetted.replace(built.vetted.clone());
        self.answer()
    }
}

/// A clone directory and a session, with fake makepkg and terminal.
struct Run {
    home: PrivateDir,
    state: PrivateDir,
    session: Session,
    recipe: FakeCheck,
    archive: FakeCheck,
    terminal: FakeTerminal,
    makepkg: FakeMakepkg,
    records: FakeRecords,
    stdout: Vec<u8>,
    baseline: FakeBaseline,
}

impl Run {
    fn new(recipe: Option<Severity>, archive: Option<Severity>) -> Self {
        let home = PrivateDir::create(&std::env::temp_dir()).expect("home");
        let state = PrivateDir::create(&std::env::temp_dir()).expect("state");
        let session = Session::start(state.path(), false).expect("session");
        fs::create_dir(home.path().join("pkg")).expect("clone");
        let listing = format!(
            "{0}/pkg-1-1-any.tar\n{0}/pkg-debug-1-1-any.tar\n",
            home.path().display()
        );
        let package_dir = home.path().to_path_buf();
        Self {
            home,
            state,
            session,
            recipe: FakeCheck::new(recipe),
            archive: FakeCheck::new(archive),
            terminal: FakeTerminal::default(),
            makepkg: FakeMakepkg {
                listing: listing.into_bytes(),
                package_dir,
                ..FakeMakepkg::default()
            },
            records: FakeRecords::default(),
            stdout: Vec::new(),
            baseline: FakeBaseline::default(),
        }
    }

    fn built(&self) {
        fs::write(self.home.path().join("pkg-1-1-any.tar"), "").expect("archive");
    }

    fn call(&mut self, args: &str) -> i32 {
        let args: Vec<OsString> = args.split(' ').map(OsString::from).collect();
        let checks = Checks {
            recipe: vec![Box::new(self.recipe.clone())],
            archive: vec![Box::new(self.archive.clone())],
        };
        let mut gate = Gate {
            session: &self.session,
            checks: &checks,
            records: &self.records,
            runner: &FakeRunner::default(),
            terminal: &mut self.terminal,
            makepkg: &mut self.makepkg,
            baseline: &self.baseline,
        };
        gate.answer(&self.home.path().join("pkg"), &args, &mut self.stdout)
    }

    /// Another `paru` run: a new session, the same clone and store.
    fn again(&mut self) {
        self.state = PrivateDir::create(&std::env::temp_dir()).expect("state");
        self.session = Session::start(self.state.path(), false).expect("session");
        self.terminal.asked.clear();
    }

    fn change_recipe(&self) {
        let path = self.home.path().join("pkg/PKGBUILD");
        fs::write(path, "changed").expect("write");
    }

    fn skips(&self) -> usize {
        self.session.skips().expect("skips").len()
    }
}

#[test]
fn a_clean_package_gets_all_four_calls_and_one_recipe_check() {
    let mut run = Run::new(None, None);
    assert_eq!(
        (run.call(VERIFY), run.call(PREPARE), run.call(LIST)),
        (0, 0, 0)
    );
    run.built();
    assert_eq!(run.call(BUILD), 0);
    assert_eq!(run.makepkg.calls, [VERIFY, PREPARE, LIST, BUILD]);
    assert_eq!(run.recipe.runs.get(), 1);
    assert_eq!(run.stdout, run.makepkg.listing);
    assert_eq!(run.skips(), 0);
}

#[test]
fn the_system_is_noted_once_an_archive_passes_and_not_before() {
    let mut run = Run::new(None, None);
    assert_eq!(
        (run.call(VERIFY), run.call(PREPARE), run.call(LIST)),
        (0, 0, 0)
    );
    assert_eq!(run.baseline.asked.get(), 0, "nothing can be installed yet");
    assert_eq!(run.session.installing().expect("installing"), None);
    run.built();
    assert_eq!(run.call(BUILD), 0);
    assert_eq!(run.baseline.asked.get(), 1);
    let installing = run.session.installing().expect("installing");
    assert_eq!(
        installing,
        Some(["pkg".to_string(), "pkg-debug".to_string()].into())
    );
}

#[test]
fn a_rejected_archive_notes_nothing_and_a_cached_one_notes_at_the_listing() {
    let mut run = Run::new(None, Some(Severity::Dangerous));
    run.built();
    assert_eq!((run.call(VERIFY), run.call(LIST)), (0, 1));
    assert_eq!(run.baseline.asked.get(), 0);
    let mut cached = Run::new(None, None);
    cached.built();
    assert_eq!(cached.call(LIST), 0);
    assert_eq!(cached.baseline.asked.get(), 1);
}

#[test]
fn a_snapshot_that_cannot_be_taken_is_said_and_the_package_goes_on() {
    let mut run = Run::new(None, None);
    run.baseline.broken = true;
    run.built();
    assert_eq!(run.call(LIST), 0);
    let told = run.terminal.told.join("\n");
    assert!(
        told.contains("cannot note the system before the install: no shim"),
        "{told}"
    );
}

#[test]
fn a_dangerous_recipe_never_reaches_makepkg() {
    let mut run = Run::new(Some(Severity::Dangerous), None);
    assert_eq!((run.call(VERIFY), run.call(LIST)), (1, 1));
    assert!(run.makepkg.calls.is_empty());
    assert!(run.stdout.is_empty());
    assert_eq!((run.recipe.runs.get(), run.skips()), (1, 1));
}

#[test]
fn an_accepted_question_is_not_asked_again() {
    let mut run = Run::new(Some(Severity::Suspicious), None);
    run.terminal.answer = Some(true);
    assert_eq!((run.call(VERIFY), run.call(PREPARE)), (0, 0));
    assert_eq!(run.terminal.asked.len(), 1);
}

#[test]
fn the_archive_check_learns_the_recipe_files_and_what_was_said() {
    let mut run = Run::new(Some(Severity::Suspicious), None);
    run.terminal.answer = Some(true);
    fs::write(run.home.path().join("pkg/a.install"), "x").expect("write");
    assert_eq!(run.call(LIST), 0);
    run.built();
    assert_eq!(run.call(BUILD), 0);
    let vetted = run.archive.vetted.borrow();
    assert_eq!(vetted.said.len(), 1);
    assert_eq!(vetted.files.len(), 1, "{:?}", vetted.files);
    assert_eq!(vetted.files[0].0, "a.install");
}

#[test]
fn a_dangerous_archive_is_rejected_after_the_build() {
    let mut run = Run::new(None, Some(Severity::Dangerous));
    assert_eq!(run.call(LIST), 0);
    assert_eq!(run.archive.runs.get(), 0);
    run.built();
    assert_eq!(run.call(BUILD), 1);
    assert_eq!(run.skips(), 1);
}

#[test]
fn a_cached_archive_is_rejected_at_the_listing_when_paru_starts_there() {
    let mut run = Run::new(None, Some(Severity::Dangerous));
    run.built();
    assert_eq!(run.call(LIST), 1);
    assert!(run.stdout.is_empty(), "paru must not learn the path");
    assert_eq!(run.recipe.runs.get(), 1);
}

#[test]
fn a_build_without_a_listing_or_without_archives_is_rejected() {
    let mut unlisted = Run::new(None, None);
    assert_eq!(unlisted.call(BUILD), 1);
    assert!(unlisted.makepkg.calls.is_empty());
    let mut empty = Run::new(None, None);
    assert_eq!((empty.call(LIST), empty.call(BUILD)), (0, 1));
    assert_eq!(empty.skips(), 1);
}

#[test]
fn a_listing_with_anything_extra_rejects_without_telling_paru() {
    let mut run = Run::new(None, None);
    run.makepkg.listing.extend(b"/x/pkg-1-1-any.tar\r\n");
    assert_eq!(run.call(LIST), 1);
    assert!(run.stdout.is_empty());
    assert_eq!(run.skips(), 1);
}

#[test]
fn a_listed_package_the_build_did_not_create_rejects() {
    let mut run = Run::new(None, None);
    let other = run.home.path().join("other-1-1-any.tar");
    run.makepkg
        .listing
        .extend(format!("{}\n", other.display()).bytes());
    assert_eq!(run.call(LIST), 0);
    run.built();
    assert_eq!(run.call(BUILD), 1);
    assert_eq!(run.archive.runs.get(), 0);
}

#[test]
fn the_maintainer_and_origins_are_recorded_only_once_the_archives_pass() {
    let seen = |run: &Run| run.records.stored("pkg").and_then(|r| r.maintainer);
    for (archive, recorded) in [(None, Some("m")), (Some(Severity::Dangerous), None)] {
        let mut run = Run::new(None, archive);
        let dir = run.home.path().join("pkg");
        run.session.record_maintainer(&dir, "m").expect("pending");
        run.call(LIST);
        // The recipe stage, run by the listing, writes what its report says.
        let origins = ["github.com/o/r".to_string()];
        run.session.record_origins(&dir, &origins).expect("pending");
        assert_eq!(seen(&run), None, "nothing built yet");
        run.built();
        run.call(BUILD);
        assert_eq!(seen(&run).as_deref(), recorded);
        let kept = run.records.stored("pkg").map(|record| record.origins);
        assert_eq!(kept.is_some_and(|kept| kept == origins), recorded.is_some());
    }
}

#[test]
fn a_yes_is_not_asked_again_until_the_recipe_changes() {
    let mut run = Run::new(Some(Severity::Suspicious), None);
    run.terminal.answer = Some(true);
    assert_eq!(run.call(VERIFY), 0);
    let answered = run.session.answers().expect("answers");
    let kept = run.records.stored("pkg").expect("record");
    let nothing = grants(&Default::default());
    assert_eq!(answered["pkg"].from, nothing);
    assert_eq!(answered["pkg"].to, grants(&kept));
    run.again();
    run.terminal.answer = Some(false);
    assert_eq!(run.call(VERIFY), 0);
    assert!(run.terminal.asked.is_empty());
    run.again();
    run.change_recipe();
    assert_eq!(run.call(VERIFY), 1);
    assert_eq!(run.terminal.asked.len(), 1);
}

#[test]
fn a_dangerous_block_is_recorded_at_either_stage() {
    let blocked = |run: &Run| run.records.stored("pkg").and_then(|r| r.blocked);
    let mut recipe = Run::new(Some(Severity::Dangerous), None);
    recipe.call(VERIFY);
    let mut archive = Run::new(None, Some(Severity::Dangerous));
    archive.call(LIST);
    archive.built();
    archive.change_recipe();
    archive.call(BUILD);
    for run in [&recipe, &archive] {
        let block = blocked(run).expect("recorded");
        assert_eq!(block.findings.len(), 1);
        let told = run.terminal.told.join("\n");
        assert!(told.contains("sos-aur allow pkg"), "{told}");
    }
    // The digest is the one from before makepkg touched the recipe.
    let now = recipe_digests(&archive.home.path().join("pkg"), &FakeRunner::default());
    let now = now.expect("digests").exact;
    assert_ne!(blocked(&archive).expect("recorded").digest, now);
}

#[test]
fn makepkg_failures_pass_through() {
    let mut run = Run::new(None, None);
    run.makepkg.status = 4;
    assert_eq!((run.call(VERIFY), run.call(LIST)), (4, 4));
    assert_eq!(run.skips(), 0);
}

#[test]
fn broken_session_state_rejects() {
    let mut run = Run::new(None, None);
    fs::remove_dir_all(run.state.path().join("decisions")).expect("break");
    assert_eq!(run.call(VERIFY), 1);
    assert!(run.makepkg.calls.is_empty());
}

#[test]
fn a_listed_file_outside_the_package_directory_rejects() {
    let mut run = Run::new(None, None);
    run.makepkg.package_dir = run.home.path().join("elsewhere");
    assert_eq!(run.call(LIST), 1);
    assert!(run.stdout.is_empty());
    assert_eq!(run.skips(), 1);
}

#[test]
fn a_failed_build_names_a_proxy_it_could_not_reach() {
    let mut run = Run::new(None, None);
    run.makepkg.status = 4;
    run.makepkg.local_proxy = Some("https_proxy");
    assert_eq!(run.call("--verifysource"), 4);
    let told = run.terminal.told.join("\n");
    assert!(
        told.contains("https_proxy points at this machine"),
        "{told}"
    );
}

#[test]
fn a_listed_archive_of_another_package_rejects_before_it_is_read() {
    let mut run = Run::new(None, None);
    run.built();
    run.makepkg.foreign = Some(run.home.path().join("pkg-1-1-any.tar"));
    assert_eq!(run.call(LIST), 1);
    assert!(run.stdout.is_empty());
    assert_eq!(run.archive.runs.get(), 0);
}

#[test]
fn a_linked_archive_or_signature_rejects_and_leaves_the_clone() {
    for name in ["pkg-1-1-any.tar", "pkg-1-1-any.tar.sig"] {
        let mut run = Run::new(None, None);
        let clone = run.home.path().join("pkg");
        run.makepkg.package_dir.clone_from(&clone);
        let listing = format!("{}\n", clone.join("pkg-1-1-any.tar").display());
        run.makepkg.listing = listing.into_bytes();
        std::os::unix::fs::symlink("/etc/passwd", clone.join(name)).expect("link");
        assert_eq!(run.call(LIST), 1, "{name}");
        assert!(fs::symlink_metadata(clone.join(name)).is_err(), "{name}");
        assert_eq!(run.archive.runs.get(), 0);
    }
}

#[test]
fn an_archive_with_a_second_name_rejects() {
    let mut run = Run::new(None, None);
    run.built();
    let archive = run.home.path().join("pkg-1-1-any.tar");
    fs::hard_link(&archive, run.home.path().join("other")).expect("link");
    assert_eq!(run.call(LIST), 1);
    assert_eq!(run.archive.runs.get(), 0);
}

#[test]
fn what_a_build_made_is_published_before_it_is_inspected() {
    let mut run = Run::new(None, None);
    assert_eq!(run.call(LIST), 0);
    assert!(run.makepkg.published.is_empty());
    run.built();
    assert_eq!(run.call(BUILD), 0);
    assert_eq!(run.makepkg.published.len(), 2);
}

#[test]
fn an_archive_swapped_by_a_later_call_is_inspected_again() {
    let mut run = Run::new(None, None);
    assert_eq!(run.call(LIST), 0);
    run.built();
    assert_eq!((run.call(BUILD), run.call(PREPARE)), (0, 0));
    assert_eq!(run.archive.runs.get(), 2);
}

#[test]
fn a_failed_build_names_the_isolation() {
    let mut run = Run::new(None, None);
    run.makepkg.status = 4;
    run.call(VERIFY);
    assert!(run.terminal.told.join("\n").contains("ran isolated"));
    let mut stopped = Run::new(None, None);
    stopped.makepkg.status = 130;
    stopped.call(VERIFY);
    assert!(stopped.terminal.told.is_empty());
}

#[test]
fn only_preparation_calls_do_not_build() {
    let builds_with = |line: &str| {
        let args: Vec<OsString> = line.split(' ').map(OsString::from).collect();
        builds(&args)
    };
    assert!(!builds_with(VERIFY) && !builds_with(PREPARE));
    assert!(builds_with(BUILD));
    assert!(builds_with("--config /etc/makepkg.conf -feA"));
}
