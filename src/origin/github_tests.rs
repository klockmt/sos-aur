use super::*;
use crate::test_fakes::FakeRunner;

const BODY: &str = r#"{"published_at":"2026-01-02T03:04:05Z","assets":[
    {"name":"a.deb","digest":"sha256:AB12","created_at":"2026-01-02T03:00:00Z"},
    {"name":"old.deb","digest":null}]}"#;

fn releases(runner: &Rc<FakeRunner>) -> Releases {
    Releases::new(runner.clone(), API.into())
}

fn answering(code: u16, body: &str) -> Rc<FakeRunner> {
    Rc::new(FakeRunner::answering(0, &format!("{body}\n{code}")))
}

#[test]
fn asks_the_fixed_host_once_per_release() {
    let runner = answering(200, BODY);
    let releases = releases(&runner);
    let found = releases.release("o/r", "cli/v1+x").expect("release");
    assert_eq!(found.assets[0].sha256.as_deref(), Some("ab12"));
    assert_eq!(found.assets[1].sha256, None);
    assert_eq!(releases.release("o/r", "cli/v1+x"), Ok(found));
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    let args: Vec<_> = calls[0].args.iter().map(|a| a.to_string_lossy()).collect();
    assert_eq!(args[0], "-q");
    assert_eq!(
        args.last().expect("url"),
        "https://api.github.com/repos/o/r/releases/tags/cli%2Fv1+x"
    );
    // No redirect is followed and nobody is named.
    assert!(
        !args
            .iter()
            .any(|a| a == "--location" || a == "-L" || a == "--netrc")
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--proto" && w[1] == "=https")
    );
}

#[test]
fn a_recipe_cannot_pick_another_path_or_host() {
    let runner = answering(200, BODY);
    for (repo, tag) in [
        ("o", "v"),
        ("o/r/x", "v"),
        ("o/..", "v"),
        ("o/r?x", "v"),
        ("o/r", ".."),
        ("o/r", "a/../b"),
        ("o/r", ""),
    ] {
        let answer = releases(&runner).release(repo, tag);
        assert!(
            matches!(answer, Err(Unavailable::Unanswered(_))),
            "{repo} {tag}"
        );
    }
    assert!(runner.calls().is_empty());
}

#[test]
fn every_failure_says_why_there_is_nothing_to_compare() {
    assert_eq!(
        releases(&answering(404, "{}")).release("o/r", "v"),
        Err(Unavailable::Missing)
    );
    for (runner, why) in [
        (answering(403, "{}"), "limit"),
        (answering(429, "{}"), "limit"),
        (answering(301, "{}"), "renamed"),
        (answering(500, ""), "HTTP 500"),
        (answering(200, "<html>"), "bad JSON"),
        (answering(200, "{}"), "expected a list"),
        (Rc::new(FakeRunner::answering(7, "")), "no answer"),
        (
            Rc::new(FakeRunner::replying([Err("curl is not installed".into())])),
            "not installed",
        ),
    ] {
        match releases(&runner).release("o/r", "v") {
            Err(Unavailable::Unanswered(said)) => assert!(said.contains(why), "{said}"),
            other => panic!("{why}: {other:?}"),
        }
    }
}

#[test]
fn a_used_up_limit_is_not_asked_about_again() {
    let body = r#"{"message":"API rate limit exceeded"}"#;
    for (code, body, calls) in [(403, body, 1), (429, "", 1), (403, "{}", 2), (500, "", 2)] {
        let runner = answering(code, body);
        let releases = releases(&runner);
        assert!(releases.release("o/r", "v1").is_err());
        assert!(releases.release("o/r", "v2").is_err());
        assert_eq!(runner.calls().len(), calls, "{code} {body}");
    }
}
