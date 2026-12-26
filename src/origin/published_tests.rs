use std::rc::Rc;

use super::*;
use crate::origin::download::Kind;
use crate::origin::github::API;
use crate::origin::url::parse;
use crate::test_fakes::FakeRunner;

const BODY: &str = r#"{"published_at":"2026-01-02T00:00:00Z","assets":[
    {"name":"a b.deb","digest":"sha256:aa","created_at":"2026-01-03T00:00:00Z"},
    {"name":"late.deb","digest":"sha256:aa","created_at":"2026-03-01T00:00:00Z"},
    {"name":"old.deb","digest":null}]}"#;

fn compared(url: &str, sums: &[(&'static str, &str)]) -> (Comparison, usize) {
    let runner = Rc::new(FakeRunner::answering(0, &format!("{BODY}\n200")));
    let download = Download {
        file: "x".into(),
        url: parse(url).expect("a URL"),
        sums: sums
            .iter()
            .map(|(alg, sum)| (*alg, sum.to_string()))
            .collect(),
        kind: Kind::Program,
    };
    let result = compare(&download, &Releases::new(runner.clone(), API.into()));
    (result, runner.calls().len())
}

fn file(name: &str) -> String {
    format!("https://github.com/o/r/releases/download/v1/{name}")
}

#[test]
fn equal_differing_absent_and_unhashed_files() {
    let same = |late| Comparison::Same {
        repo: "o/r".into(),
        late,
    };
    assert_eq!(
        compared(&file("a%20b.deb"), &[("sha256", "AA")]).0,
        same(false)
    );
    assert_eq!(
        compared(&file("late.deb"), &[("sha256", "aa")]).0,
        same(true)
    );
    let differs = compared(&file("late.deb"), &[("sha256", "bb")]).0;
    assert!(matches!(differs, Comparison::Differs { .. }), "{differs:?}");
    let absent = compared(&file("none.deb"), &[("sha256", "aa")]).0;
    assert!(matches!(absent, Comparison::Absent { .. }), "{absent:?}");
    let old = compared(&file("old.deb"), &[("sha256", "aa")]).0;
    assert!(matches!(old, Comparison::Nothing(why) if why.contains("June 2025")));
}

#[test]
fn nothing_is_asked_when_there_is_nothing_to_compare() {
    for (url, sums, why) in [
        (
            "https://h.example/a.deb".into(),
            vec![("sha256", "aa")],
            "GitHub release",
        ),
        (
            "https://github.com/o/r/archive/v1.tar.gz".into(),
            vec![],
            "GitHub release",
        ),
        (
            "https://github.com/o/r/releases/latest/download/a.deb".into(),
            vec![("sha256", "aa")],
            "latest",
        ),
        (file("a.deb"), vec![], "pins no checksum"),
        (
            file("a.deb"),
            vec![("sha512", "aa"), ("b2", "bb")],
            "sha512sums and b2sums",
        ),
    ] {
        let (result, calls) = compared(&url, &sums);
        assert!(
            matches!(&result, Comparison::Nothing(said) if said.contains(why)),
            "{result:?}"
        );
        assert_eq!(calls, 0, "{url}");
    }
}

#[test]
fn counts_days_across_months_and_years() {
    let days = |a, b| days_between(Some(a), Some(b));
    assert_eq!(days("2026-02-28", "2026-03-01"), Some(1));
    assert_eq!(days("2024-02-28", "2024-03-01"), Some(2));
    assert_eq!(days("2025-12-31T23:00:00Z", "2026-01-08"), Some(8));
    assert_eq!(days("soon", "2026-01-08"), None);
}
