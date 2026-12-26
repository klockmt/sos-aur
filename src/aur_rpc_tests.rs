use super::*;
use crate::test_fakes::{FakeRunner, rpc_reply};

fn rpc(runner: &Rc<FakeRunner>, url: &str) -> AurRpc {
    AurRpc::new(runner.clone(), url.into())
}

fn words(runner: &FakeRunner) -> String {
    let call = &runner.calls()[0];
    let words: Vec<_> = call.args.iter().map(|arg| arg.to_string_lossy()).collect();
    words.join(" ")
}

#[test]
fn asks_curl_for_the_names_over_https_only() {
    let runner = Rc::new(FakeRunner::answering(0, &rpc_reply("a", "a", Some("m"), 5)));
    let found = rpc(&runner, "https://aur/rpc")
        .info(&["a", "b+c"])
        .expect("info");
    let expected = AurPackage {
        name: "a".into(),
        base: "a".into(),
        maintainer: Some("m".into()),
        last_modified: 5,
        first_submitted: 1,
    };
    assert_eq!(found, [expected]);
    let sent = words(&runner);
    assert!(sent.starts_with("-q "), "{sent}");
    assert!(sent.contains("--proto =https"), "{sent}");
    assert!(sent.contains("--max-time 20"), "{sent}");
    assert!(
        sent.ends_with("--data-urlencode arg[]=a --data-urlencode arg[]=b+c --url https://aur/rpc"),
        "{sent}"
    );
}

#[test]
fn a_url_that_is_not_https_is_never_fetched() {
    let runner = Rc::new(FakeRunner::default());
    assert!(rpc(&runner, "http://aur.example/rpc").info(&["a"]).is_err());
    assert!(runner.calls().is_empty());
}

#[test]
fn one_request_serves_every_question_about_a_base() {
    let runner = Rc::new(FakeRunner::answering(
        0,
        &rpc_reply("split-a", "split", None, 5),
    ));
    let rpc = rpc(&runner, "https://aur/rpc");
    assert_eq!(rpc.info(&["split-a"]).expect("info").len(), 1);
    let found = rpc.base("split", &["split"]).expect("base");
    assert_eq!(found[0].maintainer, None);
    assert_eq!(runner.calls().len(), 1);
}

#[test]
fn packages_of_another_base_are_not_ours() {
    let runner = Rc::new(FakeRunner::answering(
        0,
        &rpc_reply("firefox", "firefox", None, 5),
    ));
    let rpc = rpc(&runner, "https://aur/rpc");
    assert_eq!(rpc.base("evil", &["evil", "firefox"]), Ok(Vec::new()));
}

#[test]
fn failures_and_odd_answers_are_errors() {
    let good = rpc_reply("a", "a", Some("m"), 5);
    let down = FakeRunner::answering(7, &good);
    assert!(rpc(&Rc::new(down), "https://aur/rpc").info(&["a"]).is_err());
    for bad in [
        String::new(),
        "<html>".into(),
        "{}".into(),
        r#"{"type":"error","error":"too many","results":[]}"#.into(),
        good.replace("\"m\"", "7"),
        good.replace("\"Name\":\"a\",", ""),
        good.replace("\"LastModified\":5", "\"LastModified\":\"x\""),
    ] {
        assert!(parse(bad.as_bytes()).is_err(), "{bad}");
    }
}
