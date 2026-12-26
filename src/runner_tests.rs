use super::*;

fn run(search_path: &str, call: &Call) -> Result<Output, String> {
    SystemRunner::new(search_path.into()).run(call)
}

fn shell(script: &str, seconds: u64) -> Call {
    Call::new("sh", ["-c", script], Duration::from_secs(seconds))
}

#[test]
fn returns_the_status_and_both_streams() {
    let output = run("/usr/bin", &shell("echo out; echo err >&2; exit 3", 10)).expect("run");
    assert_eq!(output.status, 3);
    assert_eq!(output.stdout, b"out\n");
    assert_eq!(output.stderr, b"err\n");
}

#[test]
fn sets_and_removes_variables() {
    let mut call = shell("echo \"$SET-${HOME-gone}\"", 10);
    call.env = vec![("SET".into(), Some("yes".into())), ("HOME".into(), None)];
    assert_eq!(run("/usr/bin", &call).expect("run").stdout, b"yes-gone\n");
}

#[test]
fn a_slow_program_is_killed_even_with_a_child_holding_the_output() {
    let mut call = shell("sleep 20 & sleep 20", 1);
    call.timeout = Duration::from_millis(200);
    let started = Instant::now();
    let error = run("/usr/bin", &call).expect_err("timeout");
    assert!(error.contains("took over"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_killed_program_has_no_status() {
    let error = run("/usr/bin", &shell("kill -9 $$", 10)).expect_err("killed");
    assert!(error.contains("killed"), "{error}");
}

#[test]
fn relative_and_missing_entries_find_nothing() {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    let planted = dir.path().join("tool");
    fs::write(&planted, "#!/bin/sh\n").expect("write");
    assert_eq!(find("".as_ref(), "tool"), None);
    assert_eq!(find(".:relative".as_ref(), "sh"), None);
    // Not executable.
    assert_eq!(find(dir.path().as_os_str(), "tool"), None);
    fs::set_permissions(&planted, fs::Permissions::from_mode(0o755)).expect("chmod");
    assert_eq!(find(dir.path().as_os_str(), "tool"), Some(planted));
    let error = run("", &Call::new("sh", ["-c", ""], POLL)).expect_err("missing");
    assert!(error.contains("not installed"), "{error}");
}

#[test]
fn an_oversized_output_is_refused() {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    let file = dir.path().join("out");
    fs::write(&file, "12345").expect("write");
    assert_eq!(read_capped(&file, 5).expect("fits"), b"12345");
    assert!(read_capped(&file, 4).is_err());
}

fn streamed(call: &Call) -> (Result<Output, String>, Vec<u8>) {
    let mut seen = Vec::new();
    let result = SystemRunner::new("/usr/bin".into())
        .stream(call, &mut |out| out.read_to_end(&mut seen).map(drop));
    (result, seen)
}

#[test]
fn a_stream_is_not_bounded_by_the_output_limit() {
    let call = shell("head -c 20000000 /dev/zero; echo err >&2; exit 3", 30);
    let (result, seen) = streamed(&call);
    let output = result.expect("run");
    assert_eq!((output.status, seen.len()), (3, 20_000_000));
    assert_eq!(output.stderr, b"err\n");
    assert!(output.stdout.is_empty());
}

#[test]
fn a_stream_that_takes_too_long_is_killed() {
    let mut call = shell("exec sleep 20", 1);
    call.timeout = Duration::from_millis(200);
    let started = Instant::now();
    let error = streamed(&call).0.expect_err("timeout");
    assert!(error.contains("took over"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_reader_that_gives_up_ends_the_program() {
    let call = shell("exec cat /dev/zero", 30);
    let started = Instant::now();
    let error = SystemRunner::new("/usr/bin".into())
        .stream(&call, &mut |_| Err(io::Error::other("enough")))
        .expect_err("refused");
    assert_eq!(error, "sh output: enough");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_fake_streams_the_output_it_holds() {
    let fake = crate::test_fakes::FakeRunner::answering(1, "bytes");
    let mut seen = Vec::new();
    let output = fake
        .stream(&shell("", 1), &mut |out| {
            out.read_to_end(&mut seen).map(drop)
        })
        .expect("run");
    assert_eq!((output.status, seen), (1, b"bytes".to_vec()));
}
