//! git on a recipe: nothing from the system, the user's configuration or the
//! environment, no hooks, no submodules, no prompts, and no transport but
//! HTTPS (plain HTTP only when the AUR is on this machine).

use std::env;
use std::ffi::OsString;
use std::time::Duration;

use crate::runner::Call;

const HARDENING: [&str; 4] = [
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "submodule.recurse=false",
    "protocol.allow=never",
];

/// ```
/// use std::time::Duration;
/// let call = sos_aur::git::call(["status"], false, Duration::from_secs(5));
/// assert_eq!(call.args.last().unwrap(), "status");
/// ```
pub fn call<I, S>(args: I, plain_http: bool, timeout: Duration) -> Call
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut all: Vec<OsString> = Vec::new();
    for setting in HARDENING.into_iter().chain(protocols(plain_http)) {
        all.extend(["-c".into(), setting.into()]);
    }
    all.push("--no-pager".into());
    all.extend(args.into_iter().map(Into::into));
    let mut call = Call::new("git", all, timeout);
    call.env = environment(env::vars_os().map(|(name, _)| name));
    call
}

fn protocols(plain_http: bool) -> impl Iterator<Item = &'static str> {
    let http = plain_http.then_some("protocol.http.allow=always");
    ["protocol.https.allow=always"].into_iter().chain(http)
}

/// Drops every inherited `GIT_*` variable, which could redirect or reconfigure
/// git, and every way of asking for a password.
fn environment(names: impl Iterator<Item = OsString>) -> Vec<(OsString, Option<OsString>)> {
    let inherited = names.filter(|name| name.to_string_lossy().starts_with("GIT_"));
    let asking = ["SSH_ASKPASS"].map(OsString::from);
    let mut changes: Vec<_> = inherited.chain(asking).map(|name| (name, None)).collect();
    for (name, value) in [
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_TERMINAL_PROMPT", "0"),
    ] {
        changes.push((name.into(), Some(value.into())));
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(plain_http: bool) -> String {
        let call = call(["clone"], plain_http, Duration::from_secs(1));
        let words: Vec<_> = call.args.iter().map(|arg| arg.to_string_lossy()).collect();
        words.join(" ")
    }

    #[test]
    fn only_https_unless_the_aur_is_local() {
        assert!(words(false).contains("-c protocol.allow=never -c protocol.https.allow=always"));
        assert!(!words(false).contains("protocol.http.allow"));
        assert!(words(true).contains("protocol.http.allow=always"));
        assert!(words(false).contains("-c core.hooksPath=/dev/null"));
    }

    #[test]
    fn inherited_git_variables_are_dropped() {
        let names = ["GIT_DIR", "PATH", "GIT_CONFIG_COUNT"].map(OsString::from);
        let changes = environment(names.into_iter());
        let removed: Vec<_> = changes
            .iter()
            .filter(|(_, value)| value.is_none())
            .map(|(name, _)| name.to_string_lossy())
            .collect();
        assert_eq!(removed, ["GIT_DIR", "GIT_CONFIG_COUNT", "SSH_ASKPASS"]);
        let prompt = ("GIT_TERMINAL_PROMPT".into(), Some("0".into()));
        assert!(changes.contains(&prompt));
    }
}
