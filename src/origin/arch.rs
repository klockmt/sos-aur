//! The official Arch package of the same program: the one thing about where a
//! program lives that no recipe author can write.

use std::ffi::OsString;
use std::time::Duration;

use crate::runner::{Call, Runner};

/// Only Arch's own repositories: others may hold rebuilt AUR packages.
const REPOSITORIES: [&str; 3] = ["core", "extra", "multilib"];
const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchPackage {
    pub name: String,
    pub url: String,
}

/// The program `base` packages, by the name AUR uses for prebuilt ones.
pub fn program(base: &str) -> &str {
    let trimmed = base.strip_suffix("-bin").unwrap_or(base);
    trimmed.strip_suffix("-appimage").unwrap_or(trimmed)
}

/// Read only: `pacman -Si` on the local sync databases.
pub fn lookup(runner: &dyn Runner, base: &str) -> Result<Option<ArchPackage>, String> {
    let name = program(base);
    let targets = REPOSITORIES.map(|repo| format!("{repo}/{name}"));
    let args = ["-Si", "--"].map(String::from).into_iter().chain(targets);
    let mut call = Call::new("pacman", args, TIMEOUT);
    call.env = vec![(OsString::from("LC_ALL"), Some("C".into()))];
    let output = runner.run(&call)?;
    let found = parse(&String::from_utf8_lossy(&output.stdout));
    if found.is_some() || output.status == 0 {
        return Ok(found);
    }
    let why = String::from_utf8_lossy(&output.stderr);
    let absent = |line: &str| line.contains("was not found") || line.contains("does not exist");
    if why.lines().all(absent) {
        return Ok(None);
    }
    Err(format!("pacman -Si {name}: {}", why.trim()))
}

fn parse(text: &str) -> Option<ArchPackage> {
    let field = |wanted: &str| {
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == wanted).then(|| value.trim().to_string())
        })
    };
    Some(ArchPackage {
        name: field("Name")?,
        url: field("URL")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::test_fakes::FakeRunner;

    fn failed(stdout: &str, stderr: &str) -> FakeRunner {
        FakeRunner::replying([Ok(Output {
            status: 1,
            stdout: stdout.into(),
            stderr: stderr.into(),
        })])
    }

    const FOUND: &str = "Repository      : extra\nName            : tool\n\
                         URL             : https://github.com/o/tool\n";

    #[test]
    fn asks_arch_repositories_only_for_the_program() {
        let runner = failed(FOUND, "error: package 'core/tool' was not found\n");
        let found = lookup(&runner, "tool-bin")
            .expect("answer")
            .expect("package");
        assert_eq!(found.url, "https://github.com/o/tool");
        let call = &runner.calls()[0];
        assert_eq!(call.program, "pacman");
        assert_eq!(
            call.args,
            ["-Si", "--", "core/tool", "extra/tool", "multilib/tool"]
        );
    }

    #[test]
    fn absent_is_none_and_a_failure_is_an_error() {
        let absent = "error: repository 'core' does not exist\n\
                      error: package 'extra/x' was not found\n";
        assert_eq!(lookup(&failed("", absent), "x"), Ok(None));
        let broken = "error: failed to initialize alpm library\n";
        assert!(lookup(&failed("", broken), "x").is_err());
    }
}
