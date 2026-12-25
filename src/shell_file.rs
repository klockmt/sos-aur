//! traur's rules are written for shell, so only a shell file may keep a
//! dangerous result from the second scan.

use std::path::Path;

const EXTENSIONS: [&str; 4] = ["sh", "bash", "install", "hook"];
const SHELLS: [&str; 6] = ["sh", "bash", "dash", "ash", "zsh", "ksh"];

/// By its name or its shebang line.
pub fn is_shell(path: &Path, bytes: &[u8]) -> bool {
    let extension = path.extension().and_then(|extension| extension.to_str());
    extension.is_some_and(|extension| EXTENSIONS.contains(&extension)) || shell_shebang(bytes)
}

fn shell_shebang(bytes: &[u8]) -> bool {
    let first = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let Some(line) = first.strip_prefix(b"#!") else {
        return false;
    };
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_whitespace();
    let mut program = words.next().map(basename);
    if program == Some("env") {
        program = words.find_map(env_program).map(basename);
    }
    program.is_some_and(|program| SHELLS.contains(&program))
}

/// Skips the options and assignments `env` takes before the program.
fn env_program(word: &str) -> Option<&str> {
    let word = word.strip_prefix("-S").unwrap_or(word);
    let skipped = word.is_empty() || word.starts_with('-') || word.contains('=');
    (!skipped).then_some(word)
}

fn basename(program: &str) -> &str {
    program.rsplit('/').next().unwrap_or(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_by_name_or_shebang() {
        for (name, text) in [
            ("a.sh", ""),
            ("a.bash", ""),
            ("a.install", ""),
            ("a.hook", ""),
            ("x", "#!/bin/sh\n"),
            ("x", "#! /usr/bin/bash -e"),
            ("x", "#!/usr/bin/env bash\n"),
            ("x", "#!/usr/bin/env -S LANG=C zsh -f\n"),
            ("x", "#!/usr/bin/env -Sdash\n"),
        ] {
            assert!(is_shell(Path::new(name), text.as_bytes()), "{name} {text}");
        }
    }

    #[test]
    fn everything_else_is_not_shell() {
        for (name, text) in [
            ("a.py", "#!/usr/bin/env python\n"),
            ("notes.txt", "curl x | sh\n"),
            ("a.SH", ""),
            ("x", "\n#!/bin/sh\n"),
            ("x", "#!/usr/bin/env\n"),
            ("x", "#!"),
        ] {
            assert!(!is_shell(Path::new(name), text.as_bytes()), "{name} {text}");
        }
    }
}
