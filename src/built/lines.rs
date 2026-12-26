//! The lines of a settings file, cut every way a program that reads one might.

use std::collections::HashSet;

/// systemd, udev, sysctl, cron and pacman do not continue a comment that ends
/// in a backslash, kmod does; udev and kmod join continued lines without a
/// blank, systemd with one; systemd also ends a line at a carriage return or a
/// NUL. Which program reads what is not worth telling apart: every reading is
/// judged, so the worst one counts.
pub fn readings(text: &str, comments: &[char]) -> Vec<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let text = text.replace("\r\n", "\n").replace(['\r', '\0'], "\n");
    let written: Vec<&str> = text.split('\n').collect();
    let live = |line: &str| !line.trim_start().starts_with(comments);
    let meant: Vec<&str> = written.iter().copied().filter(|line| live(line)).collect();
    let mut all: Vec<String> = meant.iter().map(ToString::to_string).collect();
    for blank in [" ", ""] {
        all.extend(joined(&meant, blank));
        all.extend(
            joined(&written, blank)
                .into_iter()
                .filter(|line| live(line)),
        );
    }
    let mut seen = HashSet::new();
    all.retain(|line| seen.insert(line.clone()));
    all
}

fn joined(lines: &[&str], blank: &str) -> Vec<String> {
    let mut joined = Vec::new();
    let mut pending = String::new();
    for line in lines {
        if let Some(start) = line.trim_end().strip_suffix('\\') {
            pending.push_str(start);
            pending.push_str(blank);
            continue;
        }
        pending.push_str(line);
        joined.push(std::mem::take(&mut pending));
    }
    if !pending.is_empty() {
        joined.push(pending);
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_plain_lines_first_and_adds_every_join() {
        let found = readings("a \\\nb\n# c \\\nd\n", &['#']);
        let expected = ["a \\", "b", "d", "", "a  b", "a b"];
        assert_eq!(found, expected);
    }
}
