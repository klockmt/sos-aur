//! traur shows one line per finding. For a command that goes over several
//! lines it shows only the first, without saying so, and two such commands can
//! start alike. Only a line that stands alone can be compared.

/// Whether the command on `line` also ends there. In doubt, it does not.
pub fn is_whole_command(line: &str) -> bool {
    let line = line.trim();
    if line.ends_with(['|', '&', '\\']) || line.contains("<<") {
        return false;
    }
    closes_what_it_opens(line)
}

/// Quotes and brackets. Brackets count inside double quotes too, where `$(`
/// opens a command that may go on.
fn closes_what_it_opens(line: &str) -> bool {
    let (mut quote, mut depth) = (None, 0i32);
    let mut characters = line.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => {
                characters.next();
            }
            (Some(open), found) if open == found => quote = None,
            (None, '\'' | '"' | '`') => quote = Some(character),
            (_, '(' | '{' | '[') => depth += 1,
            (_, ')' | '}' | ']') => depth -= 1,
            _ => {}
        }
    }
    quote.is_none() && depth == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_complete_command_stands_alone() {
        for line in [
            "chmod 4755 /opt/app/sandbox",
            r#"echo "$(id -u)" 'a|b' \" ${x[0]}"#,
            "true; false;",
        ] {
            assert!(is_whole_command(line), "{line}");
        }
    }

    #[test]
    fn a_line_that_may_go_on_does_not() {
        for line in [
            "curl x |",
            "true &&",
            "curl \\",
            "cat <<EOF",
            "python -c '",
            "eval \"$(cat",
            "x=\"$(cat \"",
            "files=(",
            "f() {",
            "`date",
            "echo it's",
        ] {
            assert!(!is_whole_command(line), "{line}");
        }
    }
}
