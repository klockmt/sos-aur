//! Makes text from a package safe to print. A raw escape or newline in a file
//! name or message could redraw the terminal and forge a prompt.

/// Replaces control and direction-changing characters with visible escapes.
///
/// ```
/// assert_eq!(sos_aur::sanitize::printable("a\x1b[2Kb"), "a\\u{1b}[2Kb");
/// ```
pub fn printable(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for character in text.chars() {
        if deceives(character) {
            safe.extend(character.escape_unicode());
        } else {
            safe.push(character);
        }
    }
    safe
}

fn deceives(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{61c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

#[cfg(test)]
mod tests {
    use super::printable;

    #[test]
    fn escapes_terminal_controls_and_line_breaks() {
        let forged = "ok\r\n\x1b[2J\x07\u{9b}31m\x7f";
        let safe = printable(forged);
        assert!(!safe.chars().any(char::is_control), "{safe}");
        assert!(safe.starts_with("ok\\u{d}\\u{a}\\u{1b}[2J"));
    }

    #[test]
    fn escapes_direction_overrides() {
        assert_eq!(printable("a\u{202e}b\u{2066}"), "a\\u{202e}b\\u{2066}");
    }

    #[test]
    fn keeps_ordinary_text() {
        assert_eq!(printable("café 1.0-1 <x>"), "café 1.0-1 <x>");
    }
}
