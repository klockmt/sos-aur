//! Package names reach git, curl and file paths, so they are checked first: no
//! leading dash (an option), no leading dot or `..` (a path).

const MAX_LENGTH: usize = 255;

/// ```
/// use sos_aur::package_name::is_valid;
/// assert!(is_valid("python-foo+bar@2"));
/// assert!(!is_valid("--upload-pack=x"));
/// ```
pub fn is_valid(name: &str) -> bool {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "@._+-".contains(c);
    !name.is_empty()
        && name.len() <= MAX_LENGTH
        && !name.starts_with(['-', '.'])
        && !name.contains("..")
        && name.chars().all(allowed)
}

#[cfg(test)]
mod tests {
    use super::is_valid;

    #[test]
    fn accepts_the_names_the_aur_uses() {
        for name in ["paru", "lib32-x", "a.b_c+d@e", "Foo", "0ad"] {
            assert!(is_valid(name), "{name}");
        }
    }

    #[test]
    fn refuses_options_paths_and_shell_text() {
        let long = "a".repeat(256);
        for name in [
            "",
            "-S",
            "--help",
            ".hidden",
            "..",
            "a..b",
            "a/b",
            "../x",
            "a b",
            "a;b",
            "a\nb",
            "a%2f",
            "café",
            "a?b",
            "a[1]",
            long.as_str(),
        ] {
            assert!(!is_valid(name), "{name:?}");
        }
    }
}
