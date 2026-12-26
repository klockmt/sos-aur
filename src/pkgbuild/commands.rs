//! The commands the top level may run: each is known, with its arguments, to
//! set nothing or only what it is read as setting.

use std::slice;

use super::expand;
use super::lexer::{Part, Token, Word};
use super::vars::{Assigned, Value};
use super::walk::Walker;
use super::words::{assignment, is_name, is_pkgbuild_variable, only_globbing, plain};
use super::{Failure, unreadable};

impl Walker<'_> {
    pub(super) fn command(&mut self, name: &str, conditional: bool) -> Result<(), Failure> {
        let words = self.arguments()?;
        match name {
            "true" | "echo" => Ok(()),
            "printf" | "msg" | "msg2" | "warning" | "error" => self.format(name, words.first()),
            "shopt" if only_globbing(&words) => Ok(()),
            "export" => self.export(&words, conditional),
            ":" => self.defaults(&words),
            _ => unreadable(format!("it runs {name} at top level")),
        }
    }

    /// The first argument of `printf` and of makepkg's messages is a `printf`
    /// format, whose `%n` writes to the variable named next.
    fn format(&self, name: &str, first: Option<&Word>) -> Result<(), Failure> {
        let Some(word) = first else {
            return Ok(());
        };
        let fields = expand::array(slice::from_ref(word), &self.vars);
        let harmless = |format: &String| !format.starts_with('-') && !writes(format);
        match fields.as_deref() {
            Ok([format]) if harmless(format) => Ok(()),
            _ => unreadable(format!("what {name} is given could set a variable")),
        }
    }

    fn export(&mut self, words: &[Word], conditional: bool) -> Result<(), Failure> {
        for word in words {
            // Unlike in an assignment, bash expands braces here.
            let braces = word.iter().any(
                |part| matches!(part, Part::Text { text, quoted: false } if text.contains('{')),
            );
            match assignment(word) {
                Some((mut found, value)) if !braces => {
                    found.value = Assigned::Word(value);
                    self.apply(&found, conditional)?;
                }
                // Exporting a variable changes nothing here.
                None if plain(word).is_some_and(is_name) => {}
                _ => return unreadable("it exports what cannot be told".into()),
            }
        }
        Ok(())
    }

    /// `: ${_name:=value}` sets a default; on any other name the environment
    /// may decide.
    fn defaults(&mut self, words: &[Word]) -> Result<(), Failure> {
        let inner = words.iter().flatten().filter_map(|part| match part {
            Part::Param { inner, .. } => inner.split_once(":=").or_else(|| inner.split_once('=')),
            Part::Text { .. } => None,
        });
        for (name, default) in inner {
            if !is_pkgbuild_variable(name)
                && !name.chars().all(|c| c.is_ascii_uppercase() || c == '_')
            {
                return unreadable(format!("it sets {name} at top level"));
            }
            let value = if name.starts_with('_') && !default.contains('$') {
                Value::Scalar(default.into())
            } else {
                Value::Unknown(format!("${name} may come from the environment"))
            };
            if self.vars.get(name).is_none() {
                self.vars.set(name, value);
            }
        }
        Ok(())
    }

    /// Up to the closing bracket. Numeric comparisons and `-v` evaluate their
    /// operands as code.
    pub(super) fn test(&mut self, open: &str) -> Result<(), Failure> {
        let (close, evaluating): (_, &[&str]) = match open {
            "[[" => (
                "]]",
                &["-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-v", "-R"],
            ),
            _ => ("]", &["-v", "-R"]),
        };
        loop {
            match self.token()? {
                Token::Word(word) if plain(&word) == Some(close) => return Ok(()),
                Token::Word(word) if plain(&word).is_some_and(|w| evaluating.contains(&w)) => {
                    return unreadable("a condition can run a command".into());
                }
                Token::Word(_) => {}
                Token::Op("(" | ")" | "&&" | "||" | "<" | ">" | "|" | "\n") if open == "[[" => {}
                other => return unreadable(format!("it has {other:?} in a condition")),
            }
        }
    }
}

/// Whether a `printf` format has a `%n`, with whatever flags and width.
fn writes(format: &str) -> bool {
    let conversions = format.replace("%%", "");
    let modifiers = |c: char| "-+ #0123456789.*'lhjztLq".contains(c);
    let mut after = conversions.split('%').skip(1);
    after.any(|one| one.trim_start_matches(modifiers).starts_with('n'))
}
