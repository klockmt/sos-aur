//! The commands the top level may run: each is known, with its arguments, to
//! set nothing or only what it is read as setting.

use std::slice;

use super::expand;
use super::lexer::{Part, Token, Word};
use super::param::{Expansion, Operator, Subscript};
use super::vars::{Assigned, Value};
use super::walk::Walker;
use super::words::{assignment, is_name, is_pkgbuild_variable, only_globbing, plain};
use super::{Failure, unreadable};

impl Walker<'_> {
    pub(super) fn command(&mut self, name: &str, conditional: bool) -> Result<(), Failure> {
        let words = self.arguments(false)?;
        match name {
            "true" | "echo" => Ok(()),
            "printf" | "msg" | "msg2" | "warning" | "error" => self.format(name, words.first()),
            "shopt" if only_globbing(&words) => Ok(()),
            "export" => self.export(&words, conditional),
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

    /// `: ${_name:=value}` sets a default; the other words of `:` are only
    /// expanded.
    pub(super) fn defaults(&mut self, conditional: bool) -> Result<(), Failure> {
        for part in self.arguments(true)?.iter().flatten() {
            let Part::Param { of, .. } = part else {
                continue;
            };
            if let Operator::Assign { colon, word } = &of.operator {
                self.default(of, *colon, word, conditional)?;
            }
        }
        Ok(())
    }

    /// bash keeps a value already there: with `:=` unless it is empty.
    fn default(
        &mut self,
        of: &Expansion,
        colon: bool,
        word: &str,
        conditional: bool,
    ) -> Result<(), Failure> {
        let name = of.name.as_str();
        if of.subscript != Subscript::None || !may_default(name) {
            return unreadable(format!("it sets {name} at top level"));
        }
        let empty = match self.vars.get(name).map(Value::elements) {
            None => None,
            Some(Ok(elements)) if colon && elements.first().is_none_or(String::is_empty) => {
                Some(elements.to_vec())
            }
            Some(_) => return Ok(()),
        };
        // What the environment holds under another name is unknown.
        let known = !conditional && name.starts_with('_') && !word.contains(['$', '~']);
        let value = match (known, empty) {
            (false, _) => Value::Unknown(format!("${name} may come from the environment")),
            (true, Some(mut all)) if all.len() > 1 => {
                all[0] = word.into();
                Value::Array(all)
            }
            (true, _) => Value::Scalar(word.into()),
        };
        self.vars.set(name, value);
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

/// The recipe's own names, makepkg's, and `LIKE_THIS` options; not the ones
/// that change how bash reads or matches.
fn may_default(name: &str) -> bool {
    let option = name.contains('_') && name.chars().all(|c| c.is_ascii_uppercase() || c == '_');
    let bashs = ["BASH", "LC_", "POSIX"]
        .iter()
        .any(|start| name.starts_with(start));
    name.starts_with('_') || is_pkgbuild_variable(name) || (option && !bashs)
}
