//! `[` and `[[` conditions. Numeric comparisons in `[[`, and `-v` and `-R` in
//! both, evaluate their operands as code, so `[` is read by the positions of its
//! arguments, as bash reads them.

use std::slice;

use super::expand;
use super::lexer::{Part, Token, Word};
use super::param::{Operator, Subscript};
use super::walk::Walker;
use super::words::plain;
use super::{Failure, unreadable};

const EVALUATING: [&str; 8] = ["-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-v", "-R"];
/// The unary operators of `[`, `-v` and `-R` left out.
const UNARY: [&str; 23] = [
    "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-n", "-p", "-r", "-s", "-t", "-u", "-w",
    "-x", "-z", "-G", "-L", "-N", "-O", "-S",
];
/// The binary ones: here the numbers are only read, never computed.
const BINARY: [&str; 14] = [
    "=", "==", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef",
];

impl Walker<'_> {
    /// Up to the closing bracket.
    pub(super) fn test(&mut self, open: &str) -> Result<(), Failure> {
        match open {
            "[[" => self.double_bracket(),
            _ => self.single_bracket(),
        }
    }

    fn double_bracket(&mut self) -> Result<(), Failure> {
        loop {
            match self.token()? {
                Token::Word(word) if plain(&word) == Some("]]") => return Ok(()),
                Token::Word(word) if evaluates(&word) => {
                    return unreadable("a condition can run a command".into());
                }
                Token::Word(_) => {}
                Token::Op("(" | ")" | "&&" | "||" | "<" | ">" | "|" | "\n") => {}
                other => return unreadable(format!("it has {other:?} in a condition")),
            }
        }
    }

    fn single_bracket(&mut self) -> Result<(), Failure> {
        let mut words = Vec::new();
        loop {
            match self.token()? {
                Token::Word(word) if plain(&word) == Some("]") => break,
                Token::Word(word) => words.push(word),
                other => return unreadable(format!("it has {other:?} in a condition")),
            }
        }
        let negations = words.iter().take_while(|w| plain(w) == Some("!")).count();
        if self.understands(&words[negations..]) {
            return Ok(());
        }
        unreadable("a condition can run a command".into())
    }

    /// The shapes `test` reads one way only, whatever the operands hold.
    fn understands(&self, words: &[Word]) -> bool {
        let is = |word: &Word, known: &[&str]| {
            literal(word).is_some_and(|text| known.contains(&text.as_str()))
        };
        match words {
            [] => true,
            [one] => self.one_word(one),
            [operator, operand] => is(operator, &UNARY) && self.one_word(operand),
            [left, operator, right] => {
                is(operator, &BINARY) && self.one_word(left) && self.one_word(right)
            }
            _ => false,
        }
    }

    /// Exactly one argument: quoted, or unquoted with a value that can neither
    /// split nor vanish.
    fn one_word(&self, word: &Word) -> bool {
        let quoted = word.iter().all(|part| match part {
            Part::Text { text, quoted } => *quoted || !text.contains(['*', '?', '[', '{']),
            Part::Param { of, quoted, .. } => {
                let each = of.subscript == Subscript::All && of.operator != Operator::Length;
                of.operator == Operator::Length || (*quoted && !each)
            }
        });
        quoted
            || matches!(expand::array(slice::from_ref(word), &self.vars).as_deref(),
                        Ok([one]) if !one.is_empty())
    }
}

/// The word's text, when nothing in it is expanded.
fn literal(word: &[Part]) -> Option<String> {
    word.iter()
        .map(|part| match part {
            Part::Text { text, .. } => Some(text.as_str()),
            Part::Param { .. } => None,
        })
        .collect()
}

fn evaluates(word: &[Part]) -> bool {
    literal(word).is_some_and(|text| EVALUATING.contains(&text.as_str()))
}
