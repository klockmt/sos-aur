//! Words and operators of the text bash prints for a PKGBUILD. Anything that
//! would run a command while bash reads it is refused here, and so is every
//! form of `$` that is not a variable or a known `${…}`.

use super::param::{self, Expansion};

/// One piece of a word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Text that means itself. Quoted text takes no part in brace or glob
    /// expansion.
    Text { text: String, quoted: bool },
    /// `$name`, or `${…}` when `braced`.
    Param {
        of: Box<Expansion>,
        quoted: bool,
        braced: bool,
    },
}

pub type Word = Vec<Part>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Word(Word),
    /// An operator, a redirection or a line break.
    Op(&'static str),
    End,
}

/// Longest first, so that `;;` is not read as two `;`.
const OPERATORS: [&str; 16] = [
    ";;&", ";;", ";&", "&&", "||", ">>", ">&", "<<", "<&", ";", "&", "|", "(", ")", ">", "<",
];

pub struct Lexer<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(text: &'a str) -> Self {
        Self { text, at: 0 }
    }

    pub fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    pub fn advance(&mut self, bytes: usize) {
        self.at += bytes;
    }

    pub fn next(&mut self) -> Result<Token, String> {
        self.advance(self.rest().len() - self.rest().trim_start_matches([' ', '\t']).len());
        if self.rest().is_empty() {
            return Ok(Token::End);
        }
        if self.rest().starts_with('\n') {
            self.advance(1);
            return Ok(Token::Op("\n"));
        }
        if let Some(found) = OPERATORS.iter().find(|op| self.rest().starts_with(**op)) {
            self.advance(found.len());
            return Ok(Token::Op(found));
        }
        self.word().map(Token::Word)
    }

    pub fn peek(&mut self) -> Result<Token, String> {
        let at = self.at;
        let token = self.next();
        self.at = at;
        token
    }

    fn peek_char(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn take_char(&mut self) -> Option<char> {
        let next = self.peek_char()?;
        self.advance(next.len_utf8());
        Some(next)
    }

    fn word(&mut self) -> Result<Word, String> {
        let mut word = Word::new();
        while let Some(next) = self
            .peek_char()
            .filter(|next| !" \t\n;&|()<>".contains(*next))
        {
            self.advance(next.len_utf8());
            match next {
                '\'' => word.push(self.single_quoted()?),
                '"' => self.double_quoted(&mut word)?,
                '$' => word.push(self.dollar(false)?),
                '`' => return Err("it runs a command in backquotes".into()),
                '\\' if self.rest().starts_with('\n') => self.advance(1),
                '\\' => literal(&mut word, self.take_char().unwrap_or('\\'), true),
                other => literal(&mut word, other, false),
            }
        }
        Ok(word)
    }

    fn single_quoted(&mut self) -> Result<Part, String> {
        let end = self.rest().find('\'').ok_or("a quote is not closed")?;
        let text = self.rest()[..end].to_string();
        self.advance(end + 1);
        Ok(Part::Text { text, quoted: true })
    }

    fn double_quoted(&mut self, word: &mut Word) -> Result<(), String> {
        // `""` is still a word.
        word.push(Part::Text {
            text: String::new(),
            quoted: true,
        });
        loop {
            match self.take_char().ok_or("a quote is not closed")? {
                '"' => return Ok(()),
                '`' => return Err("it runs a command in backquotes".into()),
                '$' => word.push(self.dollar(true)?),
                '\\' if self.rest().starts_with('\n') => self.advance(1),
                '\\' if self.rest().starts_with(['"', '\\', '$', '`']) => {
                    literal(word, self.take_char().unwrap_or('\\'), true);
                }
                other => literal(word, other, true),
            }
        }
    }

    /// What follows a `$`.
    fn dollar(&mut self, quoted: bool) -> Result<Part, String> {
        match self.peek_char() {
            Some('(' | '[') => Err("it runs a command or arithmetic in $( )".into()),
            Some('\'') if !quoted => Err("it uses $'...' quoting".into()),
            Some('"') if !quoted => Err("it uses $\"...\", which the locale translates".into()),
            Some('{') => self.braced(quoted),
            Some(next) if next.is_ascii_alphanumeric() || next == '_' => self.named(quoted),
            Some(next) if "@*#?-$!".contains(next) => {
                Err(format!("it uses the special parameter ${next}"))
            }
            next => dollar_sign(next, quoted),
        }
    }

    fn named(&mut self, quoted: bool) -> Result<Part, String> {
        let named = |next: char| next.is_ascii_alphanumeric() || next == '_';
        let length = self.rest().find(|c| !named(c)).unwrap_or(self.rest().len());
        let of = param::named(&self.rest()[..length])?;
        self.advance(length);
        Ok(Part::Param {
            of: Box::new(of),
            quoted,
            braced: false,
        })
    }

    fn braced(&mut self, quoted: bool) -> Result<Part, String> {
        let end = self.rest().find('}').ok_or("a ${ is not closed")?;
        let of = param::parse(&self.rest()[1..end])?;
        self.advance(end + 1);
        Ok(Part::Param {
            of: Box::new(of),
            quoted,
            braced: true,
        })
    }
}

/// A `$` that starts no expansion. Unquoted, only where nothing can join it:
/// brace expansion could put a name after it.
fn dollar_sign(next: Option<char>, quoted: bool) -> Result<Part, String> {
    let ends_word = next.is_none_or(|next| " \t\n)|;&".contains(next));
    if !quoted && !ends_word {
        return Err("it has an unquoted $ inside a word".into());
    }
    let text = "$".into();
    Ok(Part::Text { text, quoted })
}

fn literal(word: &mut Word, next: char, quoted: bool) {
    match word.last_mut() {
        Some(Part::Text {
            text,
            quoted: before,
        }) if *before == quoted => text.push(next),
        _ => word.push(Part::Text {
            text: next.into(),
            quoted,
        }),
    }
}

#[cfg(test)]
#[path = "lexer_tests.rs"]
mod tests;
