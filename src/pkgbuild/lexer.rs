//! Words and operators of the text bash prints for a PKGBUILD. Anything that
//! would run a command while bash reads it is refused here: substitutions, and
//! the expansions that evaluate a string (`${x@P}`, arithmetic subscripts and
//! offsets).

/// One piece of a word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Text that means itself. Quoted text takes no part in brace or glob
    /// expansion.
    Text { text: String, quoted: bool },
    /// `$inner` or `${inner}`.
    Param { inner: String, quoted: bool },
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
            Some('{') => self.braced(quoted),
            _ => {
                let named = |next: char| next.is_ascii_alphanumeric() || next == '_';
                let length = self.rest().find(|c| !named(c)).unwrap_or(self.rest().len());
                if length == 0 {
                    let text = "$".into();
                    return Ok(Part::Text { text, quoted });
                }
                let inner = self.rest()[..length].to_string();
                self.advance(length);
                Ok(Part::Param { inner, quoted })
            }
        }
    }

    fn braced(&mut self, quoted: bool) -> Result<Part, String> {
        let end = self.rest().find('}').ok_or("a ${ is not closed")?;
        let inner = self.rest()[1..end].to_string();
        self.advance(end + 1);
        if inner.contains(['{', '`', '\'', '"', '\\']) || inner.contains("$(") {
            return Err(format!("it uses the expansion ${{{inner}}}"));
        }
        if evaluates(&inner) {
            return Err(format!("${{{inner}}} can run a command"));
        }
        Ok(Part::Param { inner, quoted })
    }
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

/// Whether bash would evaluate part of this as code: a transformation, or a
/// subscript or offset that is not a plain number.
fn evaluates(inner: &str) -> bool {
    let name = inner.trim_start_matches(['#', '!']);
    let rest = name.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let (subscript, rest) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((subscript, rest)) => (Some(subscript), rest),
        None => (None, rest),
    };
    let number = |text: &str| text.chars().all(|c| c.is_ascii_digit());
    let plain_subscript = subscript.is_none_or(|s| s == "@" || s == "*" || number(s));
    let offsets = rest
        .strip_prefix(':')
        .filter(|r| !r.starts_with(['-', '=', '?', '+']));
    let plain_offsets = offsets.is_none_or(|o| o.split(':').all(number));
    !plain_subscript || !plain_offsets || rest.starts_with('@') || rest.starts_with('[')
}

#[cfg(test)]
#[path = "lexer_tests.rs"]
mod tests;
