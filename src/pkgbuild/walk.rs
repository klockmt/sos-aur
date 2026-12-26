//! The top level of a PKGBUILD, statement by statement, in bash's printing of
//! it. The grammar is closed: what it does not know might set what makepkg
//! downloads, so the whole file is then unreadable.

use super::lexer::{Lexer, Part, Token, Word};
use super::vars::{Assigned, Assignment, Value, Vars};
use super::words::{assignment, function_header, is_pkgbuild_variable, only_globbing, plain};
use super::{Failure, unreadable};

/// No real function has near this many `}` lines that do not end it.
const MAX_TRIES: usize = 32;
const CASE_ENDS: [&str; 3] = [";;", ";&", ";;&"];

/// Whether a piece of the canonical text is complete as bash reads it.
pub type Parses<'a> = dyn Fn(&str) -> Result<bool, Failure> + 'a;

pub struct Walker<'a> {
    lexer: Lexer<'a>,
    parses: &'a Parses<'a>,
    pub vars: Vars,
    pub functions: Vec<String>,
}

impl<'a> Walker<'a> {
    pub fn new(canonical: &'a str, vars: Vars, parses: &'a Parses<'a>) -> Self {
        Self {
            lexer: Lexer::new(canonical),
            parses,
            vars,
            functions: Vec::new(),
        }
    }

    pub fn top(&mut self) -> Result<(), Failure> {
        loop {
            self.skip_breaks()?;
            if let Some(name) = function_header(self.lexer.rest()) {
                self.function(name)?;
                continue;
            }
            match self.token()? {
                Token::End => return Ok(()),
                Token::Word(word) => self.statement(word, false)?,
                Token::Op(op) => return unreadable(format!("it has {op:?} at top level")),
            }
        }
    }

    fn token(&mut self) -> Result<Token, Failure> {
        self.lexer.next().map_err(Failure::Unreadable)
    }

    fn peek(&mut self) -> Result<Token, Failure> {
        self.lexer.peek().map_err(Failure::Unreadable)
    }

    fn word(&mut self) -> Result<Word, Failure> {
        match self.token()? {
            Token::Word(word) => Ok(word),
            other => unreadable(format!("it has {other:?} where a word is expected")),
        }
    }

    fn expect(&mut self, wanted: &str) -> Result<(), Failure> {
        self.skip_breaks()?;
        let word = self.word()?;
        if plain(&word) == Some(wanted) {
            return Ok(());
        }
        unreadable(format!("expected {wanted:?} at top level"))
    }

    fn skip_breaks(&mut self) -> Result<(), Failure> {
        while matches!(self.peek()?, Token::Op("\n" | ";")) {
            self.token()?;
        }
        Ok(())
    }

    fn statement(&mut self, first: Word, conditional: bool) -> Result<(), Failure> {
        match plain(&first) {
            Some("if") => self.if_block()?,
            Some("case") => self.case_block()?,
            Some(open @ ("[[" | "[")) => self.test(open)?,
            _ if assignment(&first).is_some() => self.assignments(first, conditional)?,
            Some(name) => self.command(name, conditional)?,
            None => return unreadable("it runs a command named by an expansion".into()),
        }
        self.end_of_statement()
    }

    /// What may follow a statement. After `&&` or `||` the next one only
    /// runs under a condition.
    fn end_of_statement(&mut self) -> Result<(), Failure> {
        match self.peek()? {
            Token::Op("&&" | "||") => {
                self.token()?;
                self.skip_breaks()?;
                let word = self.word()?;
                self.statement(word, true)
            }
            Token::End | Token::Op("\n" | ";") => Ok(()),
            Token::Op(op) if CASE_ENDS.contains(&op) => Ok(()),
            other => unreadable(format!("it has {other:?} after a statement")),
        }
    }

    fn assignments(&mut self, first: Word, conditional: bool) -> Result<(), Failure> {
        let mut next = Some(first);
        while let Some(word) = next.take() {
            let Some((mut found, value)) = assignment(&word) else {
                return unreadable("it sets variables for one command".into());
            };
            if value.is_empty() && self.peek()? == Token::Op("(") {
                found.value = Assigned::Array(self.array()?);
            } else {
                found.value = Assigned::Word(value);
            }
            self.apply(&found, conditional)?;
            if let Token::Word(_) = self.peek()? {
                next = Some(self.word()?);
            }
        }
        Ok(())
    }

    fn array(&mut self) -> Result<Vec<Word>, Failure> {
        self.token()?;
        let mut words = Vec::new();
        loop {
            match self.token()? {
                Token::Word(word) => words.push(word),
                Token::Op("\n") => {}
                Token::Op(")") => return Ok(words),
                other => return unreadable(format!("it has {other:?} inside an array")),
            }
        }
    }

    fn apply(&mut self, found: &Assignment, conditional: bool) -> Result<(), Failure> {
        let name = &found.name;
        if !is_pkgbuild_variable(name) {
            return unreadable(format!(
                "it sets {name}, which can change what makepkg downloads or verifies"
            ));
        }
        if !conditional {
            self.vars.assign(found);
            return Ok(());
        }
        if name.starts_with("source") || name.contains("sums") {
            return unreadable(format!("it sets {name} only under a condition"));
        }
        let why = format!("${name} depends on a condition");
        self.vars.set(name, Value::Unknown(why));
        Ok(())
    }

    fn arguments(&mut self) -> Result<Vec<Word>, Failure> {
        let mut words: Vec<Word> = Vec::new();
        loop {
            match self.peek()? {
                Token::Word(_) => words.push(self.word()?),
                // Only to standard error: a redirection to a file could
                // rewrite the PKGBUILD for the next makepkg call.
                Token::Op(">&") => {
                    self.token()?;
                    if plain(&self.word()?) != Some("2") {
                        return unreadable("it redirects output at top level".into());
                    }
                }
                Token::Op(">" | ">>" | "<" | "<<" | "<&" | "|" | "&") => {
                    return unreadable("it redirects or pipes at top level".into());
                }
                _ => return Ok(words),
            }
        }
    }

    fn command(&mut self, name: &str, conditional: bool) -> Result<(), Failure> {
        let words = self.arguments()?;
        let first = words.first().and_then(|word| plain(word));
        match name {
            "true" | "echo" | "return" | "msg" | "msg2" | "warning" | "error" => Ok(()),
            "printf" if !first.is_some_and(|option| option.starts_with("-v")) => Ok(()),
            "shopt" if only_globbing(&words) => Ok(()),
            "export" => self.export(&words, conditional),
            ":" => self.defaults(&words),
            _ => unreadable(format!("it runs {name} at top level")),
        }
    }

    fn export(&mut self, words: &[Word], conditional: bool) -> Result<(), Failure> {
        for word in words {
            if let Some((mut found, value)) = assignment(word) {
                found.value = Assigned::Word(value);
                self.apply(&found, conditional)?;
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
    fn test(&mut self, open: &str) -> Result<(), Failure> {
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

    fn condition(&mut self) -> Result<(), Failure> {
        loop {
            self.skip_breaks()?;
            let word = self.word()?;
            match plain(&word) {
                Some("!") => continue,
                Some(open @ ("[[" | "[")) => self.test(open)?,
                _ => return unreadable("a condition runs a command".into()),
            }
            if !matches!(self.peek()?, Token::Op("&&" | "||")) {
                return self.expect("then");
            }
            self.token()?;
        }
    }

    fn if_block(&mut self) -> Result<(), Failure> {
        self.condition()?;
        loop {
            match self.conditional_statements(&["elif", "else", "fi"])? {
                "elif" => self.condition()?,
                "else" => {}
                _ => return Ok(()),
            }
        }
    }

    /// Statements up to one of `stops`, which is returned.
    fn conditional_statements(&mut self, stops: &[&'static str]) -> Result<&'static str, Failure> {
        loop {
            self.skip_breaks()?;
            let word = self.word()?;
            if let Some(stop) = stops.iter().find(|stop| plain(&word) == Some(stop)) {
                return Ok(stop);
            }
            self.statement(word, true)?;
        }
    }

    fn case_block(&mut self) -> Result<(), Failure> {
        self.word()?;
        self.expect("in")?;
        loop {
            self.skip_breaks()?;
            if self.at_word("esac")? {
                self.token()?;
                return Ok(());
            }
            self.case_pattern()?;
            self.case_body()?;
        }
    }

    fn at_word(&mut self, wanted: &str) -> Result<bool, Failure> {
        Ok(matches!(self.peek()?, Token::Word(word) if plain(&word) == Some(wanted)))
    }

    fn case_pattern(&mut self) -> Result<(), Failure> {
        loop {
            match self.token()? {
                Token::Op(")") => return Ok(()),
                Token::Word(_) | Token::Op("|" | "(") => {}
                other => return unreadable(format!("it has {other:?} in a case pattern")),
            }
        }
    }

    fn case_body(&mut self) -> Result<(), Failure> {
        loop {
            self.skip_breaks()?;
            if let Token::Op(op) = self.peek()?
                && CASE_ENDS.contains(&op)
            {
                self.token()?;
                return Ok(());
            }
            if self.at_word("esac")? {
                return Ok(());
            }
            let word = self.word()?;
            self.statement(word, true)?;
        }
    }

    /// Skips a definition.
    fn function(&mut self, name: &str) -> Result<(), Failure> {
        let standard = ["pkgver", "verify", "prepare", "build", "check", "package"];
        if !standard.contains(&name) && !name.starts_with('_') && !name.starts_with("package_") {
            return unreadable(format!(
                "it defines {name}(), which could replace one of makepkg's"
            ));
        }
        let Some(end) = self.end_of_function()? else {
            return unreadable(format!("the end of {name}() cannot be told"));
        };
        self.lexer.advance(end);
        self.functions.push(name.into());
        Ok(())
    }

    /// Where the first `}` line is up to which bash finds the text complete.
    fn end_of_function(&self) -> Result<Option<usize>, Failure> {
        let rest = self.lexer.rest();
        let mut end = 0;
        // Each try runs bash, and a here-document can hold any number of them.
        let mut tries = 0;
        for line in rest.split_inclusive('\n') {
            end += line.len();
            let line = line.trim_end_matches('\n');
            if !line.starts_with('}') {
                continue;
            }
            // `}; x` or `} >x` would hide what follows the function.
            tries += 1;
            if line != "}" || tries > MAX_TRIES {
                return Ok(None);
            }
            if (self.parses)(&rest[..end])? {
                return Ok(Some(end));
            }
        }
        Ok(None)
    }
}
