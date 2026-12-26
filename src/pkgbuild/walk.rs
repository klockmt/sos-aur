//! The top level of a PKGBUILD, statement by statement, in bash's printing of
//! it. The grammar is closed: what it does not know might set what makepkg
//! downloads, so the whole file is then unreadable.

use super::lexer::{Lexer, Part, Token, Word};
use super::param::Operator;
use super::vars::{Assigned, Assignment, Value, Vars};
use super::words::{assignment, function_header, is_pkgbuild_variable, plain};
use super::{Failure, unreadable};

/// Each probe runs bash, and a here-document can hold any number of `}` lines.
/// No real recipe needs this many for all its functions together.
const MAX_PROBES: usize = 256;
const CASE_ENDS: [&str; 3] = [";;", ";&", ";;&"];

/// Whether a piece of the canonical text is complete as bash reads it.
pub type Parses<'a> = dyn Fn(&str) -> Result<bool, Failure> + 'a;

pub struct Walker<'a> {
    lexer: Lexer<'a>,
    parses: &'a Parses<'a>,
    pub vars: Vars,
    pub functions: Vec<String>,
    probes: usize,
}

impl<'a> Walker<'a> {
    pub fn new(canonical: &'a str, vars: Vars, parses: &'a Parses<'a>) -> Self {
        Self {
            lexer: Lexer::new(canonical),
            parses,
            vars,
            functions: Vec::new(),
            probes: 0,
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
                Token::End => return self.within_budget(),
                Token::Word(word) => self.statement(word, false)?,
                Token::Op(op) => return unreadable(format!("it has {op:?} at top level")),
            }
        }
    }

    fn within_budget(&self) -> Result<(), Failure> {
        if self.vars.exhausted() {
            return unreadable("it expands to more than any real recipe".into());
        }
        Ok(())
    }

    pub(super) fn token(&mut self) -> Result<Token, Failure> {
        let token = self.raw_token()?;
        if let Token::Word(word) = &token
            && assigns(word)
        {
            return unreadable("it sets a variable inside an expansion".into());
        }
        Ok(token)
    }

    /// For `:`, the one place where an expansion may set a variable.
    fn raw_token(&mut self) -> Result<Token, Failure> {
        self.lexer.next().map_err(Failure::Unreadable)
    }

    pub(super) fn peek(&mut self) -> Result<Token, Failure> {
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
        self.within_budget()?;
        match plain(&first) {
            Some(":") => self.defaults(conditional)?,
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
                // `[n]=x` in an array computes `n`, assignments included.
                Token::Word(word) if indexes(&word) => {
                    return unreadable("an array element names its own index".into());
                }
                Token::Word(word) => words.push(word),
                Token::Op("\n") => {}
                Token::Op(")") => return Ok(words),
                other => return unreadable(format!("it has {other:?} inside an array")),
            }
        }
    }

    pub(super) fn apply(&mut self, found: &Assignment, conditional: bool) -> Result<(), Failure> {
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
        let array = self.vars.may_become_array(found);
        self.vars.set(name, Value::Unknown { why, array });
        Ok(())
    }

    /// The `2` of `>&2`, and nothing else after `>&`.
    fn only_standard_error(&mut self) -> Result<(), Failure> {
        self.token()?;
        if plain(&self.word()?) != Some("2") {
            return unreadable("it redirects output at top level".into());
        }
        Ok(())
    }

    pub(super) fn arguments(&mut self, assigning: bool) -> Result<Vec<Word>, Failure> {
        let mut words: Vec<Word> = Vec::new();
        loop {
            match self.peek()? {
                Token::Word(word) if assigning => {
                    self.raw_token()?;
                    words.push(word);
                }
                Token::Word(_) => words.push(self.word()?),
                // Only to standard error: a redirection to a file could
                // rewrite the PKGBUILD for the next makepkg call.
                Token::Op(">&") => self.only_standard_error()?,
                Token::Op(">" | ">>" | "<" | "<<" | "<&" | "|" | "&") => {
                    return unreadable("it redirects or pipes at top level".into());
                }
                _ => return Ok(words),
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
    fn end_of_function(&mut self) -> Result<Option<usize>, Failure> {
        let rest = self.lexer.rest();
        let mut end = 0;
        for line in rest.split_inclusive('\n') {
            end += line.len();
            let line = line.trim_end_matches('\n');
            if !line.starts_with('}') {
                continue;
            }
            self.probes += 1;
            // `}; x` or `} >x` would hide what follows the function.
            if line != "}" || self.probes > MAX_PROBES {
                return Ok(None);
            }
            if (self.parses)(&rest[..end])? {
                return Ok(Some(end));
            }
        }
        Ok(None)
    }
}

fn assigns(word: &[Part]) -> bool {
    word.iter().any(|part| {
        matches!(part, Part::Param { of, .. } if matches!(of.operator, Operator::Assign { .. }))
    })
}

fn indexes(word: &[Part]) -> bool {
    matches!(word.first(), Some(Part::Text { text, quoted: false }) if text.starts_with('['))
}
