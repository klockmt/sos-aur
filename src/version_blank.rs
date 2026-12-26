//! A PKGBUILD without its version and checksums, so that an answer survives an
//! update that changes nothing else.
//!
//! Blanking is only safe where the text cannot be part of something else: a
//! line `pkgver=2` can end a heredoc, or sit inside a string. So only the
//! header is read, with a closed grammar of comments and literal assignments.
//! Each statement it accepts begins and ends at top level, so the next one does
//! too. At the first thing it does not know, the rest is kept as it is. What is
//! blanked holds only characters that cannot change how bash splits the text.

use std::ops::Range;

/// The algorithms of makepkg's checksum arrays and their lengths in hex.
const SUMS: [(&str, usize); 7] = [
    ("md5sums", 32),
    ("sha1sums", 40),
    ("sha224sums", 56),
    ("sha256sums", 64),
    ("sha384sums", 96),
    ("sha512sums", 128),
    ("b2sums", 128),
];

/// What replaces a blanked value.
const BLANK: u8 = 0;

/// The text with `pkgver`, `pkgrel` and checksum values blanked, or `None` when
/// there is nothing that can be.
///
/// ```
/// use sos_aur::version_blank::blank;
/// assert_eq!(blank(b"pkgver=1\n"), blank(b"pkgver=2\n"));
/// assert_eq!(blank(b"pkgver=$(date)\n"), None);
/// ```
pub fn blank(pkgbuild: &[u8]) -> Option<Vec<u8>> {
    // A NUL of its own could pass for a blank.
    if pkgbuild.contains(&BLANK) {
        return None;
    }
    let mut header = Header {
        text: pkgbuild,
        at: 0,
    };
    let mut blanks = Vec::new();
    while header.at < pkgbuild.len() {
        match header.statement() {
            Some(found) => blanks.extend(found),
            None => break,
        }
    }
    (!blanks.is_empty()).then(|| replace(pkgbuild, &blanks))
}

fn replace(text: &[u8], blanks: &[Range<usize>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut copied = 0;
    for blank in blanks {
        out.extend_from_slice(&text[copied..blank.start]);
        out.push(BLANK);
        copied = blank.end;
    }
    out.extend_from_slice(&text[copied..]);
    out
}

struct Header<'a> {
    text: &'a [u8],
    at: usize,
}

impl Header<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.at += usize::from(found);
        found
    }

    fn skip(&mut self, wanted: impl Fn(u8) -> bool) {
        while self.peek().is_some_and(&wanted) {
            self.at += 1;
        }
    }

    fn comment(&mut self) {
        if self.peek() == Some(b'#') {
            self.skip(|byte| byte != b'\n');
        }
    }

    /// Nothing but a comment is left on the line.
    fn end_of_line(&mut self) -> Option<()> {
        self.skip(|byte| matches!(byte, b' ' | b'\t'));
        // `)#` does not start a comment.
        let before = self.at.checked_sub(1).map(|at| self.text[at]);
        if matches!(before, None | Some(b' ' | b'\t' | b'\n')) {
            self.comment();
        }
        (self.eat(b'\n') || self.at == self.text.len()).then_some(())
    }

    /// One blank line, comment or assignment, with what can be blanked in it.
    /// `None` for anything else.
    fn statement(&mut self) -> Option<Vec<Range<usize>>> {
        let line = self.at;
        self.skip(|byte| matches!(byte, b' ' | b'\t'));
        let indented = self.at != line;
        if self.end_of_line().is_some() {
            return Some(Vec::new());
        }
        let name = self.name()?;
        let appends = self.eat(b'+');
        self.eat(b'=').then_some(())?;
        if self.eat(b'(') {
            return self.array(&name);
        }
        let start = self.at;
        self.word_or_nothing()?;
        let value = start..self.at;
        let bare = self.peek().is_none_or(|byte| byte == b'\n');
        self.end_of_line()?;
        let alone = !appends && !indented && bare;
        let version = alone && (name == "pkgver" || name == "pkgrel");
        let blanked = version.then(|| self.version(value)).flatten();
        Some(blanked.into_iter().collect())
    }

    fn name(&mut self) -> Option<String> {
        let start = self.at;
        self.skip(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        let name = &self.text[start..self.at];
        let first = name.first()?;
        (!first.is_ascii_digit()).then(|| String::from_utf8_lossy(name).into_owned())
    }

    /// The part of `value` inside its quotes, if it is one plain literal.
    fn version(&self, value: Range<usize>) -> Option<Range<usize>> {
        let inner = unquoted(self.text, value.clone()).unwrap_or(value);
        let plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"._+:~".contains(byte);
        let literal = !inner.is_empty() && self.text[inner.clone()].iter().all(plain);
        literal.then_some(inner)
    }

    /// The items up to `)`. Checksums are blanked only if the whole array is
    /// made of them.
    fn array(&mut self, name: &str) -> Option<Vec<Range<usize>>> {
        let length = sum_length(name);
        let (mut hashes, mut all_sums) = (Vec::new(), true);
        loop {
            self.gap();
            if self.eat(b')') {
                break;
            }
            let start = self.at;
            self.word()?;
            match length.and_then(|length| self.checksum(start..self.at, length)) {
                Some(hash) => hashes.push(hash),
                None => all_sums &= self.is_skip(start..self.at),
            }
        }
        self.end_of_line()?;
        Some(if all_sums { hashes } else { Vec::new() })
    }

    /// Space, newlines and comments between the items of an array.
    fn gap(&mut self) {
        loop {
            self.skip(|byte| matches!(byte, b' ' | b'\t' | b'\n'));
            if self.peek() != Some(b'#') {
                return;
            }
            self.comment();
        }
    }

    fn checksum(&self, item: Range<usize>, length: usize) -> Option<Range<usize>> {
        let inner = unquoted(self.text, item)?;
        let hex = self.text[inner.clone()].iter().all(u8::is_ascii_hexdigit);
        (inner.len() == length && hex).then_some(inner)
    }

    fn is_skip(&self, item: Range<usize>) -> bool {
        let inner = unquoted(self.text, item.clone()).unwrap_or(item);
        &self.text[inner] == b"SKIP"
    }

    fn word_or_nothing(&mut self) -> Option<()> {
        match self.peek() {
            None | Some(b' ' | b'\t' | b'\n') => Some(()),
            Some(_) => self.word(),
        }
    }

    /// Unquoted text, strings and expansions that run nothing.
    fn word(&mut self) -> Option<()> {
        let start = self.at;
        loop {
            match self.peek() {
                Some(b'\'') => self.single_quoted()?,
                Some(b'"') => self.double_quoted()?,
                Some(b'$') => self.expansion()?,
                Some(b'#') if self.at == start => break,
                Some(byte) if is_plain(byte) => self.at += 1,
                _ => break,
            }
        }
        (self.at > start).then_some(())
    }

    fn single_quoted(&mut self) -> Option<()> {
        self.at += 1;
        self.skip(|byte| !matches!(byte, b'\'' | b'\n'));
        self.eat(b'\'').then_some(())
    }

    fn double_quoted(&mut self) -> Option<()> {
        self.at += 1;
        loop {
            match self.peek()? {
                b'"' => break,
                b'`' | b'\n' => return None,
                b'\\' => self.escape()?,
                b'$' if matches!(self.text.get(self.at + 1), Some(b'(' | b'[')) => return None,
                b'$' if self.text.get(self.at + 1) == Some(&b'{') => self.expansion()?,
                _ => self.at += 1,
            }
        }
        self.at += 1;
        Some(())
    }

    fn escape(&mut self) -> Option<()> {
        let next = *self.text.get(self.at + 1)?;
        self.at += 2;
        (next != b'\n').then_some(())
    }

    /// `$name` or `${...}` with nothing in it that runs a command.
    fn expansion(&mut self) -> Option<()> {
        self.at += 1;
        if !self.eat(b'{') {
            return self.name().map(drop);
        }
        // `${ command; }` and `${| command; }` run it (bash 5.3), so only what
        // can start a parameter is let through.
        let starts = |byte: u8| byte.is_ascii_alphanumeric() || b"_#!".contains(&byte);
        self.peek().filter(|byte| starts(*byte))?;
        loop {
            match self.peek()? {
                b'}' => break,
                b'(' | b')' | b'`' | b'\'' | b'"' | b'{' | b'$' | b'\n' => return None,
                b'\\' => self.escape()?,
                _ => self.at += 1,
            }
        }
        self.at += 1;
        Some(())
    }
}

fn is_plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"_.+:~/,@%=-#{}*?!^".contains(&byte)
}

/// What a pair of matching quotes holds.
fn unquoted(text: &[u8], word: Range<usize>) -> Option<Range<usize>> {
    let [first @ (b'\'' | b'"'), .., last] = text[word.clone()] else {
        return None;
    };
    (first == last).then(|| word.start + 1..word.end - 1)
}

fn sum_length(name: &str) -> Option<usize> {
    let found = SUMS.iter().find(|(sums, _)| {
        name.strip_prefix(sums)
            .is_some_and(|rest| rest.is_empty() || rest.len() > 1 && rest.starts_with('_'))
    });
    found.map(|(_, length)| *length)
}

#[cfg(test)]
#[path = "version_blank_tests.rs"]
mod tests;
