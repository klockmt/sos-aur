//! What is inside `${…}`: a name, a subscript and one operator, each from a
//! known list. Expanding any of these runs nothing and sets nothing, except
//! `:=` and `=`, which the walker takes only from `:`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subscript {
    None,
    /// `[@]`: every element, each its own word.
    All,
    /// `[*]`: every element, one word when quoted.
    Joined,
    Index(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operator {
    None,
    /// `:-word`, or `-word` without the colon.
    Default {
        colon: bool,
        word: String,
    },
    /// `:=word`, or `=word`.
    Assign {
        colon: bool,
        word: String,
    },
    /// `^^` and `,,`; `all` is false for `^` and `,`.
    Case {
        upper: bool,
        all: bool,
    },
    Substring(usize, Option<usize>),
    Trim {
        suffix: bool,
        longest: bool,
        pattern: String,
    },
    /// What follows the first `/`.
    Replace(String),
    /// `#name` and `#name[@]`: always one number.
    Length,
    /// Harmless, and not worked out: `:+`, `!name[@]`.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expansion {
    pub name: String,
    pub subscript: Subscript,
    pub operator: Operator,
}

/// `$name`.
pub fn named(name: &str) -> Result<Expansion, String> {
    if !is_variable(name) {
        return Err(format!("it uses the special parameter ${name}"));
    }
    Ok(Expansion {
        name: name.into(),
        subscript: Subscript::None,
        operator: Operator::None,
    })
}

/// The inside of `${…}`.
pub fn parse(inner: &str) -> Result<Expansion, String> {
    let refused = || format!("it uses the expansion ${{{inner}}}");
    if !operands_are_harmless(inner) {
        return Err(refused());
    }
    if let Some(of) = length_or_keys(inner) {
        return Ok(of);
    }
    let (name, rest) = split_name(inner);
    if !is_variable(name) {
        return Err(refused());
    }
    let (subscript, rest) = subscript(rest).ok_or_else(refused)?;
    Ok(Expansion {
        name: name.into(),
        subscript,
        operator: operator(rest).ok_or_else(refused)?,
    })
}

/// `_` alone is bash's: the last argument of the command before.
fn is_variable(name: &str) -> bool {
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let starts = |c: char| c.is_ascii_alphabetic() || c == '_';
    name != "_" && name.starts_with(starts) && name.chars().all(named)
}

fn split_name(text: &str) -> (&str, &str) {
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.split_at(text.find(|c| !named(c)).unwrap_or(text.len()))
}

/// Nothing after the name may quote, redirect, run or compute: every `$` there
/// starts a plain variable.
fn operands_are_harmless(inner: &str) -> bool {
    let quoting = ['`', '\\', '\'', '"', '{', '<', '>'];
    let plain_references = inner.split('$').skip(1).all(|after| {
        let (name, _) = split_name(after);
        is_variable(name)
    });
    !inner.contains(quoting) && plain_references
}

/// `#name`, `#name[@]` and `!name[@]`.
fn length_or_keys(inner: &str) -> Option<Expansion> {
    let (kind, rest) = inner.split_at_checked(1)?;
    let (name, rest) = split_name(rest);
    let (subscript, rest) = subscript(rest)?;
    let whole = matches!(subscript, Subscript::All | Subscript::Joined);
    let operator = match kind {
        "#" => Operator::Length,
        "!" if whole => Operator::Other,
        _ => return None,
    };
    (rest.is_empty() && is_variable(name)).then(|| Expansion {
        name: name.into(),
        subscript,
        operator,
    })
}

/// A subscript is `@`, `*` or a plain number: anything else is arithmetic.
fn subscript(rest: &str) -> Option<(Subscript, &str)> {
    let Some(inside) = rest.strip_prefix('[') else {
        return Some((Subscript::None, rest));
    };
    let (inside, rest) = inside.split_once(']')?;
    let subscript = match inside {
        "@" => Subscript::All,
        "*" => Subscript::Joined,
        number => Subscript::Index(plain_number(number)?),
    };
    Some((subscript, rest))
}

/// A leading zero would make bash read it as octal.
pub fn plain_number(text: &str) -> Option<usize> {
    let digits = text.chars().all(|c| c.is_ascii_digit());
    let octal = text.len() > 1 && text.starts_with('0');
    (digits && !octal).then(|| text.parse().ok()).flatten()
}

fn operator(rest: &str) -> Option<Operator> {
    if rest.is_empty() {
        return Some(Operator::None);
    }
    if let Some(range) = rest.strip_prefix(':')
        && !range.starts_with(['-', '=', '+'])
    {
        return substring(range);
    }
    defaulting(rest)
        .or_else(|| case_or_trim(rest))
        .or_else(|| Some(Operator::Replace(rest.strip_prefix('/')?.into())))
}

/// `N` and `N:M`, both plain numbers: anything else is arithmetic.
fn substring(range: &str) -> Option<Operator> {
    let (start, length) = match range.split_once(':') {
        Some((start, length)) => (start, Some(plain_number(length)?)),
        None => (range, None),
    };
    let start = match start {
        // `${x::3}` starts at 0; `${x:}` is an error, and bash drops the command.
        "" if length.is_some() => 0,
        number => plain_number(number)?,
    };
    Some(Operator::Substring(start, length))
}

/// `-`, `=` and `+`, with or without the colon. `?` stops makepkg, so it is
/// not among them.
fn defaulting(rest: &str) -> Option<Operator> {
    let (colon, rest) = match rest.strip_prefix(':') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let (sign, word) = rest.split_at_checked(1)?;
    let word = word.to_string();
    match sign {
        "-" => Some(Operator::Default { colon, word }),
        "=" => Some(Operator::Assign { colon, word }),
        "+" => Some(Operator::Other),
        _ => None,
    }
}

fn case_or_trim(rest: &str) -> Option<Operator> {
    let upper = rest.starts_with('^');
    if upper || rest.starts_with(',') {
        let all = rest == "^^" || rest == ",,";
        return Some(Operator::Case { upper, all });
    }
    let (kind, pattern) = ["%%", "%", "##", "#"]
        .into_iter()
        .find_map(|kind| Some((kind, rest.strip_prefix(kind)?)))?;
    Some(Operator::Trim {
        suffix: kind.starts_with('%'),
        longest: kind.len() == 2,
        pattern: pattern.into(),
    })
}

#[cfg(test)]
#[path = "param_tests.rs"]
mod tests;
