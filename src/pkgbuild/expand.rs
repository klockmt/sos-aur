//! Bash's word expansion, for the forms PKGBUILDs use in their sources. `Err`
//! means the result cannot be known from the text.

use super::lexer::{Part, Word};
use super::vars::{Value, Vars};

/// An assignment to a plain variable: no splitting and no brace expansion.
pub fn scalar(word: &Word, vars: &Vars) -> Result<String, String> {
    let mut out = String::new();
    for part in word {
        match part {
            Part::Text { text, .. } => out.push_str(text),
            Part::Param { inner, .. } => out.push_str(&parameter(inner, vars)?.0.join(" ")),
        }
    }
    Ok(out)
}

pub fn array(words: &[Word], vars: &Vars) -> Result<Vec<String>, String> {
    let mut all = Vec::new();
    for word in words {
        for variant in braces(word)? {
            all.extend(fields(&variant, vars)?);
        }
    }
    Ok(all)
}

/// The words one word of an array turns into.
fn fields(word: &Word, vars: &Vars) -> Result<Vec<String>, String> {
    let mut fields = vec![String::new()];
    let mut quoted_somewhere = false;
    for part in word {
        match part {
            Part::Text { text, quoted } => {
                quoted_somewhere |= quoted;
                push_text(&mut fields, text, *quoted)?;
            }
            Part::Param { inner, quoted } => {
                quoted_somewhere |= quoted;
                push_parameter(&mut fields, parameter(inner, vars)?, *quoted)?;
            }
        }
    }
    // An unquoted expansion of nothing leaves no word behind.
    if !quoted_somewhere && fields == [""] {
        fields.clear();
    }
    Ok(fields)
}

fn push_text(fields: &mut [String], text: &str, quoted: bool) -> Result<(), String> {
    let starts = fields.iter().all(String::is_empty);
    if !quoted && (text.contains(['*', '?', '[']) || (starts && text.starts_with('~'))) {
        return Err("a pattern depends on the files around it".into());
    }
    if let Some(last) = fields.last_mut() {
        last.push_str(text);
    }
    Ok(())
}

fn push_parameter(
    fields: &mut Vec<String>,
    (values, many): (Vec<String>, bool),
    quoted: bool,
) -> Result<(), String> {
    let splits = |value: &String| value.contains([' ', '\t', '\n', '*', '?', '[']);
    if !quoted && values.iter().any(splits) {
        return Err("a value would be split unquoted".into());
    }
    let mut values = values.into_iter();
    let first = values.next().unwrap_or_default();
    if let Some(last) = fields.last_mut() {
        last.push_str(&first);
    }
    if many {
        fields.extend(values);
    }
    Ok(())
}

/// `pre{a,b}post` as `preapost prebpost`, when the braces are unquoted.
fn braces(word: &Word) -> Result<Vec<Word>, String> {
    let Some((at, text)) = opening(word) else {
        return Ok(vec![word.clone()]);
    };
    let Some((before, choices, after)) = choice(text) else {
        return Err("a brace expansion is not understood".into());
    };
    let mut all = Vec::new();
    for one in choices.split(',') {
        let mut variant = word.clone();
        variant[at] = Part::Text {
            text: format!("{before}{one}{after}"),
            quoted: false,
        };
        all.extend(braces(&variant)?);
    }
    Ok(all)
}

/// The first unquoted part with a `{`.
fn opening(word: &Word) -> Option<(usize, &str)> {
    word.iter().enumerate().find_map(|(at, part)| match part {
        Part::Text {
            text,
            quoted: false,
        } if text.contains('{') => Some((at, text.as_str())),
        _ => None,
    })
}

/// The text before, between and after the first `{a,b}`.
fn choice(text: &str) -> Option<(&str, &str, &str)> {
    let (before, rest) = text.split_once('{')?;
    let (choices, after) = rest.split_once('}')?;
    let listed = choices.contains(',') && !choices.contains('{');
    listed.then_some((before, choices, after))
}

/// The values of `${inner}`, and whether it is a whole array.
fn parameter(inner: &str, vars: &Vars) -> Result<(Vec<String>, bool), String> {
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let end = inner.find(|c| !named(c)).unwrap_or(inner.len());
    let (name, rest) = inner.split_at(end);
    if name.is_empty() {
        return Err(format!("${{{inner}}} is not understood"));
    }
    let (subscript, operator) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((subscript, operator)) => (Some(subscript), operator),
        None => (None, rest),
    };
    let value = vars.get(name);
    if let Some(default) = operator.strip_prefix(":-").filter(|_| subscript.is_none()) {
        return with_default(value, default).map(|one| (vec![one], false));
    }
    let elements = value
        .ok_or_else(|| format!("${name} is not set in the PKGBUILD"))?
        .elements()?;
    let (chosen, many) = select(elements, subscript);
    let changed = chosen.iter().map(|one| apply(one, operator));
    Ok((changed.collect::<Result<_, _>>()?, many))
}

fn select(elements: &[String], subscript: Option<&str>) -> (Vec<String>, bool) {
    if matches!(subscript, Some("@" | "*")) {
        return (elements.to_vec(), true);
    }
    let index = subscript.and_then(|s| s.parse().ok()).unwrap_or(0_usize);
    (
        vec![elements.get(index).cloned().unwrap_or_default()],
        false,
    )
}

/// Only for a value set here: one from the environment could be anything.
fn with_default(value: Option<&Value>, default: &str) -> Result<String, String> {
    let value = value.ok_or("a variable with a default may come from the environment")?;
    let first = value.elements()?.first().cloned().unwrap_or_default();
    if !first.is_empty() {
        return Ok(first);
    }
    literal(default).map(String::from)
}

fn literal(text: &str) -> Result<&str, String> {
    if text.contains(['$', '[', ']']) {
        return Err("an expansion inside another is not understood".into());
    }
    Ok(text)
}

fn apply(value: &str, operator: &str) -> Result<String, String> {
    let unknown = || format!("the expansion {operator:?} is not understood");
    match operator {
        "" => Ok(value.into()),
        "^^" => Ok(value.to_uppercase()),
        ",," => Ok(value.to_lowercase()),
        _ => {
            if let Some(range) = operator.strip_prefix(':') {
                return substring(value, range).ok_or_else(unknown);
            }
            if let Some(replace) = operator.strip_prefix('/') {
                return replaced(value, replace);
            }
            trimmed(value, operator).ok_or_else(unknown)?
        }
    }
}

fn substring(value: &str, range: &str) -> Option<String> {
    let mut numbers = range.split(':');
    let start = match numbers.next()? {
        "" => 0,
        start => start.parse().ok()?,
    };
    let length = match numbers.next() {
        Some(length) => length.parse().ok()?,
        None => usize::MAX,
    };
    Some(value.chars().skip(start).take(length).collect())
}

/// `%`, `%%`, `#` and `##`.
fn trimmed(value: &str, operator: &str) -> Option<Result<String, String>> {
    let (kind, pattern) = ["%%", "%", "##", "#"]
        .into_iter()
        .find_map(|kind| Some((kind, operator.strip_prefix(kind)?)))?;
    let suffix = kind.starts_with('%');
    let longest = kind.len() == 2;
    Some(literal(pattern).map(|pattern| cut(value, pattern, suffix, longest)))
}

/// `value` without the shortest or longest end that matches `pattern`.
fn cut(value: &str, pattern: &str, suffix: bool, longest: bool) -> String {
    let cuts: Vec<usize> = (0..=value.len())
        .filter(|at| value.is_char_boundary(*at))
        .collect();
    let part = |at: usize| if suffix { &value[at..] } else { &value[..at] };
    let matching = |at: &&usize| matches(pattern, part(**at));
    // The longest match starts first for a suffix and ends last for a prefix.
    let found = match suffix == longest {
        true => cuts.iter().find(matching),
        false => cuts.iter().rev().find(matching),
    };
    match found {
        Some(at) if suffix => value[..*at].into(),
        Some(at) => value[*at..].into(),
        None => value.into(),
    }
}

/// `/pattern/new`, `//pattern/new`, `/#pattern/new` and `/%pattern/new`, for a
/// pattern that is plain text.
fn replaced(value: &str, operator: &str) -> Result<String, String> {
    let kind = operator
        .chars()
        .next()
        .filter(|first| "/#%".contains(*first));
    let rest = &operator[usize::from(kind.is_some())..];
    let (pattern, new) = rest.split_once('/').unwrap_or((rest, ""));
    let (pattern, new) = (literal(pattern)?, literal(new)?);
    if pattern.contains(['*', '?']) || new.contains('&') {
        return Err("a replacement is not understood".into());
    }
    Ok(replace(value, kind, pattern, new))
}

fn replace(value: &str, kind: Option<char>, pattern: &str, new: &str) -> String {
    let at_start = || {
        value
            .strip_prefix(pattern)
            .map(|tail| format!("{new}{tail}"))
    };
    let at_end = || {
        value
            .strip_suffix(pattern)
            .map(|head| format!("{head}{new}"))
    };
    match kind {
        Some('#') => at_start().unwrap_or_else(|| value.into()),
        Some('%') => at_end().unwrap_or_else(|| value.into()),
        _ if pattern.is_empty() => value.into(),
        Some(_) => value.replace(pattern, new),
        None => value.replacen(pattern, new, 1),
    }
}

/// A shell pattern of plain characters, `*` and `?`.
fn matches(pattern: &str, text: &str) -> bool {
    let mut chars = pattern.chars();
    match chars.next() {
        None => text.is_empty(),
        Some('*') => (0..=text.len())
            .filter(|at| text.is_char_boundary(*at))
            .any(|at| matches(chars.as_str(), &text[at..])),
        Some(wanted) => {
            let mut left = text.chars();
            left.next()
                .is_some_and(|found| wanted == '?' || found == wanted)
                && matches(chars.as_str(), left.as_str())
        }
    }
}

#[cfg(test)]
#[path = "expand_tests.rs"]
mod tests;
