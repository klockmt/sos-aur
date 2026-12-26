//! Bash's word expansion, for the forms PKGBUILDs use in their sources. `Err`
//! means the result cannot be known from the text.

use super::lexer::{Part, Word};
use super::param::{Expansion, Operator, Subscript};
use super::vars::{Value, Vars, WORD_COST};

/// An assignment to a plain variable: no splitting and no brace expansion.
pub fn scalar(word: &Word, vars: &Vars) -> Result<String, String> {
    let mut out = String::new();
    for part in word {
        match part {
            Part::Text { text, quoted } => {
                let at_start = out.is_empty() && text.starts_with('~');
                if !quoted && (at_start || text.contains(":~")) {
                    return Err("a ~ expands to a home directory".into());
                }
                out.push_str(text);
            }
            Part::Param { of, .. } => {
                let value = parameter(of, vars)?.0.join(" ");
                vars.spend(value.len())?;
                out.push_str(&value);
            }
        }
    }
    Ok(out)
}

pub fn array(words: &[Word], vars: &Vars) -> Result<Vec<String>, String> {
    let mut all = Vec::new();
    for word in words {
        for variant in braces(word, vars)? {
            all.extend(fields(&variant, vars)?);
        }
    }
    Ok(all)
}

/// The words one word of an array turns into.
fn fields(word: &Word, vars: &Vars) -> Result<Vec<String>, String> {
    if only_an_empty_list(word, vars) {
        return Ok(Vec::new());
    }
    let (mut fields, mut quoted_somewhere) = (vec![String::new()], false);
    for part in word {
        match part {
            Part::Text { text, quoted } => {
                quoted_somewhere |= quoted;
                push_text(&mut fields, text, *quoted)?;
            }
            Part::Param { of, quoted, .. } => {
                quoted_somewhere |= quoted;
                push_expansion(&mut fields, of, *quoted, vars)?;
            }
        }
    }
    if fields == [""] {
        return nothing_left(word, quoted_somewhere, vars);
    }
    Ok(fields)
}

fn push_expansion(
    fields: &mut Vec<String>,
    of: &Expansion,
    quoted: bool,
    vars: &Vars,
) -> Result<(), String> {
    let values = joined(of, parameter(of, vars)?, quoted);
    let cost = values.0.iter().map(|one| one.len() + WORD_COST);
    vars.spend(cost.sum())?;
    push_parameter(fields, values, quoted)
}

/// What a word that expanded to nothing leaves behind: unquoted, no word.
/// Quoted, one empty word, except that bash has its own rules beside an empty
/// `[@]`.
fn nothing_left(word: &Word, quoted: bool, vars: &Vars) -> Result<Vec<String>, String> {
    if !quoted {
        return Ok(Vec::new());
    }
    if word.iter().any(|part| is_empty_list(part, vars)) {
        return Err("an empty array is expanded beside something else".into());
    }
    Ok(vec![String::new()])
}

/// `"${empty[@]}"` and nothing more, which is no word at all. The lexer puts
/// an empty text where a quote opens.
fn only_an_empty_list(word: &Word, vars: &Vars) -> bool {
    matches!(
        &word[..],
        [Part::Text { text, quoted: true }, list @ Part::Param { quoted: true, .. }]
            if text.is_empty() && is_empty_list(list, vars)
    )
}

fn is_empty_list(part: &Part, vars: &Vars) -> bool {
    match part {
        Part::Param { of, .. } if of.subscript == Subscript::All => {
            parameter(of, vars).is_ok_and(|(values, _)| values.is_empty())
        }
        _ => false,
    }
}

/// `"${name[*]}"` is one word.
fn joined(of: &Expansion, values: (Vec<String>, bool), quoted: bool) -> (Vec<String>, bool) {
    match of.subscript {
        Subscript::Joined if quoted => (vec![values.0.join(" ")], false),
        _ => values,
    }
}

fn push_text(fields: &mut [String], text: &str, quoted: bool) -> Result<(), String> {
    let starts = fields.iter().all(String::is_empty);
    let tilde = (starts && text.starts_with('~')) || text.contains(":~") || text.contains("=~");
    if !quoted && (text.contains(['*', '?', '[']) || tilde) {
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
    // Unquoted, an empty element vanishes.
    let vanishing = values.len() > 1 && values.iter().any(String::is_empty);
    if !quoted && (vanishing || values.iter().any(splits)) {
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
fn braces(word: &Word, vars: &Vars) -> Result<Vec<Word>, String> {
    let Some((at, text)) = opening(word) else {
        return Ok(vec![word.clone()]);
    };
    if joins_a_name(word) {
        return Err("a brace expansion changes which variable is read".into());
    }
    let Some((before, choices, after)) = choice(text) else {
        return Err("a brace expansion is not understood".into());
    };
    let mut all = Vec::new();
    for one in choices.split(',') {
        // Each pair multiplies the words: thirty would fill the memory.
        vars.spend(WORD_COST * word.len() + text.len())?;
        let chosen = format!("{before}{one}{after}");
        all.extend(braces(&with_text(word, at, chosen), vars)?);
    }
    Ok(all)
}

/// `word` with the unquoted text `text` as its part number `at`.
fn with_text(word: &Word, at: usize, text: String) -> Word {
    let mut variant = word.clone();
    variant[at] = Part::Text {
        text,
        quoted: false,
    };
    variant
}

/// Braces are expanded first, so an unquoted `$name` can take on what follows.
fn joins_a_name(word: &Word) -> bool {
    let glued = |next: &Part| match next {
        Part::Text {
            text,
            quoted: false,
        } => text.starts_with(|c: char| c.is_ascii_alphanumeric() || "_{},".contains(c)),
        _ => false,
    };
    word.windows(2).any(|pair| {
        matches!(
            pair[0],
            Part::Param {
                quoted: false,
                braced: false,
                ..
            }
        ) && glued(&pair[1])
    })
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

/// The values of an expansion, and whether it is a whole array.
fn parameter(of: &Expansion, vars: &Vars) -> Result<(Vec<String>, bool), String> {
    let value = vars.get(&of.name);
    if let Operator::Default { colon: true, word } = &of.operator
        && of.subscript == Subscript::None
    {
        return with_default(value, word).map(|one| (vec![one], false));
    }
    let elements = value
        .ok_or_else(|| format!("${} is not set in the PKGBUILD", of.name))?
        .elements()?;
    let (chosen, many) = select(elements, of.subscript);
    // Asked before the elements are: with none there is nothing to refuse for.
    if (many || chosen.is_empty()) && !by_element(&of.operator) {
        return Err(unworked(&of.operator));
    }
    let changed = chosen.iter().map(|one| apply(one, &of.operator, vars));
    Ok((changed.collect::<Result<_, _>>()?, many))
}

/// What bash does to a whole array one element at a time. Not a substring,
/// which takes elements, nor a length or a default, which even an empty array
/// has.
fn by_element(operator: &Operator) -> bool {
    matches!(
        operator,
        Operator::None | Operator::Case { .. } | Operator::Trim { .. } | Operator::Replace(_)
    )
}

fn unworked(operator: &Operator) -> String {
    format!("the value of an expansion {operator:?} is not worked out")
}

fn select(elements: &[String], subscript: Subscript) -> (Vec<String>, bool) {
    let index = match subscript {
        Subscript::All | Subscript::Joined => return (elements.to_vec(), true),
        Subscript::Index(index) => index,
        Subscript::None => 0,
    };
    // To an element that is not there bash applies no operator: `${x/%/r}` of
    // an empty array is nothing, of an empty string `r`.
    (elements.get(index).cloned().into_iter().collect(), false)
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

/// An operand that means itself, as pattern, replacement or default.
fn literal(text: &str) -> Result<&str, String> {
    if text.contains(['$', '[', ']', '(', ')', '|', '~']) {
        return Err("an expansion or pattern inside another is not understood".into());
    }
    Ok(text)
}

fn apply(value: &str, operator: &Operator, vars: &Vars) -> Result<String, String> {
    vars.spend(value.len())?;
    match operator {
        Operator::None => Ok(value.into()),
        // bash folds case and counts characters by the locale.
        Operator::Case { upper, all: true } if value.is_ascii() => Ok(match upper {
            true => value.to_ascii_uppercase(),
            false => value.to_ascii_lowercase(),
        }),
        Operator::Substring(start, length) if value.is_ascii() => {
            let length = length.unwrap_or(usize::MAX);
            Ok(value.chars().skip(*start).take(length).collect())
        }
        Operator::Trim { .. } => trimmed(value, operator, vars),
        Operator::Replace(rest) => replaced(value, rest, vars),
        _ => Err(unworked(operator)),
    }
}

fn trimmed(value: &str, operator: &Operator, vars: &Vars) -> Result<String, String> {
    let Operator::Trim {
        suffix,
        longest,
        pattern,
    } = operator
    else {
        return Ok(value.into());
    };
    let pattern = literal(pattern)?;
    if pattern.contains('?') && !value.is_ascii() {
        return Err("characters are counted by the locale".into());
    }
    // Every place to cut is tried against the pattern.
    vars.spend((value.len() + 1).saturating_mul(value.len() + pattern.len() + 1))?;
    Ok(cut(value, pattern, *suffix, *longest))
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
fn replaced(value: &str, operator: &str, vars: &Vars) -> Result<String, String> {
    let kind = operator
        .chars()
        .next()
        .filter(|first| "/#%".contains(*first));
    let rest = &operator[usize::from(kind.is_some())..];
    let (pattern, new) = pattern_and_new(rest, kind);
    let (pattern, new) = (literal(pattern)?, literal(new)?);
    if pattern.contains(['*', '?']) || new.contains('&') {
        return Err("a replacement is not understood".into());
    }
    let places = match (kind, pattern) {
        (_, "") => 1,
        (Some('#' | '%'), _) => 1,
        _ => value.matches(pattern).count(),
    };
    vars.spend(places.saturating_mul(new.len()))?;
    Ok(replace(value, kind, pattern, new))
}

/// The two sides of the `/`. After `//`, a `/` the pattern starts with is part
/// of it: `${x////}` removes every slash.
fn pattern_and_new(rest: &str, kind: Option<char>) -> (&str, &str) {
    let from = usize::from(kind == Some('/') && rest.starts_with('/'));
    match rest[from..].find('/') {
        Some(at) => (&rest[..from + at], &rest[from + at + 1..]),
        None => (rest, ""),
    }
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

/// A shell pattern of plain characters, `*` and `?`. On a mismatch only the
/// last `*` is retried, so the work stays the product of the two lengths.
fn matches(pattern: &str, text: &str) -> bool {
    let [pattern, text] = [pattern, text].map(|one| one.chars().collect::<Vec<char>>());
    let (mut at, mut read, mut star) = (0, 0, None::<(usize, usize)>);
    while read < text.len() {
        match pattern.get(at) {
            Some('*') => (star, at) = (Some((at, read)), at + 1),
            Some(&wanted) if wanted == '?' || wanted == text[read] => {
                at += 1;
                read += 1;
            }
            _ => {
                let Some((back, from)) = star else {
                    return false;
                };
                (at, read, star) = (back + 1, from + 1, Some((back, from + 1)));
            }
        }
    }
    pattern[at..].iter().all(|wanted| *wanted == '*')
}

#[cfg(test)]
#[path = "expand_tests.rs"]
mod tests;
