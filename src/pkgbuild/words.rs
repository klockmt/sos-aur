//! What single words of the PKGBUILD's top level say: a function's first line,
//! an assignment, a variable makepkg knows.

use super::lexer::{Part, Word};
use super::param::plain_number;
use super::vars::{Assigned, Assignment};

/// The variables makepkg reads from a PKGBUILD.
const KNOWN: [&str; 22] = [
    "pkgname",
    "pkgbase",
    "pkgver",
    "pkgrel",
    "epoch",
    "pkgdesc",
    "arch",
    "url",
    "license",
    "groups",
    "depends",
    "makedepends",
    "checkdepends",
    "optdepends",
    "provides",
    "conflicts",
    "replaces",
    "backup",
    "options",
    "install",
    "changelog",
    "noextract",
];
/// Variables that may also come with an architecture, such as `source_x86_64`.
const PER_ARCH: [&str; 14] = [
    "source",
    "depends",
    "makedepends",
    "checkdepends",
    "optdepends",
    "provides",
    "conflicts",
    "replaces",
    "md5sums",
    "sha1sums",
    "sha256sums",
    "sha512sums",
    "b2sums",
    "cksums",
];
/// The name of the function whose definition starts here.
pub fn function_header(text: &str) -> Option<&str> {
    let (head, rest) = text.split_once('\n')?;
    let head = head.strip_prefix("function ").unwrap_or(head);
    let name = head.strip_suffix(" () ")?;
    (rest.starts_with("{ \n") && !name.contains(' ')).then_some(name)
}

/// The word's text, when it is all unquoted and plain.
pub fn plain(word: &[Part]) -> Option<&str> {
    match word {
        [
            Part::Text {
                text,
                quoted: false,
            },
        ] => Some(text),
        _ => None,
    }
}

/// `name=`, `name+=` or `name[1]=` at the start of a word, and what follows.
pub fn assignment(word: &[Part]) -> Option<(Assignment, Word)> {
    let text = leading_text(word)?;
    let (target, value) = text.split_once('=')?;
    let (target, appends) = match target.strip_suffix('+') {
        Some(target) => (target, true),
        None => (target, false),
    };
    let (name, index) = indexed(target)?;
    if !is_name(name) {
        return None;
    }
    let found = Assignment {
        name: name.into(),
        index,
        appends,
        value: Assigned::Word(Word::new()),
    };
    Some((found, value_of(value, &word[1..])))
}

/// The unquoted text a word starts with.
fn leading_text(word: &[Part]) -> Option<&str> {
    match word.first() {
        Some(Part::Text {
            text,
            quoted: false,
        }) => Some(text),
        _ => None,
    }
}

/// `name[1]` as the name and the index; a subscript that is not a number is no
/// assignment this reads.
fn indexed(target: &str) -> Option<(&str, Option<usize>)> {
    match target.strip_suffix(']').and_then(|t| t.split_once('[')) {
        Some((name, index)) => Some((name, Some(plain_number(index)?))),
        None => Some((target, None)),
    }
}

pub fn is_name(name: &str) -> bool {
    let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
    !name.is_empty() && name.chars().all(named) && !name.starts_with(|c: char| c.is_ascii_digit())
}

/// The text after `=` in the first part, and the parts that follow.
fn value_of(first: &str, rest: &[Part]) -> Word {
    let text = (!first.is_empty()).then(|| Part::Text {
        text: first.into(),
        quoted: false,
    });
    text.into_iter().chain(rest.iter().cloned()).collect()
}

/// `_` names are the recipe's own; a few others only change the package.
pub fn is_pkgbuild_variable(name: &str) -> bool {
    let per_arch = PER_ARCH.iter().any(|known| {
        name.strip_prefix(known)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
    });
    let sums = ["sha224sums", "sha384sums"]
        .iter()
        .any(|known| name.starts_with(known));
    per_arch
        || sums
        || KNOWN.contains(&name)
        || name.starts_with('_')
        || name.starts_with("COMPRESS")
        || ["PKGEXT", "SRCEXT", "validpgpkeys"].contains(&name)
}

/// Whether makepkg clears `name` before it sources the PKGBUILD; the others may
/// come from the environment or makepkg.conf.
pub fn makepkg_unsets(name: &str) -> bool {
    let kept = name.starts_with('_') || name.starts_with("COMPRESS");
    is_pkgbuild_variable(name) && !kept && !["PKGEXT", "SRCEXT"].contains(&name)
}

pub fn only_globbing(words: &[Word]) -> bool {
    let words: Vec<_> = words.iter().map(|word| plain(word)).collect();
    let harmless = ["extglob", "nullglob", "globstar"];
    matches!(words.first(), Some(Some("-s" | "-u")))
        && words[1..]
            .iter()
            .all(|word| word.is_some_and(|word| harmless.contains(&word)))
}
