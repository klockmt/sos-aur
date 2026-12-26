use super::*;
use crate::pkgbuild::lexer::{Lexer, Token};

fn word(text: &str) -> Word {
    match Lexer::new(text).next() {
        Ok(Token::Word(word)) => word,
        other => panic!("{other:?}: {text}"),
    }
}

fn vars() -> Vars {
    let mut vars = Vars::default();
    vars.set("v", Value::Scalar("1.2.3_rc".into()));
    vars.set("n", Value::Scalar("tool-bin".into()));
    vars.set("empty", Value::Scalar(String::new()));
    vars.set("a", Value::Array(vec!["x".into(), "y".into()]));
    vars.set("spaced", Value::Scalar("a b".into()));
    let unknown = Value::Unknown {
        why: "why".into(),
        array: false,
    };
    vars.set("u", unknown);
    vars
}

fn words(text: &str) -> Result<Vec<String>, String> {
    array(&[word(text)], &vars())
}

#[test]
fn applies_the_operators_pkgbuilds_use() {
    for (text, expected) in [
        ("$v", "1.2.3_rc"),
        ("\"${n%-bin}\"", "tool"),
        ("${n%%-*}", "tool"),
        ("${v%.*}", "1.2"),
        ("${v%%.*}", "1"),
        ("${v#*.}", "2.3_rc"),
        ("${v##*.}", "3_rc"),
        ("${v/_/-}", "1.2.3-rc"),
        ("${v//./}", "123_rc"),
        ("${n//-bin/}", "tool"),
        ("${v/%/-1}", "1.2.3_rc-1"),
        ("${n/#tool/kit}", "kit-bin"),
        ("${n^^}", "TOOL-BIN"),
        ("${v:0:3}", "1.2"),
        ("${v::1}", "1"),
        ("${v:2}", "2.3_rc"),
        ("${n:-other}", "tool-bin"),
        ("${empty:-other}", "other"),
        ("${a[1]}", "y"),
        ("${a}", "x"),
    ] {
        assert_eq!(words(text), Ok(vec![expected.into()]), "{text}");
    }
}

#[test]
fn arrays_and_braces_make_several_words() {
    assert_eq!(words("p-${a[@]}-s"), Ok(vec!["p-x".into(), "y-s".into()]));
    let braced = words("\"$n\"{,.sig}");
    assert_eq!(braced, Ok(vec!["tool-bin".into(), "tool-bin.sig".into()]));
    assert_eq!(words("$empty"), Ok(Vec::new()));
    assert_eq!(words("\"$empty\""), Ok(vec![String::new()]));
    assert_eq!(words("'{a,b}'"), Ok(vec!["{a,b}".into()]));
}

#[test]
fn what_cannot_be_known_is_an_error() {
    for text in [
        "$u",
        "$unset",
        "${unset:-x}",
        "*.deb",
        "~/x",
        "$spaced",
        "{1..3}",
        "${#v}",
        "${v%[0-9]}",
        "${v/?/x}",
    ] {
        assert!(words(text).is_err(), "{text}");
    }
    assert_eq!(scalar(&word("{a,b}*"), &vars()), Ok("{a,b}*".into()));
}
