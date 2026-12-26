use super::*;

fn operator_of(inner: &str) -> Operator {
    parse(inner).unwrap_or_else(|why| panic!("{why}")).operator
}

#[test]
fn reads_the_forms_recipes_use() {
    let of = parse("source[@]").expect("known");
    assert_eq!((of.name.as_str(), of.subscript), ("source", Subscript::All));
    assert_eq!(operator_of("pkgver"), Operator::None);
    assert_eq!(operator_of("_a::3"), Operator::Substring(0, Some(3)));
    assert_eq!(
        operator_of("_a^^"),
        Operator::Case {
            upper: true,
            all: true
        }
    );
    assert_eq!(operator_of("_a//./-"), Operator::Replace("/./-".into()));
    let trim = Operator::Trim {
        suffix: false,
        longest: true,
        pattern: "*.".into(),
    };
    assert_eq!(operator_of("_a##*."), trim);
    let default = Operator::Default {
        colon: true,
        word: "$_b".into(),
    };
    assert_eq!(operator_of("_a:-$_b"), default);
    for harmless in ["#_a", "#_a[@]", "!_a[@]", "_a:+x", "_a%%[a-z]*"] {
        parse(harmless).unwrap_or_else(|why| panic!("{why}"));
    }
}

#[test]
fn refuses_what_could_run_set_or_stop() {
    for inner in [
        "_a:-$(id)",
        "_a:-$[x=1]",
        "_a:-<(id)",
        "_a%$((1))",
        "_a:-$$",
        "_a@P",
        "_a?",
        "_a:?gone",
        "!_a",
        "_a[x=1]",
        "_a[010]",
        "_a:x",
        "_a:",
        "_a: -3",
        "_a:010",
        "_a:-${b:=c",
        "_a:-'b'",
        "_",
        "1",
        "@",
    ] {
        assert!(parse(inner).is_err(), "{inner}");
    }
    assert!(named("_").is_err());
    assert!(
        named("RANDOM").is_ok(),
        "unset here, so never a known value"
    );
}
