use super::*;

fn tokens(text: &str) -> Result<Vec<Token>, String> {
    let mut lexer = Lexer::new(text);
    let mut all = Vec::new();
    loop {
        match lexer.next()? {
            Token::End => return Ok(all),
            token => all.push(token),
        }
    }
}

#[test]
fn splits_words_and_operators() {
    let found = tokens("a=(x 'y z');; b && c 1>&2\n").expect("tokens");
    let ops: Vec<_> = found
        .iter()
        .filter_map(|token| match token {
            Token::Op(op) => Some(*op),
            _ => None,
        })
        .collect();
    assert_eq!(ops, ["(", ")", ";;", "&&", ">&", "\n"]);
}

#[test]
fn refuses_whatever_would_run_a_command() {
    for text in [
        "$(x)",
        "\"$(x)\"",
        "`x`",
        "\"`x`\"",
        "$((1))",
        "$[1]",
        "${a[i]}",
        "${a:i}",
        "${a@P}",
        "${a[0]:x}",
        "${a:-$(x)}",
        "${a:-${b}}",
        "${!v}",
        "$'x'",
        "$\"x\"",
        "$@",
        "\"$1\"",
        "$_",
        "{$,}x",
        "'open",
        "\"open",
    ] {
        assert!(tokens(text).is_err(), "{text}");
    }
    for text in [
        "${a[@]}",
        "${a[0]:-x}",
        "${a:1:2}",
        "${#a[@]}",
        "\"a$\"",
        "'$(x)'",
    ] {
        assert!(tokens(text).is_ok(), "{text}");
    }
}
