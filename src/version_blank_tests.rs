use super::*;

const HEADER: &str = "# Maintainer: x <x@y>\npkgname=app-bin\n_name=${pkgname%-bin}\n\
    pkgver=1.2.3\npkgrel=1\npkgdesc=\"The $_name app (and more)\"\n\
    url=https://example.org/$_name#readme\n\
    source=(\"$_name-$pkgver.tar.gz::$url/v${pkgver//./_}\"\n  'local.sh') # two\n";

fn with_sum(hex: char) -> String {
    let sum = hex.to_string().repeat(64);
    format!("{HEADER}sha256sums=('{sum}'\n            \"SKIP\")\n\npackage() {{\n  :\n}}\n")
}

/// Whether going from `old` to `new` keeps an answer.
fn same(old: &str, new: &str) -> bool {
    let shown = |text: &str| blank(text.as_bytes()).unwrap_or_else(|| text.into());
    shown(old) == shown(new)
}

#[test]
fn a_new_version_and_checksum_look_the_same() {
    let old = with_sum('a');
    let new = with_sum('b')
        .replace("pkgver=1.2.3", "pkgver=2:1.3~rc1+4")
        .replace("pkgrel=1", "pkgrel=2");
    assert!(same(&old, &new));
    assert!(same("pkgver='1'\n", "pkgver='2'\n"));
    let per_arch = |hex: char| format!("b2sums_x86_64+=('{}')\n", hex.to_string().repeat(128));
    assert!(same(&per_arch('1'), &per_arch('2')));
}

#[test]
fn any_other_change_shows() {
    let old = with_sum('a');
    let sum = "a".repeat(64);
    for new in [
        old.replace("\"SKIP\"", &format!("'{sum}'")),
        old.replace(&format!("'{sum}'"), "'SKIP'"),
        old.replace(&format!("'{sum}'"), &sum),
        old.replace(&sum, &"a".repeat(62)),
        old.replace(&sum, &format!("{}g", "a".repeat(63))),
        old.replace("pkgver=1.2.3", "pkgver='1.2.3'"),
        old.replace("pkgver=1.2.3", "pkgver=1.2.3 "),
        old.replace("pkgver=1.2.3", " pkgver=1.2.3"),
        old.replace("pkgver=1.2.3", "pkgver=1.2.3 # new"),
        old.replace("pkgver=1.2.3", "pkgver=1.2.3;id"),
        old.replace("pkgver=1.2.3", "pkgver=$(id)"),
        old.replace("pkgver=1.2.3", "pkgver=1.2.3 id"),
        old.replace("app-bin\n", "other-bin\n"),
        old.replace("  :\n", "  id\n"),
    ] {
        assert!(!same(&old, &new), "{new}");
    }
}

/// Each prefix puts the version line somewhere it is not an assignment of its
/// own, or somewhere this grammar cannot vouch for.
#[test]
fn nothing_is_blanked_after_what_the_grammar_does_not_know() {
    for prefix in [
        "cat <<'pkgver=2'\n",
        "cat <<EOF\n",
        "x='\n",
        "x=\"\n",
        "x=a\\\n",
        "x=(\n",
        "x=$(\n",
        "x=`\n",
        "x=\"$(\n",
        "x=${y:-$(\n",
        "x=$'\\''\n",
        "f() {\n",
        "((\n",
        "[[ -n a &&\n",
        "true |\n",
        "if true; then\n",
    ] {
        let text = |version: u8| format!("{prefix}pkgver={version}\n");
        assert_eq!(blank(text(1).as_bytes()), None, "{prefix:?}");
    }
    assert_eq!(
        blank(b"a=(\npkgver=1\n)\n"),
        None,
        "an item of another array"
    );
    assert_eq!(blank(b"x=1\0\npkgver=1\n"), None);
}

#[test]
fn a_checksum_array_with_anything_else_is_kept() {
    let sum = "a".repeat(64);
    for text in [
        format!("sha256sums=('{sum}' \"$x\")\n"),
        format!("sha256sums=('{sum}' 'curl')\n"),
        format!("_sha256sums=('{sum}')\n"),
        format!("sha256sumsx=('{sum}')\n"),
        format!("md5sums=('{sum}')\n"),
        format!("sha256sums=('{sum}') id\n"),
    ] {
        assert_eq!(blank(text.as_bytes()), None, "{text}");
    }
}

/// bash 5.3 runs `${ command; }`, so it can open a heredoc that the next
/// version line ends.
#[test]
fn a_command_substitution_in_braces_ends_the_header() {
    for open in ["x=${ ", "x=\"${ ", "x=${| ", "x=${\t", "x=a${ "] {
        let close = if open.contains('"') { "\"" } else { "" };
        let text = |version: u8| format!("{open}cat <<pkgver=2; }}{close}\npkgver={version}\n");
        assert_eq!(blank(text(1).as_bytes()), None, "{open:?}");
    }
    for name in ["${_a}", "${#a[@]}", "${!a}", "${1}"] {
        let text = format!("x={name}\npkgver=1\n");
        assert!(blank(text.as_bytes()).is_some(), "{name}");
    }
}

/// Found by comparing with `bash -n`: each leaves bash inside something.
#[test]
fn brackets_and_a_hash_after_a_parenthesis_end_the_header() {
    for prefix in ["y=([)", "y=( [ )", "x=a[", "y=()#\"", "y=()#'", "y=(a)#("] {
        let text = format!("{prefix}\npkgver=1\n");
        assert_eq!(blank(text.as_bytes()), None, "{prefix}");
    }
    for prefix in ["y=() # \"", "y=(a)\t#(", "  # '", "x=1 #("] {
        let text = format!("{prefix}\npkgver=1\n");
        assert!(blank(text.as_bytes()).is_some(), "{prefix}");
    }
}
