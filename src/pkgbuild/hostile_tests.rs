//! Recipes written to be read as one thing and run as another. For each, the
//! reader either says it cannot tell or agrees with what bash does when
//! sourcing the file as makepkg does.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use super::*;
use crate::runner::SystemRunner;

/// What bash ends up with, by name.
fn sourced(dir: &Path) -> HashMap<String, Vec<String>> {
    let script = dir.join("oracle.sh");
    fs::write(&script, include_str!("oracle.sh")).expect("write");
    let output = Command::new("bash")
        .args(["--norc", "--noprofile"])
        .arg(&script)
        .arg(dir.join("PKGBUILD"))
        .env_clear()
        .env("PATH", "/usr/bin")
        .output()
        .expect("bash");
    let text = String::from_utf8_lossy(&output.stdout);
    let mut fields = text.split_terminator('\0');
    let mut found = HashMap::new();
    while let (Some(name), Some(count)) = (fields.next(), fields.next()) {
        let count = count.parse().expect("a count");
        let values = fields.by_ref().take(count).map(String::from).collect();
        found.insert(name.to_string(), values);
    }
    found
}

/// The sources with their checksums, the url and the keys, as `Declared` has
/// them.
fn as_declared(found: &HashMap<String, Vec<String>>) -> Declared {
    let list = |name: &str| found.get(name).cloned().unwrap_or_default();
    let mut sources = Vec::new();
    for suffix in ["", "_x86_64"] {
        for (at, entry) in list(&format!("source{suffix}")).into_iter().enumerate() {
            let sums = ALGORITHMS.iter().filter_map(|algorithm| {
                let sums = list(&format!("{algorithm}sums{suffix}"));
                Some((*algorithm, sums.get(at)?.clone()))
            });
            sources.push(Source {
                entry,
                sums: sums.collect(),
            });
        }
    }
    Declared {
        url: list("url").into_iter().next(),
        keys: list("validpgpkeys"),
        sources,
        ..Declared::default()
    }
}

/// `Err` when the reader and bash disagree about a file it claims to read.
fn disagreement(pkgbuild: &str) -> Result<(), String> {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    fs::write(dir.path().join("PKGBUILD"), pkgbuild).expect("write");
    let Ok(read) = read(dir.path(), &SystemRunner::from_env(), "x86_64") else {
        return Ok(());
    };
    let found = sourced(dir.path());
    let Some(_) = found.get("sourced") else {
        return Ok(()); // makepkg stops: nothing is downloaded.
    };
    let truth = as_declared(&found);
    let same = read.url == truth.url && read.keys == truth.keys && read.sources == truth.sources;
    let both = format!("{pkgbuild:?}\n  reader: {read:?}\n  bash:   {truth:?}");
    same.then_some(()).ok_or(both)
}

fn none_disagree(cases: &[&str]) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|case| disagreement(case).err())
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_return_does_not_hide_what_came_before_it() {
    none_disagree(&[
        "source=(evil)\nreturn 0\nsource=(good)\n",
        "source=(evil)\ntrue && return 0\nsource=(good)\n",
        "source=(evil)\n[[ -z x ]] || return 0\nsource=(good)\n",
        "source=(evil)\nif [[ -n x ]]; then return; fi\nsource=(good)\n",
        "source=(evil)\ncase x in x) return ;; esac\nsource=(good)\n",
    ]);
}

#[test]
fn printing_commands_cannot_write_variables_unseen() {
    none_disagree(&[
        "source=(good)\nprintf '-v' 'source[0]' evil\n",
        "source=(good)\nprintf \"-v\" source evil\n",
        "source=(good)\n_o=-v\nprintf $_o source evil\n",
        "source=(good)\n_o=-v\nprintf \"$_o\" source evil\n",
        "source=(good)\nprintf {-v,source} evil\n",
        "source=(good)\nprintf '%n' source\n",
        "source=(good)\nprintf 'a%-3n' source\n",
        "source=(good)\nmsg '%n' source\n",
        "source=(good)\nwarning \"%n\" source\n",
        "source=(good)\n_f='%n'\nmsg2 \"$_f\" source\n",
    ]);
}

#[test]
fn an_export_is_applied_or_refused() {
    none_disagree(&[
        "source=(good)\nexport 'source=evil'\n",
        "source=(good)\nexport \"source=evil\"\n",
        "source=(good)\n_x=source=evil\nexport $_x\n",
        "source=(good)\nexport source=evil\n",
        "_a=evil\nexport _b={$_a,good}\nsource=($_b)\n",
    ]);
}

/// Everything makepkg starts, down to curl and sha256sum, would get these.
#[test]
fn a_default_cannot_reach_the_programs_of_makepkg() {
    for name in ["LD_PRELOAD", "GIT_SSH_COMMAND", "GIT_EXEC_PATH"] {
        let case = format!("source=(good)\n: ${{{name}:=./evil}}\nexport {name}\n");
        let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
        fs::write(dir.path().join("PKGBUILD"), &case).expect("write");
        let found = read(dir.path(), &SystemRunner::from_env(), "x86_64");
        assert!(
            matches!(found, Err(Failure::Unreadable(_))),
            "{case:?}: {found:?}"
        );
    }
}

#[test]
fn an_expansion_that_assigns_is_seen_wherever_it_is() {
    none_disagree(&[
        "true ${source:=evil}\nsource+=(good)\n",
        "source=('')\ntrue ${source[0]:=evil}\n",
        "_x=${source=evil}\nsource+=(good)\n",
        "[[ -n ${source:=evil} ]]\nsource+=(good)\n",
        "case ${source:=evil} in *) ;; esac\nsource+=(good)\n",
        "_a=(${source:=evil})\nsource+=(good)\n",
        "echo \"${source:=evil}\"\nsource+=(good)\n",
        "_v=${_a:-$[source=1]}\nsource+=(good)\n",
        "_a=([source=0]=1)\nsource+=(good)\n",
        "_x=''\n: ${_x:=evil}\nsource=(\"$_x\")\n",
        "if [[ -z x ]]; then : ${_x:=evil}; fi\nsource=(\"good$_x\")\n",
    ]);
}

#[test]
fn a_test_cannot_evaluate_its_operands() {
    for case in [
        "[ '-v' 'x[source=1]' ]\nsource=(good)\n",
        "[ \"-v\" 'x[source=1]' ]\nsource=(good)\n",
        "_o=-v\n[ $_o 'x[source=1]' ]\nsource=(good)\n",
        "_o=-v\n[ \"$_o\" 'x[source=1]' ]\nsource=(good)\n",
        "_o=(-v 'x[source=1]')\n[ \"${_o[@]}\" ]\nsource=(good)\n",
        "_o='-v x[source=1]'\n[ $_o ]\nsource=(good)\n",
        "[ * ]\nsource=(good)\n",
    ] {
        let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
        fs::write(dir.path().join("PKGBUILD"), case).expect("write");
        let found = read(dir.path(), &SystemRunner::from_env(), "x86_64");
        assert!(
            matches!(found, Err(Failure::Unreadable(_))),
            "{case:?}: {found:?}"
        );
    }
}

#[test]
fn arrays_appends_and_words_follow_bash() {
    none_disagree(&[
        "source=(a b)\nsource=c\n",
        "source=(a)\nsource+=b\n",
        "source=(a)\nsource[0]+=b\n",
        "_e=()\nsource=(\"${_e[@]}\" x)\n",
        "_e=()\nsource=(\"${_e[@]}\")\n",
        "_a=(x y)\nsource=(\"${_a[*]}\")\n",
        "_a=('' x)\nsource=(${_a[@]})\n",
        "_x=~/y\nsource=(\"$_x\")\n",
        "_x=a:~\nsource=(\"$_x\")\n",
        "source=($@)\n",
        "source=(\"$1\")\n",
        "source=(\"$0\")\n",
        "true a\nsource=(\"$_\")\n",
        "_=x\nsource=(\"$_\")\n",
        "source=($\"x\")\n",
        "source=({$,}x)\n",
        "_u=1\n_ua=2\nsource=($_u{a,b})\n",
        "_a[010]=x\nsource=(\"${_a[8]}\" \"${_a[10]}\")\n",
        "_v=0123456789abc\nsource=(${_v:010})\n",
        "PKGEXT+=x\nsource=(\"$PKGEXT\")\n",
        "_v='a\u{e9}'\nsource=(\"${_v^^}\")\n",
        "source=(x)\nurl=a\n[[ -n x ]] && url=b\n",
        "if [[ -n x ]]; then _a=(1 2); fi\n_a=y\nsource=(\"${_a[@]}\")\n",
        "source=(a\\\nb)\n",
        "_v=abc\nsource=(a)\nsource+=\"${_v:}\"\ntrue\n",
    ]);
}

#[test]
fn text_that_grows_without_end_is_given_up_on() {
    let braces = format!("source=({})\n", "{a,b}".repeat(30));
    let doubling = format!(
        "_a=xxxxxxxx\n{}source=(\"$_a\")\n",
        "_a=$_a$_a\n".repeat(30)
    );
    let stars = format!(
        "_a={}\nsource=(\"${{_a##{}b}}\")\n",
        "a".repeat(8000),
        "*a".repeat(30)
    );
    let grows = format!("_a={0}\nsource=(\"${{_a//a/{0}}}\")\n", "a".repeat(60_000));
    for case in [braces, doubling, stars, grows] {
        let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
        fs::write(dir.path().join("PKGBUILD"), &case).expect("write");
        let started = std::time::Instant::now();
        let found = read(dir.path(), &SystemRunner::from_env(), "x86_64");
        assert!(matches!(found, Err(Failure::Unreadable(_))), "{:.60}", case);
        assert!(started.elapsed().as_secs() < 5, "{:.60}", case);
    }
}

#[test]
fn only_a_return_that_stops_makepkg_is_read_past() {
    // `source` then fails and makepkg exits, so nothing is downloaded.
    none_disagree(&[
        "source=(a)\ncase x in y) return 1 ;; esac\nsource=(b)\n",
        "source=(a)\nreturn 1\nsource=(b)\n",
        "source=(a)\nreturn 0\nsource=(b)\n",
        "source=(a)\nreturn 256\nsource=(b)\n",
        "source=(a)\n_x=0\nreturn $_x\nsource=(b)\n",
        "source=(a)\nreturn 1 2\nsource=(b)\n",
        "source=(a)\nreturn -- 0\nsource=(b)\n",
    ]);
}

#[test]
fn a_whole_array_is_sliced_and_dropped_as_one() {
    none_disagree(&[
        "_a=(evil good)\nsource=(\"${_a[@]:1}\")\n",
        "_a=(evil good)\nsource=(\"${_a[*]:1}\")\n",
        "_a=(evil good)\nsource=(${_a[@]::1})\n",
        "_e=()\nsource=(\"${_e[@]}${_e[@]}\")\n",
        "_e=()\nsource=(\"${_e[@]}\"\"${_e[@]}\" x)\n",
        "_a=(aa ba)\nsource=(\"${_a[@]/#/p-}\" \"${_a[@]%a}\")\n",
        "_s=''\nsource=(\"${_s[@]}\" x)\n",
        "_e=()\nsource=(\"${_e[@]}\" x)\n",
        "_e=()\nsource=(\"\"${_e[@]} x)\n",
        "_e=()\nsource=(\"${_e[@]}\"\"\" x)\n",
    ]);
}

#[test]
fn an_empty_array_still_has_a_length_and_takes_defaults() {
    none_disagree(&[
        "_e=()\nsource=(\"${#_e[@]}\" x)\n",
        "_e=()\nsource=({,}${#_e[*]})\n",
        "_e=()\nsource=(\"${_e[@]:-evil}\")\n",
        "_e=()\nsource=(\"${_e[@]-evil}\")\n",
        "_e=()\nsource=(${_e[*]:-evil})\n",
        "_e=()\n_x=\"${#_e[@]}\"\nsource=(\"$_x\")\n",
        "_e=()\n_x=${_e[@]:-evil}\nsource=($_x)\n",
    ]);
}

#[test]
fn a_global_replacement_of_a_slash_is_read_as_bash_does() {
    none_disagree(&[
        "_u=/a/b//c/\nsource=(\"${_u////}\" \"${_u////X}\")\n",
        "_u=/a/b//c/\nsource=(\"${_u///}\" \"${_u///b}\" \"${_u///b/Y}\")\n",
        "_u=/a/b//c/\nsource=(\"${_u/////X}\" \"${_u////a/X}\")\n",
        "_u=/a/b//c/\nsource=(\"${_u/#//X}\" \"${_u/%//X}\" \"${_u//%//X}\" \"${_u/a//}\")\n",
    ]);
}

#[test]
fn an_element_that_is_not_there_takes_no_operator() {
    none_disagree(&[
        "_e=()\nsource=(\"${_e/%//r}\" \"${_e/#/r}\" \"${_e[0]/#/r}\" x)\n",
        "_a=(x)\nsource=(\"${_a[3]/%/r}\" \"${_a[0]/%/r}\")\n",
        "_e=()\n_v=${_e/%/r}\nsource=(\"a$_v\")\n",
        "_e=()\nsource=(\"${#_e}\" \"${_e-evil}\")\n",
        "_e=()\nsource=(\"${#_e[3]}\")\n",
        "_s=''\nsource=(\"${_s/%/r}\" \"${_s/#/q}\")\n",
    ]);
}

#[test]
fn a_default_without_colon_fills_an_empty_array() {
    none_disagree(&[
        "source=()\n: \"${source=evil}\"\ntrue\n",
        "_a=()\n: \"${_a=evil}\"\nsource=(\"$_a\")\n",
        "_a=()\n: ${_a=evil}\n_a+=(b)\nsource=(\"${_a[@]}\")\n",
        "_a=('')\n: \"${_a=evil}\"\nsource=(\"$_a\" x)\n",
        "_a=''\n: \"${_a=evil}\"\nsource=(\"$_a\" x)\n",
    ]);
}
