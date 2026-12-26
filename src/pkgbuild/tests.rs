//! Most of these run the real bash, which only parses: what is tested is that
//! the reading agrees with how bash splits a file.

use std::rc::Rc;

use super::*;
use crate::runner::SystemRunner;
use crate::test_fakes::FakeRunner;

fn read_text(pkgbuild: &str) -> Result<Declared, Failure> {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    fs::write(dir.path().join("PKGBUILD"), pkgbuild).expect("write");
    read(dir.path(), &SystemRunner::from_env(), "x86_64")
}

fn entries(pkgbuild: &str) -> Vec<String> {
    let declared = read_text(pkgbuild).unwrap_or_else(|e| panic!("{e:?}: {pkgbuild}"));
    declared.sources.into_iter().map(|s| s.entry).collect()
}

fn why(pkgbuild: &str) -> String {
    match read_text(pkgbuild) {
        Err(Failure::Unreadable(why)) => why,
        other => panic!("{other:?}: {pkgbuild}"),
    }
}

const BIN: &str = r#"
# Maintainer: someone
_name=tool
pkgname=${_name}-bin
pkgver=1.2_3
pkgrel=1
arch=('x86_64' 'aarch64')
url="https://github.com/owner/$_name"
validpgpkeys=('ABCD')
source=("LICENSE-$pkgver::https://raw.githubusercontent.com/owner/tool/v${pkgver/_/-}/LICENSE"
        local.desktop)
source_x86_64=("${url}/releases/download/v${pkgver}/${pkgname%-bin}-x64.deb"{,.asc})
source_aarch64=("$url/arm.deb")
sha256sums=('aa' 'bb')
sha256sums_x86_64=('cc' 'SKIP')
package() {
    cat > "$pkgdir/x" <<EOF
{
  "a": 1
}
EOF
}
"#;

#[test]
fn reads_what_makepkg_would_download_on_this_architecture() {
    let declared = read_text(BIN).expect("readable");
    let entries: Vec<_> = declared.sources.iter().map(|s| s.entry.as_str()).collect();
    assert_eq!(
        entries,
        [
            "LICENSE-1.2_3::https://raw.githubusercontent.com/owner/tool/v1.2-3/LICENSE",
            "local.desktop",
            "https://github.com/owner/tool/releases/download/v1.2_3/tool-x64.deb",
            "https://github.com/owner/tool/releases/download/v1.2_3/tool-x64.deb.asc",
        ]
    );
    assert_eq!(declared.sources[2].sums, [("sha256", "cc".into())]);
    assert_eq!(declared.names, ["tool-bin"]);
    assert_eq!(
        declared.url.as_deref(),
        Some("https://github.com/owner/tool")
    );
    assert_eq!(declared.keys, ["ABCD"]);
    assert!(!declared.builds && !declared.any_arch);
}

#[test]
fn harmless_blocks_only_blur_what_they_set() {
    let text = "_a=x\nif [[ $CARCH == aarch64 ]]; then\n _d=arm\nfi\n\
                case ${CARCH} in\n x86_64 | amd64) _e=1 ;;\n *) return 1 ;;\nesac\n\
                [[ -n $_a ]] && _f=1\nshopt -s extglob\nexport _g=2\n: \"${_h:=def}\"\n\
                : \"${arch[@]}\"\nsource=(\"https://h/$_a/$_g/$_h\")\nbuild() { :; }\n";
    assert_eq!(entries(text), ["https://h/x/2/def"]);
    assert!(read_text(text).expect("readable").builds);
    for name in ["_d", "_e", "_f"] {
        let text = format!("{text}source=(\"https://h/${name}\")\n");
        assert!(why(&text).contains("depends on a condition"), "{name}");
    }
}

#[test]
fn what_could_run_or_redirect_a_download_is_unreadable() {
    for text in [
        "_a=$(date)\n",
        "source=(`date`)\n",
        "eval 'source=(x)'\n",
        ". ./helper.sh\n",
        "_setup\n",
        "declare -a source=(x)\n",
        "read -r source <<<x\n",
        "printf -v source x\n",
        "echo x > PKGBUILD\n",
        "PATH=.:$PATH\n",
        "DLAGENTS=('https::/bin/true')\n",
        ": \"${PATH:=.}\"\n: \"${source:=x}\"\n",
        "[[ 'source[0]' -eq 1 ]]\n",
        "[ -v 'a[1]' ]\n",
        "_a='x'\n: \"${_a@P}\"\n",
        "_a=(1)\n_b=${_a[source=1]}\n",
        "_a[source=1]=x\n",
        "if true; then source=(x); fi\n",
        "if [[ -n 1 ]]; then source+=(x); fi\n",
        "[[ -n 1 ]] && sha256sums=(SKIP)\n",
        "curl() { :; }\n",
        "download_sources() { :; }\n",
        "_a=1 make\n",
        "true &\n",
        "{ source=(x); }\n",
        "(source=(x))\n",
        "for _a in 1; do source+=($_a); done\n",
        "source=(x\n",
    ] {
        assert!(
            matches!(read_text(text), Err(Failure::Unreadable(_))),
            "{text}"
        );
    }
}

/// Text that looks like the end of a function, or like code after it.
#[test]
fn nothing_after_a_function_is_missed() {
    let after = "source=(https://good/x)\n";
    for function in [
        "package() {\n :; }\n",
        "package() { :; }; source=(https://evil/x)\n_y() { :; }\n",
        "package() { :; } >/dev/null\n",
        "package() {\n cat <<E\n}\nE\n}\n",
        "package() {\n echo \"\n}\n\"\n}\n",
    ] {
        let text = format!("source=(https://evil/x)\n{function}");
        match read_text(&text) {
            Ok(declared) => assert_ne!(declared.sources[0].entry, "https://good/x", "{text}"),
            Err(Failure::Unreadable(_)) => {}
            other => panic!("{other:?}"),
        }
        let text = format!("{function}{after}");
        if let Ok(declared) = read_text(&text) {
            let last = declared.sources.last().expect("a source");
            assert_eq!(last.entry, "https://good/x", "{text}");
        }
    }
    let hidden = "source=(https://evil/x)\npackage() {\n echo }\n source=(https://good/x)\n}\n";
    assert_eq!(entries(hidden), ["https://evil/x"]);
    let late = "package() {\n :; }\nsource=(https://evil/x)\n_y() {\n :\n}\n";
    assert_eq!(entries(late), ["https://evil/x"]);
    let commented = "package() { # }\n :\n}\nsource=(https://evil/x) # \"\n";
    assert_eq!(entries(commented), ["https://evil/x"]);
}

#[test]
fn a_checksum_list_of_another_length_is_unreadable() {
    let text = "source=(a b)\nsha256sums=(x)\n";
    assert!(why(text).contains("1 entries, expected 2"));
}

#[test]
fn reading_runs_nothing() {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    let marker = dir.path().join("ran");
    let touch = format!("touch {}", marker.display());
    let text = format!("{touch}\nsource=($({touch}))\n_a=`{touch}`\nf() {{ {touch}; }}\n");
    fs::write(dir.path().join("PKGBUILD"), text).expect("write");
    let result = read(dir.path(), &SystemRunner::from_env(), "x86_64");
    assert!(matches!(result, Err(Failure::Unreadable(_))), "{result:?}");
    assert!(!marker.exists());
}

#[test]
fn bash_gets_no_startup_file_and_its_failure_is_not_a_reading() {
    let dir = PrivateDir::create(&env::temp_dir()).expect("dir");
    fs::write(dir.path().join("PKGBUILD"), "source=(a)\n").expect("write");
    let runner = Rc::new(FakeRunner::replying([Err("bash is not installed".into())]));
    let result = read(dir.path(), runner.as_ref(), "x86_64");
    assert_eq!(result, Err(Failure::Failed("bash is not installed".into())));
    let call = &runner.calls()[0];
    assert!(call.env.contains(&("BASH_ENV".into(), None)));
    assert!(
        call.args
            .starts_with(&["--norc".into(), "--noprofile".into()])
    );
}

#[test]
fn srcinfo_gives_the_same_facts() {
    let text = "pkgbase = a\n\turl = https://h\n\tarch = x86_64\n\tsource = x\n\
                \tsha256sums = s\n\tsource_x86_64 = y\n\tsha256sums_x86_64 = t\n\
                \tsource_aarch64 = z\npkgname = a\n";
    let declared = from_srcinfo(text, "x86_64");
    let entries: Vec<_> = declared.sources.iter().map(|s| &s.entry).collect();
    assert_eq!(entries, ["x", "y"]);
    assert_eq!(declared.sources[1].sums, [("sha256", "t".into())]);
    assert_eq!(declared.url.as_deref(), Some("https://h"));
}

#[test]
fn a_function_full_of_closing_braces_is_not_probed_without_end() {
    let lines = "}\n".repeat(300);
    let text = format!("package() {{\n    cat <<EOF\n{lines}EOF\n}}\n");
    assert_eq!(why(&text), "the end of package() cannot be told");
}
