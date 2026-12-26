//! What the user's makepkg configuration says about where files go, asked of
//! makepkg's own loader so precedence and defaults match. The configuration is
//! the user's, not the recipe's, so it is read outside the sandbox.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::runner::{Call, Runner};

const TIMEOUT: Duration = Duration::from_secs(30);
/// The configuration may run programs, and the clone is no place to run them
/// from: it holds what an earlier build left.
const PATH: &str = "/usr/local/bin:/usr/bin";
const SCRIPT: &str = r#"cd / || exit 1
source /usr/share/makepkg/util/config.sh
load_makepkg_config "$1" >&2
printf '%s\0' "$PKGDEST" "$SRCDEST" "$SRCPKGDEST" "$LOGDEST" "$BUILDDIR" "${BUILDENV[@]}""#;

/// Empty directories mean the clone itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub package_dir: PathBuf,
    pub source_dir: PathBuf,
    pub source_package_dir: PathBuf,
    pub log_dir: PathBuf,
    pub build_dir: PathBuf,
    pub ccache: bool,
    pub sign: bool,
}

/// The configuration file instead of the system one: `--config`, else
/// `variable` (MAKEPKG_CONF). It is read outside the sandbox, so it must not be
/// a file a recipe could have written.
pub fn custom_config(
    args: &[OsString],
    variable: Option<OsString>,
    clone: &Path,
) -> Result<Option<PathBuf>, String> {
    let found = config_argument(args).or_else(|| variable.map(PathBuf::from));
    let Some(config) = found.filter(|path| !path.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let real = config.canonicalize().unwrap_or_else(|_| config.clone());
    if config.is_absolute() && !real.starts_with(clone) {
        return Ok(Some(config));
    }
    Err(format!(
        "makepkg configuration {}, expected an absolute path outside the build directory",
        config.display()
    ))
}

fn config_argument(args: &[OsString]) -> Option<PathBuf> {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--config" {
            return args.next().map(PathBuf::from);
        }
        let attached = arg.to_str().and_then(|arg| arg.strip_prefix("--config="));
        if let Some(path) = attached {
            return Some(path.into());
        }
    }
    None
}

pub fn load(config: Option<&PathBuf>, runner: &dyn Runner) -> Result<Settings, String> {
    let config = config.map_or_else(OsString::new, |path| path.into());
    let words = ["--norc", "--noprofile", "-c", SCRIPT, "sos-aur"].map(OsString::from);
    let mut call = Call::new("bash", words.into_iter().chain([config]), TIMEOUT);
    call.env = vec![
        ("BASH_ENV".into(), None),
        ("PATH".into(), Some(PATH.into())),
    ];
    let output = runner.run(&call)?;
    if output.status != 0 {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(format!("makepkg configuration: {}", why.trim()));
    }
    parse(&output.stdout)
}

fn parse(bytes: &[u8]) -> Result<Settings, String> {
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|error| format!("makepkg configuration: {error}"))?;
    let mut words = text.split_terminator('\0');
    let mut path = || {
        words
            .next()
            .map(PathBuf::from)
            .ok_or_else(|| format!("makepkg configuration answered {text:?}, expected five paths"))
    };
    let mut settings = Settings {
        package_dir: path()?,
        source_dir: path()?,
        source_package_dir: path()?,
        log_dir: path()?,
        build_dir: path()?,
        ..Settings::default()
    };
    let buildenv: Vec<&str> = words.collect();
    settings.ccache = enabled(&buildenv, "ccache");
    settings.sign = enabled(&buildenv, "sign");
    Ok(settings)
}

/// As makepkg reads an option array: the last mention wins.
fn enabled(options: &[&str], name: &str) -> bool {
    let mention = options
        .iter()
        .rev()
        .find(|option| option.trim_start_matches('!') == name);
    mention.is_some_and(|option| !option.starts_with('!'))
}

/// Whether this call would sign the package.
pub fn signs(settings: &Settings, args: &[OsString]) -> bool {
    let flag = args
        .iter()
        .rev()
        .find(|arg| *arg == "--sign" || *arg == "--nosign");
    flag.map_or(settings.sign, |flag| flag == "--sign")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fakes::FakeRunner;

    fn words(text: &[&str]) -> Vec<OsString> {
        text.iter().map(OsString::from).collect()
    }

    #[test]
    fn reads_the_paths_and_the_build_options() {
        let answer = "/p\0/s\0\0/l\0/b\0ccache\0!sign\0check\0";
        let runner = FakeRunner::answering(0, answer);
        let settings = load(None, &runner).expect("load");
        assert_eq!(settings.package_dir, PathBuf::from("/p"));
        assert_eq!(settings.source_package_dir, PathBuf::new());
        assert_eq!(settings.build_dir, PathBuf::from("/b"));
        assert!(settings.ccache);
        assert!(!settings.sign);
    }

    #[test]
    fn a_failing_or_short_answer_is_an_error() {
        assert!(load(None, &FakeRunner::answering(1, "")).is_err());
        assert!(load(None, &FakeRunner::answering(0, "/p\0")).is_err());
    }

    #[test]
    fn a_config_the_recipe_could_write_is_refused() {
        let clone = Path::new("/w/clone/pkg");
        for args in [["--config", "x.conf"], ["--config", "/w/clone/pkg/x.conf"]] {
            assert!(
                custom_config(&words(&args), None, clone).is_err(),
                "{args:?}"
            );
        }
        let variable = Some(OsString::from("x.conf"));
        assert!(custom_config(&[], variable, clone).is_err());
        let outside = custom_config(&[], Some("/etc/other.conf".into()), clone);
        assert_eq!(outside, Ok(Some("/etc/other.conf".into())));
        assert_eq!(custom_config(&words(&["-o"]), None, clone), Ok(None));
    }

    #[test]
    fn loads_with_system_programs_only() {
        let runner = FakeRunner::answering(0, "\0\0\0\0\0");
        load(None, &runner).expect("load");
        let call = &runner.calls()[0];
        assert!(
            call.args
                .iter()
                .any(|arg| arg.to_string_lossy().starts_with("cd / "))
        );
        let path = ("PATH".into(), Some(PATH.into()));
        assert!(call.env.contains(&path));
    }

    #[test]
    fn finds_the_config_paru_passed() {
        let found = config_argument(&words(&["-o", "--config", "/c"]));
        assert_eq!(found, Some("/c".into()));
        let attached = config_argument(&words(&["--config=/d"]));
        assert_eq!(attached, Some("/d".into()));
        assert_eq!(config_argument(&words(&["-o"])), None);
    }

    #[test]
    fn the_command_line_overrides_buildenv_for_signing() {
        let mut settings = Settings::default();
        assert!(!signs(&settings, &words(&["-f"])));
        assert!(signs(&settings, &words(&["--sign"])));
        settings.sign = true;
        assert!(signs(&settings, &words(&["-f"])));
        assert!(!signs(&settings, &words(&["--nosign"])));
    }

    #[test]
    fn the_last_mention_of_an_option_wins() {
        assert!(enabled(&["!ccache", "ccache"], "ccache"));
        assert!(!enabled(&["ccache", "!ccache"], "ccache"));
        assert!(!enabled(&["check"], "ccache"));
    }
}
