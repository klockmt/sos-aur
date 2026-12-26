//! The little the shim needs to know about a paru command line. The arguments
//! themselves are passed on untouched.

use std::ffi::OsString;

use crate::aur_urls::AurSettings;

/// Operations that never run makepkg on a package.
const INERT: &[&str] = &[
    "help",
    "version",
    "query",
    "remove",
    "database",
    "files",
    "deptest",
    "show",
    "getpkgbuild",
    "repoctl",
    "chrootctl",
];
const INERT_SHORT: &str = "hVQRDFTPGLC";
/// `-S` flags that only read or clean, unless a system upgrade is also asked.
const LOOKUPS: &[&str] = &["search", "info", "list", "groups", "clean"];
const LOOKUPS_SHORT: &str = "silgc";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Invocation {
    /// Whether paru may run makepkg. Unsure counts as yes.
    pub may_build: bool,
    pub no_confirm: bool,
    pub own_makepkg: bool,
    /// `--chroot` or `--nochroot`; `None` leaves paru.conf in charge.
    pub chroot: Option<bool>,
    /// `--aururl` and `--aurrpcurl`.
    pub aur: AurSettings,
    /// `--root`, `--dbpath` or `--sysroot`: paru installs somewhere else.
    pub other_root: bool,
}

#[derive(Default)]
struct Operation {
    inert: bool,
    sync: bool,
    lookup: bool,
    upgrade: bool,
}

pub fn read(args: &[OsString]) -> Invocation {
    let mut invocation = Invocation::default();
    let mut operation = Operation::default();
    let mut args = args.iter().map(|arg| arg.to_string_lossy());
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        if let Some(url) = url_option(&arg, &mut invocation.aur) {
            let attached = arg.split_once('=').map(|(_, value)| value.to_string());
            *url = attached.or_else(|| args.next().map(|value| value.into_owned()));
        } else if let Some(long) = arg.strip_prefix("--") {
            read_long(long, &mut invocation, &mut operation);
        } else if let Some(cluster) = arg.strip_prefix('-') {
            read_short(cluster, &mut invocation, &mut operation);
        }
    }
    invocation.may_build = may_build(&operation);
    invocation
}

fn may_build(operation: &Operation) -> bool {
    let lookup_only = operation.sync && operation.lookup && !operation.upgrade;
    !operation.inert && !lookup_only
}

/// Where the value of a URL option goes, when `arg` is one.
fn url_option<'a>(arg: &str, aur: &'a mut AurSettings) -> Option<&'a mut Option<String>> {
    match arg.split_once('=').map_or(arg, |(name, _)| name) {
        "--aururl" => Some(&mut aur.git),
        "--aurrpcurl" => Some(&mut aur.rpc),
        _ => None,
    }
}

fn read_long(long: &str, invocation: &mut Invocation, operation: &mut Operation) {
    let name = long.split_once('=').map_or(long, |(name, _)| name);
    match name {
        "noconfirm" => invocation.no_confirm = true,
        "confirm" => invocation.no_confirm = false,
        "makepkg" => invocation.own_makepkg = true,
        "root" | "dbpath" | "sysroot" => invocation.other_root = true,
        "chroot" => invocation.chroot = Some(true),
        "nochroot" => invocation.chroot = Some(false),
        "sync" => operation.sync = true,
        "sysupgrade" => operation.upgrade = true,
        _ => {
            operation.inert |= INERT.contains(&name);
            operation.lookup |= LOOKUPS.contains(&name);
        }
    }
}

fn read_short(cluster: &str, invocation: &mut Invocation, operation: &mut Operation) {
    for flag in cluster.chars() {
        // The rest of the cluster is the value of --dbpath or --root.
        if flag == 'b' || flag == 'r' {
            invocation.other_root = true;
            return;
        }
        operation.sync |= flag == 'S';
        operation.upgrade |= flag == 'u';
        operation.inert |= INERT_SHORT.contains(flag);
        operation.lookup |= LOOKUPS_SHORT.contains(flag);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_words(words: &str) -> Invocation {
        let args: Vec<OsString> = words.split_whitespace().map(OsString::from).collect();
        read(&args)
    }

    #[test]
    fn lookups_and_queries_never_build() {
        for words in [
            "-Q",
            "-Qu",
            "-Ss foo",
            "-Si foo",
            "-Sl",
            "-Sc",
            "-R foo",
            "-G foo",
            "--version",
            "--help",
            "-Sh",
            "-V",
            "--sync --search foo",
            "-Pc",
            "-Fy",
        ] {
            assert!(!read_words(words).may_build, "{words}");
        }
    }

    #[test]
    fn installs_upgrades_and_bare_targets_may_build() {
        for words in [
            "",
            "foo",
            "-S foo",
            "-Syu",
            "-Su",
            "-Ssu foo",
            "-S --search --sysupgrade",
            "-U",
            "-B .",
            "-Sy",
            "--noconfirm",
            "-S -- -Q",
            "-Sbr foo",
        ] {
            assert!(read_words(words).may_build, "{words}");
        }
    }

    #[test]
    fn the_last_confirm_and_chroot_flag_wins() {
        assert!(read_words("-S --confirm a --noconfirm").no_confirm);
        assert!(!read_words("--noconfirm --confirm").no_confirm);
        assert!(!read_words("-S -- --noconfirm").no_confirm);
        assert_eq!(read_words("--chroot=/x --nochroot").chroot, Some(false));
        assert_eq!(read_words("--nochroot --chroot").chroot, Some(true));
        assert_eq!(read_words("-S a").chroot, None);
    }

    #[test]
    fn takes_the_aur_urls_in_both_spellings() {
        let found = read_words("-S --aururl https://a x --aurrpcurl=https://r?k=1").aur;
        assert_eq!(found.git.as_deref(), Some("https://a"));
        assert_eq!(found.rpc.as_deref(), Some("https://r?k=1"));
        assert_eq!(read_words("-S -- --aururl x").aur, AurSettings::default());
        assert_eq!(read_words("--aururl").aur.git, None);
    }

    #[test]
    fn notes_when_paru_installs_under_another_root() {
        for words in [
            "--root /x -S a",
            "--dbpath=/x -S a",
            "-S --sysroot /x",
            "-r /x -S a",
        ] {
            assert!(read_words(words).other_root, "{words}");
        }
        assert!(!read_words("-Syu --noconfirm -- --root").other_root);
    }

    #[test]
    fn spots_a_makepkg_override_in_both_spellings() {
        assert!(read_words("--makepkg x -S a").own_makepkg);
        assert!(read_words("--makepkg=x").own_makepkg);
        assert!(!read_words("--makepkgconf x --mflags y").own_makepkg);
    }
}
