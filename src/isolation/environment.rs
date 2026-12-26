//! The variables a build sees: a few from the caller that carry no secret, and
//! the ones that point at its private files.

use std::ffi::{OsStr, OsString};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use super::bwrap::{CONFIG, GNUPG, HOME};

const PASSED: &[&str] = &[
    "CARCH",
    "COLORTERM",
    "DISTCC_HOSTS",
    "JAVA_HOME",
    "LANG",
    "LANGUAGE",
    "MAKEFLAGS",
    "MAKEPKG_CONF",
    "NINJAFLAGS",
    "NO_COLOR",
    "PACKAGECARCH",
    "PACKAGER",
    "PKGEXT",
    "RUSTUP_TOOLCHAIN",
    "SOURCE_DATE_EPOCH",
    "SRCEXT",
    "TERM",
    "TZ",
];
const PROXIES: &[&str] = &[
    "all_proxy",
    "ftp_proxy",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "ALL_PROXY",
    "FTP_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
];
/// Where build tools live; anything else in PATH is not in the sandbox.
const PATH_ROOTS: [&str; 2] = ["/usr", "/opt"];
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/bin";

/// The proxy variable that points at this machine's loopback, if one does:
/// the sandbox's network cannot reach it.
///
/// ```
/// let variables = [("https_proxy".into(), "http://127.0.0.1:3128".into())];
/// let found = sos_aur::isolation::proxy_on_this_machine(variables.into_iter());
/// assert_eq!(found, Some("https_proxy"));
/// ```
pub fn proxy_on_this_machine(
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> Option<&'static str> {
    let local = |(name, value): (OsString, OsString)| {
        let known = PROXIES.iter().find(|known| name == **known)?;
        let proxies = !known.eq_ignore_ascii_case("no_proxy");
        (proxies && is_loopback(&value.to_string_lossy())).then_some(*known)
    };
    variables.filter_map(local).next()
}

/// Whether `proxy`, with or without scheme, user and port, names loopback.
fn is_loopback(proxy: &str) -> bool {
    let rest = proxy.split_once("://").map_or(proxy, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    let local = |ip: IpAddr| ip.is_loopback() || ip.is_unspecified();
    host.eq_ignore_ascii_case("localhost") || host.parse().is_ok_and(local)
}

pub fn build(inherited: impl Iterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    let mut path = OsString::from(DEFAULT_PATH);
    let mut environment: Vec<(OsString, OsString)> = Vec::new();
    for (name, value) in inherited {
        if name == "PATH" {
            path = system_path(&value);
        } else if passed(&name, &value) {
            environment.push((name, value));
        }
    }
    environment.push(("PATH".into(), path));
    environment.extend(fixed().map(|(name, value)| (name.into(), value.into())));
    environment
}

fn fixed() -> impl Iterator<Item = (&'static str, &'static str)> {
    [
        ("HOME", HOME),
        ("USER", "builder"),
        ("LOGNAME", "builder"),
        ("SHELL", "/usr/bin/bash"),
        ("XDG_CONFIG_HOME", CONFIG),
        ("GNUPGHOME", GNUPG),
        // Root is not a user of the sandbox, so the real chown behind fakeroot
        // fails with an error fakeroot does not ignore.
        ("FAKEROOTDONTTRYCHOWN", "1"),
        // Lets a test PKGBUILD tell whether it was loaded through the gate.
        #[cfg(feature = "test-checks")]
        ("SOSAUR_GATE", "1"),
    ]
    .into_iter()
}

fn passed(name: &OsStr, value: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    // A proxy address with a password in it is a secret.
    if PROXIES.contains(&name) {
        return !value.to_string_lossy().contains('@');
    }
    name.starts_with("LC_") || PASSED.contains(&name)
}

fn system_path(path: &OsStr) -> OsString {
    let kept: Vec<PathBuf> = std::env::split_paths(path)
        .filter(|dir| in_system(dir))
        .collect();
    let joined = std::env::join_paths(&kept).unwrap_or_default();
    if joined.is_empty() {
        return DEFAULT_PATH.into();
    }
    joined
}

fn in_system(dir: &Path) -> bool {
    let climbs = dir.components().any(|part| part == Component::ParentDir);
    !climbs && PATH_ROOTS.iter().any(|root| dir.starts_with(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        let inherited = pairs.iter().map(|(n, v)| (n.into(), v.into()));
        build(inherited)
            .into_iter()
            .map(|(n, v)| {
                let text = |s: OsString| s.to_string_lossy().into_owned();
                (text(n), text(v))
            })
            .collect()
    }

    fn value(pairs: &[(String, String)], name: &str) -> Option<String> {
        let found = pairs.iter().find(|(n, _)| n == name);
        found.map(|(_, v)| v.clone())
    }

    #[test]
    fn secrets_and_session_variables_are_dropped() {
        let found = built(&[
            ("GITHUB_TOKEN", "t"),
            ("SSH_AUTH_SOCK", "/s"),
            ("DBUS_SESSION_BUS_ADDRESS", "d"),
            ("DISPLAY", ":0"),
            ("WAYLAND_DISPLAY", "w"),
            ("XDG_RUNTIME_DIR", "/run/user/1"),
            ("SOSAUR_SESSION", "/x"),
            ("https_proxy", "http://user:pass@proxy"),
            ("http_proxy", "http://proxy"),
            ("LC_ALL", "C"),
            ("MAKEFLAGS", "-j4"),
        ]);
        let names: Vec<_> = found.iter().map(|(n, _)| n.as_str()).collect();
        for name in [
            "GITHUB_TOKEN",
            "SSH_AUTH_SOCK",
            "DBUS_SESSION_BUS_ADDRESS",
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "SOSAUR_SESSION",
            "https_proxy",
        ] {
            assert!(!names.contains(&name), "{name}");
        }
        for name in ["http_proxy", "LC_ALL", "MAKEFLAGS"] {
            assert!(names.contains(&name), "{name}");
        }
        assert_eq!(value(&found, "HOME").as_deref(), Some(HOME));
    }

    #[test]
    fn a_proxy_on_this_machine_is_recognised() {
        let found = |name: &str, value: &str| {
            let pair = (OsString::from(name), OsString::from(value));
            proxy_on_this_machine([pair].into_iter())
        };
        for value in [
            "http://127.0.0.1:3128",
            "localhost:8080",
            "socks5://u:p@[::1]:1080/",
            "http://0.0.0.0",
        ] {
            assert_eq!(found("http_proxy", value), Some("http_proxy"), "{value}");
        }
        assert_eq!(found("http_proxy", "http://proxy.example:3128"), None);
        assert_eq!(found("no_proxy", "localhost"), None);
        assert_eq!(found("EDITOR", "localhost"), None);
    }

    #[test]
    fn fakeroot_only_records_ownership() {
        let environment = built(&[("FAKEROOTDONTTRYCHOWN", "")]);
        assert_eq!(
            value(&environment, "FAKEROOTDONTTRYCHOWN").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn only_system_directories_stay_in_path() {
        let path = "/home/u/.cargo/bin:/usr/bin:/opt/x/bin:/usr/../home/u:rel";
        let found = built(&[("PATH", path)]);
        assert_eq!(
            value(&found, "PATH").as_deref(),
            Some("/usr/bin:/opt/x/bin")
        );
        let none = built(&[("PATH", "/home/u/bin")]);
        assert_eq!(value(&none, "PATH").as_deref(), Some(DEFAULT_PATH));
    }
}
