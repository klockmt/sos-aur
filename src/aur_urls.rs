//! The AUR paru talks to: `--aururl`/`--aurrpcurl` over `AurUrl`/`AurRpcUrl`
//! over the official one. We only speak HTTPS to it, or plain HTTP to this
//! machine.

const DEFAULT: &str = "https://aur.archlinux.org";

/// Both settings as one source states them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AurSettings {
    pub git: Option<String>,
    pub rpc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurUrls {
    /// Recipes are cloned from below this.
    pub git: String,
    pub rpc: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Https,
    /// Plain HTTP that never leaves this machine.
    Loopback,
}

/// ```
/// use sos_aur::aur_urls::{AurSettings, resolve};
/// let urls = resolve(&AurSettings::default(), &AurSettings::default());
/// assert_eq!(urls.rpc, "https://aur.archlinux.org/rpc");
/// ```
pub fn resolve(command_line: &AurSettings, config: &AurSettings) -> AurUrls {
    let git = command_line.git.as_ref().or(config.git.as_ref());
    let git = git.map_or(DEFAULT, String::as_str).to_string();
    let rpc = command_line.rpc.as_ref().or(config.rpc.as_ref());
    let rpc = rpc.cloned().unwrap_or_else(|| join(&git, "rpc"));
    AurUrls { git, rpc }
}

/// As paru joins them: `leaf` replaces whatever follows the last slash.
pub fn join(url: &str, leaf: &str) -> String {
    let after_scheme = url.find("://").map_or(0, |at| at + 3);
    match url[after_scheme..].rfind('/') {
        Some(slash) => format!("{}{leaf}", &url[..=after_scheme + slash]),
        None => format!("{url}/{leaf}"),
    }
}

pub fn transport(url: &str) -> Result<Transport, String> {
    let refused = || format!("{url:?}: expected https, or http to this machine");
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(refused());
    }
    if url.starts_with("https://") {
        return Ok(Transport::Https);
    }
    let rest = url.strip_prefix("http://").ok_or_else(refused)?;
    if ["127.0.0.1", "localhost", "[::1]"].contains(&host(rest)) {
        return Ok(Transport::Loopback);
    }
    Err(refused())
}

/// The host of what follows `http://`. User names are left in, so they never
/// match a loopback name.
fn host(rest: &str) -> &str {
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or_default();
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
        _ => authority,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(git: Option<&str>, rpc: Option<&str>) -> AurSettings {
        AurSettings {
            git: git.map(String::from),
            rpc: rpc.map(String::from),
        }
    }

    fn urls(command_line: AurSettings, config: AurSettings) -> (String, String) {
        let urls = resolve(&command_line, &config);
        (urls.git, urls.rpc)
    }

    #[test]
    fn the_command_line_wins_and_the_rpc_follows_the_url() {
        let conf = set(Some("https://conf/"), Some("https://conf/api"));
        let line = set(Some("https://line"), None);
        assert_eq!(
            urls(line, conf.clone()),
            ("https://line".into(), "https://conf/api".into())
        );
        assert_eq!(
            urls(set(None, Some("https://r")), conf),
            ("https://conf/".into(), "https://r".into())
        );
        assert_eq!(
            urls(set(Some("https://line/"), None), set(None, None)).1,
            "https://line/rpc"
        );
    }

    #[test]
    fn joins_as_url_libraries_do() {
        for (url, joined) in [
            ("https://h", "https://h/x"),
            ("https://h/", "https://h/x"),
            ("https://h/a/", "https://h/a/x"),
            ("https://h/a", "https://h/x"),
        ] {
            assert_eq!(join(url, "x"), joined, "{url}");
        }
    }

    #[test]
    fn only_https_leaves_the_machine() {
        assert_eq!(transport("https://aur.archlinux.org"), Ok(Transport::Https));
        for url in [
            "http://127.0.0.1:8000/",
            "http://localhost/rpc",
            "http://[::1]:80",
        ] {
            assert_eq!(transport(url), Ok(Transport::Loopback), "{url}");
        }
        for url in [
            "http://aur.archlinux.org",
            "http://127.0.0.1.evil.org/",
            "http://127.0.0.1@evil.org/",
            "http://evil.org/?http://localhost",
            "http://localhost:x@evil.org",
            "git://127.0.0.1/",
            "ssh://aur@aur.archlinux.org",
            "file:///etc",
            "ext::sh -c id",
            "-oProxyCommand=id",
            "https://h/ x",
            "",
        ] {
            assert!(transport(url).is_err(), "{url}");
        }
    }
}
