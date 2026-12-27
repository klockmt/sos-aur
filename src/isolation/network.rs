//! A network of its own for the calls that have one. pasta makes a namespace,
//! carries its traffic out from the host, and runs the sandbox in it: the
//! internet and the local network are reachable, this machine's loopback,
//! addresses and abstract sockets are not.
//!
//! `setpriv` kills pasta when the gate dies; pasta's death takes its PID
//! namespace, and so everything it started.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::dns::{self, Forward, Resolver};
use super::filter;
use crate::runner::{self, Runner};

/// The only interface of the sandbox's network beside loopback.
pub const NS_INTERFACE: &str = "sos0";

/// Every route from the sandbox to this machine is off: no port forwarded
/// either way, no address mapped to the host, no splicing of loopback traffic.
/// Addresses and routes are set up directly, so nothing is announced.
/// Answering neighbour discovery stays on: IPv6 does not work without it.
const OPTIONS: &[&str] = &[
    "--config-net",
    "--foreground",
    "--quiet",
    "--tcp-ports",
    "none",
    "--udp-ports",
    "none",
    "--tcp-ns",
    "none",
    "--udp-ns",
    "none",
    "--map-host-loopback",
    "none",
    "--map-guest-addr",
    "none",
    "--no-map-gw",
    "--no-splice",
    "--no-dhcp",
    "--no-dhcpv6",
    "--no-ra",
    "--dns",
    "none",
    "--search",
    "none",
];

/// Runs as root of pasta's namespace, before the sandbox exists: loads the
/// filter, and routes the forwarded addresses, which a host without a default
/// route would otherwise not reach.
const SETUP: &str = r#"/usr/bin/nft -f "$1" || exit 125
for to in $2; do /usr/bin/ip route add "$to" dev sos0 || exit 125; done
shift 2
exec "$@""#;

#[derive(Debug)]
pub struct Network {
    setpriv: PathBuf,
    pasta: PathBuf,
    rules: PathBuf,
    /// Where pasta writes its messages, out of the build's output.
    pub log: PathBuf,
    /// The sandbox's resolv.conf, on the host.
    pub resolv_conf: PathBuf,
    forwards: Vec<Forward>,
    no_ipv6: bool,
}

/// What the host offers: where programs are, and its resolv.conf.
pub struct HostNetwork<'a> {
    pub search_path: &'a OsStr,
    pub resolv_conf: &'a Path,
    /// The sandbox gets no IPv6 then: setting it up would fail.
    pub no_ipv6: bool,
}

impl Network {
    /// Writes the filter and resolv.conf of one call into `dir`, which the
    /// sandbox does not see.
    pub fn prepare(dir: &Path, host: &HostNetwork<'_>, runner: &dyn Runner) -> io::Result<Self> {
        let pasta = program(host.search_path, "pasta", "passt")?;
        let setpriv = program(host.search_path, "setpriv", "util-linux")?;
        let own = filter::own_addresses(runner).map_err(|why| super::refused(&why))?;
        let Resolver {
            resolv_conf: text,
            forwards,
        } = dns::plan(&nameservers(host)?, &own);
        let network = Self {
            setpriv,
            pasta,
            rules: dir.join("rules.nft"),
            log: dir.join("pasta.log"),
            resolv_conf: dir.join("resolv.conf"),
            forwards,
            no_ipv6: host.no_ipv6,
        };
        fs::write(&network.rules, filter::rules(&own))?;
        fs::write(&network.resolv_conf, text)?;
        Ok(network)
    }

    /// `sandbox` is the bwrap command line, program first.
    pub fn around(&self, sandbox: &[OsString]) -> Command {
        let mut command = Command::new(&self.setpriv);
        command.args(["--pdeathsig", "KILL", "--"]).arg(&self.pasta);
        command.args(OPTIONS).args(["--ns-ifname", NS_INTERFACE]);
        if self.no_ipv6 {
            command.arg("--ipv4-only");
        }
        for forward in &self.forwards {
            command
                .arg("--dns-forward")
                .arg(forward.address.to_string());
            command.arg("--dns-host").arg(&forward.host);
        }
        command.arg("--log-file").arg(&self.log);
        command.args(["--", "/usr/bin/sh", "-c", SETUP, "sos-aur"]);
        command.arg(&self.rules).arg(self.routes()).args(sandbox);
        // Nothing of the caller's environment reaches the programs that run
        // before the sandbox clears it.
        command.env_clear().env("PATH", "/usr/bin").current_dir("/");
        command
    }

    fn routes(&self) -> String {
        let addresses = self.forwards.iter().map(|f| f.address.to_string());
        addresses.collect::<Vec<_>>().join(" ")
    }
}

fn program(search_path: &OsStr, name: &str, package: &str) -> io::Result<PathBuf> {
    runner::find(search_path, name).ok_or_else(|| {
        super::refused(&format!(
            "{name} is not installed: install the {package} package"
        ))
    })
}

/// The host's resolv.conf, with only the nameservers the sandbox can reach.
fn nameservers(host: &HostNetwork<'_>) -> io::Result<String> {
    let text = read_or_empty(host.resolv_conf)?;
    let unreachable = |line: &str| line.starts_with("nameserver") && line.contains(':');
    let kept = text
        .lines()
        .filter(|line| !(host.no_ipv6 && unreachable(line)));
    Ok(kept.map(|line| format!("{line}\n")).collect())
}

fn read_or_empty(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
