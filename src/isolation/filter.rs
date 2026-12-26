//! The packet filter of the sandbox's network: nothing addressed to this
//! machine leaves it. pasta opens its connections from the host, so a packet
//! for one of the host's own addresses would reach the host's services.

use std::fmt::Write;
use std::net::IpAddr;
use std::time::Duration;

use crate::runner::{Call, Runner};

const TIMEOUT: Duration = Duration::from_secs(10);
/// Kept even if the kernel names none.
const LOOPBACK: [&str; 2] = ["127.0.0.0/8", "::1/128"];

/// An address of this machine, or a range the kernel treats as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    pub address: IpAddr,
    pub length: u8,
}

impl Prefix {
    pub fn holds(&self, other: IpAddr) -> bool {
        let (mine, theirs, width) = match (self.address, other) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u128::from(a.to_bits()), u128::from(b.to_bits()), 32)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits(), b.to_bits(), 128),
            _ => return false,
        };
        let shift = u32::from(width - self.length.min(width));
        (mine ^ theirs).checked_shr(shift).unwrap_or(0) == 0
    }

    fn parse(text: &str) -> Option<Self> {
        let (address, length) = match text.split_once('/') {
            Some((address, length)) => (address, Some(length)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().ok()?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let length = match length {
            Some(length) => length.parse().ok().filter(|length| *length <= width)?,
            None => width,
        };
        Some(Self { address, length })
    }
}

/// Every address the kernel's local routing tables hold, on any interface.
pub fn own_addresses(runner: &dyn Runner) -> Result<Vec<Prefix>, String> {
    let mut found: Vec<Prefix> = LOOPBACK.into_iter().filter_map(Prefix::parse).collect();
    for family in ["-4", "-6"] {
        let call = Call::new("ip", [family, "route", "show", "table", "local"], TIMEOUT);
        let output = runner.run(&call)?;
        if output.status != 0 {
            let why = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "cannot list this machine's addresses: {}",
                why.trim()
            ));
        }
        parse(&String::from_utf8_lossy(&output.stdout), &mut found)?;
    }
    Ok(found)
}

/// Lines such as `local 10.0.0.2 dev eth0 ...`; multicast ones are not ours.
fn parse(routes: &str, found: &mut Vec<Prefix>) -> Result<(), String> {
    for line in routes.lines() {
        let mut words = line.split_whitespace();
        if !matches!(words.next(), Some("local" | "broadcast" | "anycast")) {
            continue;
        }
        let prefix = words.next().and_then(Prefix::parse);
        let prefix = prefix.ok_or_else(|| {
            format!("unreadable route {line:?}, expected an address after its type")
        })?;
        if !found.contains(&prefix) {
            found.push(prefix);
        }
    }
    Ok(())
}

/// The ruleset `nft` loads inside the sandbox's network. What stays on the
/// sandbox's own loopback is its own business.
pub fn rules(own: &[Prefix]) -> String {
    let (mut v4, mut v6) = (String::new(), String::new());
    for prefix in own {
        let list = if prefix.address.is_ipv4() {
            &mut v4
        } else {
            &mut v6
        };
        // Writing into a String cannot fail.
        let _ = write!(list, "{}/{}, ", prefix.address, prefix.length);
    }
    format!(
        "table inet sos_aur {{
    set host4 {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {v4}}} }}
    set host6 {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {v6}}} }}
    chain output {{
        type filter hook output priority filter; policy accept;
        oifname \"lo\" accept
        ip daddr @host4 reject
        ip6 daddr @host6 reject
        ip daddr {{ 224.0.0.0/4, 255.255.255.255 }} drop
        meta l4proto udp ip6 daddr ff00::/8 drop
    }}
}}
"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fakes::FakeRunner;

    const ROUTES4: &str = "local 10.0.0.2 dev eth0 proto kernel scope host src 10.0.0.2
broadcast 10.0.0.255 dev eth0 proto kernel scope link src 10.0.0.2
local 127.0.0.0/8 dev lo proto kernel scope host src 127.0.0.1
local 172.17.0.1 dev docker0 proto kernel scope host src 172.17.0.1";
    const ROUTES6: &str = "local ::1 dev lo proto kernel metric 0 pref medium
anycast fd00:: dev eth0 proto kernel metric 0 pref medium
local fe80::1234 dev eth0 proto kernel metric 0 pref medium
multicast ff00::/8 dev eth0 proto kernel metric 256 pref medium";

    fn text(prefixes: &[Prefix]) -> Vec<String> {
        let words = |p: &Prefix| format!("{}/{}", p.address, p.length);
        prefixes.iter().map(words).collect()
    }

    fn listed() -> Vec<Prefix> {
        let runner = FakeRunner::replying([FakeRunner::says(ROUTES4), FakeRunner::says(ROUTES6)]);
        own_addresses(&runner).expect("addresses")
    }

    #[test]
    fn every_interface_counts_and_multicast_does_not() {
        let found = text(&listed());
        for wanted in [
            "127.0.0.0/8",
            "::1/128",
            "10.0.0.2/32",
            "10.0.0.255/32",
            "172.17.0.1/32",
            "fd00::/128",
            "fe80::1234/128",
        ] {
            assert!(found.contains(&wanted.to_string()), "{wanted} in {found:?}");
        }
        assert!(!found.iter().any(|p| p.starts_with("ff")), "{found:?}");
    }

    #[test]
    fn a_route_without_an_address_is_an_error() {
        let runner = FakeRunner::replying([FakeRunner::says("local default dev lo")]);
        assert!(own_addresses(&runner).is_err());
    }

    #[test]
    fn a_prefix_holds_its_range_only() {
        let range = Prefix::parse("127.0.0.0/8").expect("range");
        assert!(range.holds("127.0.0.53".parse().expect("ip")));
        assert!(!range.holds("128.0.0.1".parse().expect("ip")));
        assert!(!range.holds("::1".parse().expect("ip")));
        assert_eq!(Prefix::parse("1.2.3.4/33"), None);
    }

    #[test]
    fn the_rules_reject_every_address_outside_the_sandbox_loopback() {
        let rules = rules(&listed());
        assert!(rules.contains("elements = { 127.0.0.0/8, 10.0.0.2/32, "));
        assert!(rules.contains("elements = { ::1/128, fd00::/128, fe80::1234/128, }"));
        let loopback = rules.find("oifname \"lo\" accept").expect("loopback");
        let reject = rules.find("ip daddr @host4 reject").expect("reject");
        assert!(loopback < reject);
        assert!(rules.contains("224.0.0.0/4, 255.255.255.255 } drop"));
    }
}
