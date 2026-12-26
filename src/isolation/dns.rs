//! Name resolution in the sandbox. A nameserver on this machine (such as
//! systemd-resolved's 127.0.0.53) cannot be reached from the sandbox's network,
//! so pasta forwards an address of the sandbox to it, for DNS ports only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::filter::Prefix;
use super::network::NS_INTERFACE;

/// Where the sandbox sends queries meant for this machine's resolver.
const FORWARD_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 1, 53));
const FORWARD_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x736f, 0x732d, 0x6175, 0, 0, 0, 0x53));

/// An address of the sandbox and the nameserver of this machine behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    pub address: IpAddr,
    /// As the host's resolv.conf spells it, zone included.
    pub host: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolver {
    /// The sandbox's resolv.conf.
    pub resolv_conf: String,
    /// At most one per address family, as pasta takes them.
    pub forwards: Vec<Forward>,
}

/// `resolv_conf` is the host's; `own` are the addresses of this machine.
pub fn plan(resolv_conf: &str, own: &[Prefix]) -> Resolver {
    let mut resolver = Resolver::default();
    let mut named = false;
    for line in resolv_conf.lines() {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("nameserver"), Some(server)) => {
                named = true;
                resolver.server(server, own);
            }
            (Some("search" | "domain" | "options"), _) => resolver.line(line),
            _ => {}
        }
    }
    // With none named, the C library asks this machine.
    if !named {
        resolver.server("127.0.0.1", own);
    }
    resolver
}

impl Resolver {
    fn line(&mut self, line: &str) {
        self.resolv_conf.push_str(line);
        self.resolv_conf.push('\n');
    }

    fn server(&mut self, server: &str, own: &[Prefix]) {
        let (address, zone) = match server.split_once('%') {
            Some((address, zone)) => (address, Some(zone)),
            None => (server, None),
        };
        let Ok(address) = address.parse::<IpAddr>() else {
            return;
        };
        if is_local(address, own) {
            return self.forward(address, server);
        }
        // A link-local one is reached through the sandbox's only interface.
        match zone {
            Some(_) => self.line(&format!("nameserver {address}%{NS_INTERFACE}")),
            None => self.line(&format!("nameserver {address}")),
        }
    }

    fn forward(&mut self, address: IpAddr, server: &str) {
        let inside = if address.is_ipv4() {
            FORWARD_V4
        } else {
            FORWARD_V6
        };
        if self.forwards.iter().any(|known| known.address == inside) {
            return;
        }
        // 0.0.0.0 in resolv.conf means this machine.
        let host = match address {
            IpAddr::V4(v4) if v4.is_unspecified() => Ipv4Addr::LOCALHOST.to_string(),
            IpAddr::V6(v6) if v6.is_unspecified() => Ipv6Addr::LOCALHOST.to_string(),
            _ => server.to_string(),
        };
        self.line(&format!("nameserver {inside}"));
        self.forwards.push(Forward {
            address: inside,
            host,
        });
    }
}

fn is_local(address: IpAddr, own: &[Prefix]) -> bool {
    address.is_loopback()
        || address.is_unspecified()
        || own.iter().any(|prefix| prefix.holds(address))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(address: &str) -> Vec<Prefix> {
        let address: IpAddr = address.parse().expect("ip");
        let length = if address.is_ipv4() { 32 } else { 128 };
        vec![Prefix { address, length }]
    }

    fn forwarded(resolver: &Resolver) -> Vec<String> {
        let words = |f: &Forward| format!("{} {}", f.address, f.host);
        resolver.forwards.iter().map(words).collect()
    }

    #[test]
    fn a_loopback_stub_is_forwarded_and_the_search_list_kept() {
        let host = "# comment\nnameserver 127.0.0.53\noptions edns0\nsearch lan.example\n";
        let resolver = plan(host, &[]);
        let wanted = "nameserver 169.254.1.53\noptions edns0\nsearch lan.example\n";
        assert_eq!(resolver.resolv_conf, wanted);
        assert_eq!(forwarded(&resolver), ["169.254.1.53 127.0.0.53"]);
    }

    #[test]
    fn an_ordinary_nameserver_needs_no_forward() {
        let resolver = plan("nameserver 192.0.2.1\nnameserver 2001:db8::1\n", &[]);
        assert_eq!(
            resolver.resolv_conf,
            "nameserver 192.0.2.1\nnameserver 2001:db8::1\n"
        );
        assert!(resolver.forwards.is_empty());
    }

    #[test]
    fn this_machines_other_addresses_are_forwarded_too() {
        let resolver = plan("nameserver 10.0.0.2\n", &own("10.0.0.2"));
        assert_eq!(forwarded(&resolver), ["169.254.1.53 10.0.0.2"]);
    }

    #[test]
    fn one_forward_per_family() {
        let host = "nameserver 127.0.0.1\nnameserver 127.0.0.2\nnameserver ::1\n";
        let resolver = plan(host, &[]);
        let wanted = ["169.254.1.53 127.0.0.1", "fd00:736f:732d:6175::53 ::1"];
        assert_eq!(forwarded(&resolver), wanted);
        assert_eq!(resolver.resolv_conf.lines().count(), 2);
    }

    #[test]
    fn a_link_local_nameserver_takes_the_sandbox_interface() {
        let resolver = plan("nameserver fe80::1%enp3s0\n", &[]);
        assert_eq!(resolver.resolv_conf, "nameserver fe80::1%sos0\n");
    }

    #[test]
    fn no_nameserver_or_the_unspecified_one_means_this_machine() {
        for host in ["", "nameserver 0.0.0.0\n"] {
            let resolver = plan(host, &[]);
            assert_eq!(forwarded(&resolver), ["169.254.1.53 127.0.0.1"], "{host:?}");
        }
    }
}
