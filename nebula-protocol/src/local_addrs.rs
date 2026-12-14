//! The underlay addresses a session tells its lighthouses it can be reached
//! at, as Go's `LightHouse.SendUpdate` (v1.12.0 lighthouse.go) builds them.
//!
//! Go never advertises its bind address: it lists the host's interface
//! addresses (`nicfinder`), leaving out loopback, link-local and its own VPN
//! networks, each with the listen port. A wildcard bind address such as
//! `0.0.0.0` is useless to the peers a lighthouse hands it to.
//!
//! Listing interfaces needs platform calls std does not offer, so a
//! wildcard-bound session advertises the address each family's default
//! route leaves from, found with std alone. That is the address Go's list
//! would most likely lead peers to; other interfaces' addresses are not
//! advertised. A session bound to one specific address can only be reached
//! there, so that address is advertised as it is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use crate::cert::der::Network;

pub(crate) fn advertised(local: SocketAddr, vpn_networks: &[Network]) -> Vec<SocketAddr> {
    if !local.ip().is_unspecified() {
        return vec![local];
    }
    select(local, &interface_addrs(), vpn_networks)
}

/// The interface addresses worth advertising for a session bound to the
/// wildcard address `local`. An IPv4 socket never receives on IPv6
/// addresses, so it advertises IPv4 only, as Go's `v4Only` does.
fn select(local: SocketAddr, interfaces: &[IpAddr], vpn_networks: &[Network]) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for ip in interfaces.iter().map(|ip| ip.to_canonical()) {
        let link_local = match ip {
            IpAddr::V4(a) => a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        if ip.is_loopback()
            || ip.is_unspecified()
            || link_local
            || (local.is_ipv4() && ip.is_ipv6())
            || vpn_networks.iter().any(|n| contains(n, ip))
        {
            continue;
        }
        let addr = SocketAddr::new(ip, local.port());
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

fn contains(network: &Network, ip: IpAddr) -> bool {
    let (net, ip, width) = match (network.addr, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => (u128::from(u32::from(n)), u128::from(u32::from(i)), 32),
        (IpAddr::V6(n), IpAddr::V6(i)) => (u128::from(n), u128::from(i), 128),
        _ => return false,
    };
    let host_bits = width - u32::from(network.prefix_len.min(width as u8));
    net.checked_shr(host_bits).unwrap_or(0) == ip.checked_shr(host_bits).unwrap_or(0)
}

/// The source address the kernel would use toward each family's default
/// route. Connecting a UDP socket only selects a route; nothing is sent.
/// The destinations are documentation addresses (RFC 5737, RFC 3849), so
/// the lookup reveals nothing even in principle. A family with no route
/// contributes nothing.
fn interface_addrs() -> Vec<IpAddr> {
    let probes: [(SocketAddr, SocketAddr); 2] = [
        (
            (Ipv4Addr::UNSPECIFIED, 0).into(),
            (Ipv4Addr::new(192, 0, 2, 1), 9).into(),
        ),
        (
            (Ipv6Addr::UNSPECIFIED, 0).into(),
            (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9).into(),
        ),
    ];
    probes
        .iter()
        .filter_map(|(bind, dest)| {
            let sock = UdpSocket::bind(bind).ok()?;
            sock.connect(dest).ok()?;
            Some(sock.local_addr().ok()?.ip())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn vpn() -> Vec<Network> {
        vec![Network {
            addr: "10.100.0.1".parse().unwrap(),
            prefix_len: 16,
        }]
    }

    const INTERFACES: [&str; 9] = [
        "127.0.0.1",
        "::1",
        "169.254.3.4",
        "fe80::1",
        "10.100.0.1",
        "192.0.2.10",
        "2001:db8::10",
        "::ffff:198.51.100.7",
        "192.0.2.10",
    ];

    #[test]
    fn a_specific_bind_address_is_advertised_as_is() {
        let local: SocketAddr = "127.0.0.1:4242".parse().unwrap();
        assert_eq!(advertised(local, &vpn()), vec![local]);
    }

    #[test]
    fn a_v4_wildcard_advertises_routable_v4_interface_addresses() {
        let got = select("0.0.0.0:4242".parse().unwrap(), &ips(&INTERFACES), &vpn());
        let want: Vec<SocketAddr> = ["192.0.2.10:4242", "198.51.100.7:4242"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_v6_wildcard_advertises_both_families() {
        let got = select("[::]:4242".parse().unwrap(), &ips(&INTERFACES), &vpn());
        let want: Vec<SocketAddr> = [
            "192.0.2.10:4242",
            "[2001:db8::10]:4242",
            "198.51.100.7:4242",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn this_hosts_interfaces_never_yield_a_wildcard() {
        for local in ["0.0.0.0:4242", "[::]:4242"] {
            for addr in advertised(local.parse().unwrap(), &vpn()) {
                assert!(
                    !addr.ip().is_unspecified() && !addr.ip().is_loopback(),
                    "{addr}"
                );
                assert_eq!(addr.port(), 4242);
            }
        }
    }
}
