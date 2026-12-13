//! Differential rule evaluation against the v1.12.0 Go test oracle.
use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use ephyra::{Arbitrary, Config, any, check, classify, gens};
use nebula_firewall::{
    DropReason, Firewall, FirewallOptions, LocalCidrSpec, Packet, PeerIdentity, PortSpec, Protocol,
    RuleSetBuilder,
};
use serde::Serialize;
use serde_json::json;

#[path = "../../tests/support/go_oracle.rs"]
mod go_oracle;
use go_oracle::GoOracle;

#[derive(Clone, Copy, Debug, Arbitrary)]
enum Endpoint {
    Assigned,
    Unsafe,
    Unowned,
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum Port {
    Any,
    Fragment,
    Low,
    High,
}

impl Port {
    fn bounds(self) -> (i32, i32) {
        match self {
            Self::Any => (0, 0),
            Self::Fragment => (-1, -1),
            Self::Low => (79, 81),
            Self::High => (65535, 65535),
        }
    }
}

#[derive(Clone, Debug, Arbitrary)]
struct Rule {
    incoming: bool,
    #[ephyra(gen = gens::int(0..=4))]
    protocol: usize,
    port: Port,
    #[ephyra(gen = gens::int(0..=3))]
    groups: usize,
    #[ephyra(gen = gens::int(0..=3))]
    host: usize,
    #[ephyra(gen = gens::int(0..=3))]
    remote_cidr: usize,
    #[ephyra(gen = gens::int(0..=3))]
    local_cidr: usize,
    #[ephyra(gen = gens::int(0..=4))]
    ca: usize,
}

#[derive(Clone, Debug, Arbitrary)]
struct Case {
    ipv6: bool,
    incoming: bool,
    default_local_any: bool,
    local: Endpoint,
    remote: Endpoint,
    fragment: bool,
    #[ephyra(gen = gens::int(0..=3))]
    protocol: usize,
    #[ephyra(gen = gens::int(0..=5))]
    local_port: usize,
    #[ephyra(gen = gens::int(0..=5))]
    remote_port: usize,
    #[ephyra(gen = gens::vec(any::<Rule>()).len(0..=10))]
    rules: Vec<Rule>,
    // Correlate one selector with the flow in some cases so successful
    // decisions are common even as the independent policy rules get complex.
    #[ephyra(gen = gens::int(0..=2))]
    anchor: usize,
}

struct Networks {
    assigned: &'static str,
    peer_vpn: &'static str,
    local_unsafe: &'static str,
    peer_unsafe: &'static str,
    local_routed: &'static str,
    remote_routed: &'static str,
    unowned: &'static str,
}

impl Networks {
    fn new(ipv6: bool) -> Self {
        if ipv6 {
            Self {
                assigned: "fd00::1/64",
                peer_vpn: "fd00::2/64",
                local_unsafe: "fd10::/64",
                peer_unsafe: "fd20::/64",
                local_routed: "fd10::1",
                remote_routed: "fd20::1",
                unowned: "fd00::9",
            }
        } else {
            Self {
                assigned: "10.0.0.1/24",
                peer_vpn: "10.0.0.2/24",
                local_unsafe: "192.0.2.0/24",
                peer_unsafe: "198.51.100.0/24",
                local_routed: "192.0.2.1",
                remote_routed: "198.51.100.1",
                unowned: "10.0.0.9",
            }
        }
    }

    fn packet(&self, case: &Case) -> Packet {
        let protocol = [6, 17, if case.ipv6 { 58 } else { 1 }, 47][case.protocol].into();
        let ports = [1, 78, 79, 81, 82, 65535];
        let (local_port, remote_port) = match (case.fragment, protocol) {
            (true, _) | (_, Protocol::Other(_)) => (0, 0),
            (_, Protocol::Icmp | Protocol::IcmpV6) => (0, ports[case.remote_port]),
            _ => (ports[case.local_port], ports[case.remote_port]),
        };
        Packet {
            local_addr: endpoint(case.local, self.assigned, self.local_routed, self.unowned),
            remote_addr: endpoint(case.remote, self.peer_vpn, self.remote_routed, self.unowned),
            local_port,
            remote_port,
            protocol,
            fragment: case.fragment,
        }
    }
}

fn endpoint(endpoint: Endpoint, assigned: &str, routed: &str, unowned: &str) -> IpAddr {
    match endpoint {
        Endpoint::Assigned => assigned.split_once('/').unwrap().0,
        Endpoint::Unsafe => routed,
        Endpoint::Unowned => unowned,
    }
    .parse()
    .unwrap()
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct WireRule {
    incoming: bool,
    protocol: u8,
    start: i32,
    end: i32,
    groups: &'static [&'static str],
    host: &'static str,
    #[serde(rename = "CIDR")]
    cidr: &'static str,
    #[serde(rename = "LocalCIDR")]
    local_cidr: &'static str,
    #[serde(rename = "CAName")]
    ca_name: &'static str,
    #[serde(rename = "CASha")]
    ca_sha: &'static str,
}

impl WireRule {
    fn from_rule(rule: &Rule, network: &Networks) -> Self {
        let (start, end) = rule.port.bounds();
        let (ca_name, ca_sha) = [
            ("", ""),
            ("ca-a", ""),
            ("", "sha-a"),
            ("ca-b", "sha-b"),
            ("ca-b", "sha-a"),
        ][rule.ca];
        Self {
            incoming: rule.incoming,
            protocol: [0, 6, 17, 1, 58][rule.protocol],
            start,
            end,
            groups: [&[][..], &["ops"], &["ops", "prod"], &["ops", "missing"]][rule.groups],
            host: ["", "any", "peer-a", "peer-b"][rule.host],
            cidr: [
                "",
                network.peer_vpn,
                network.peer_unsafe,
                network.local_unsafe,
            ][rule.remote_cidr],
            local_cidr: ["", "any", network.assigned, network.local_unsafe][rule.local_cidr],
            ca_name,
            ca_sha,
        }
    }

    fn include(&self, builder: &mut RuleSetBuilder) {
        let port = match (self.start, self.end) {
            (0, 0) => PortSpec::Any,
            (-1, -1) => PortSpec::Fragment,
            (start, end) if start == end => PortSpec::Single(start as u16),
            (start, end) => PortSpec::Range(start as u16, end as u16),
        };
        let named = |s: &str| (!s.is_empty()).then(|| s.to_string());
        builder
            .add_rule(
                self.incoming,
                self.protocol.into(),
                port,
                self.groups.iter().map(ToString::to_string).collect(),
                named(self.host),
                (!self.cidr.is_empty()).then(|| self.cidr.parse().unwrap()),
                match self.local_cidr {
                    "" => LocalCidrSpec::Unset,
                    "any" => LocalCidrSpec::Any,
                    net => LocalCidrSpec::Net(net.parse().unwrap()),
                },
                named(self.ca_name),
                named(self.ca_sha),
            )
            .unwrap();
    }
}

fn protocol_number(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Any => 0,
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
        Protocol::Icmp => 1,
        Protocol::IcmpV6 => 58,
        Protocol::Other(value) => value,
    }
}

#[test]
#[ignore = "requires the upstream Go oracle built by release.sh"]
fn go_release_ephyra_matches_generated_firewall_policies() {
    let executable =
        std::env::var_os("NEBULA_FIREWALL_ORACLE").expect("use tests/interop/release.sh");
    let mut oracle =
        GoOracle::start(Command::new(executable).arg("-test.run=^TestRustFirewallOracle$"));
    let config = Config::default()
        .name("go_release_firewall")
        .seed(1120)
        .tests(1024);
    check(&config, any::<Case>(), |case| {
        let network = Networks::new(case.ipv6);
        let mut rules: Vec<_> = case
            .rules
            .iter()
            .map(|rule| WireRule::from_rule(rule, &network))
            .collect();
        let packet = network.packet(&case);
        if case.anchor != 0 {
            rules.push(WireRule {
                incoming: case.incoming,
                protocol: if packet.protocol == Protocol::Other(47) {
                    0
                } else {
                    protocol_number(packet.protocol)
                },
                start: 0,
                end: 0,
                groups: &["ops", "prod"],
                host: "",
                cidr: "",
                local_cidr: if case.anchor == 1 { "any" } else { "" },
                ca_name: "ca-a",
                ca_sha: "",
            });
        }
        // Go's config loader rejects rules with no selector at all. Keep the
        // typed calls on both sides in that same supported domain.
        rules.retain(|r| {
            !(r.groups.is_empty()
                && r.host.is_empty()
                && r.cidr.is_empty()
                && r.local_cidr.is_empty()
                && r.ca_name.is_empty()
                && r.ca_sha.is_empty())
        });
        let assigned = vec![network.assigned.parse().unwrap()];
        let mut builder = RuleSetBuilder::new(assigned.clone(), true, case.default_local_any);
        for rule in &rules {
            rule.include(&mut builder);
        }
        let timeout = Duration::from_secs(60);
        let firewall = Firewall::new(
            builder.build(),
            FirewallOptions {
                tcp_timeout: timeout,
                udp_timeout: timeout,
                default_timeout: timeout,
                in_send_reject: false,
                out_send_reject: false,
                default_local_cidr_any: case.default_local_any,
            },
            assigned,
            vec![network.local_unsafe.parse().unwrap()],
        );
        let peer_vpn = network.peer_vpn.parse::<ipnet::IpNet>().unwrap();
        let peer = PeerIdentity {
            name: "peer-a".into(),
            groups: ["ops".into(), "prod".into()].into(),
            ca_name: "ca-a".into(),
            ca_sha: "sha-a".into(),
            vpn_networks: vec![ipnet::IpNet::from(peer_vpn.addr())],
            unsafe_networks: vec![network.peer_unsafe.parse().unwrap()],
        };
        let rust = match firewall.evaluate(packet, case.incoming, &peer) {
            Ok(()) => "allow",
            Err(DropReason::InvalidRemoteIp) => "invalid_remote",
            Err(DropReason::PeerRejected) => "peer_rejected",
            Err(DropReason::UnsafeVpnOverlap) => "unsafe_overlap",
            Err(DropReason::InvalidLocalIp) => "invalid_local",
            Err(DropReason::NoMatchingRule) => "no_rule",
        };
        classify(case.ipv6, "IPv6");
        classify(case.incoming, "inbound");
        classify(packet.fragment, "fragment");
        classify(true, rust);
        let go = oracle.query(json!({
            "Assigned": network.assigned, "LocalUnsafe": network.local_unsafe,
            "PeerVPN": network.peer_vpn, "PeerUnsafe": network.peer_unsafe,
            "DefaultLocalCIDRAny": case.default_local_any,
            "Rules": rules, "Incoming": case.incoming,
            "Packet": {
                "LocalAddr": packet.local_addr, "RemoteAddr": packet.remote_addr,
                "LocalPort": packet.local_port, "RemotePort": packet.remote_port,
                "Protocol": protocol_number(packet.protocol), "Fragment": packet.fragment,
            },
        }));
        assert_eq!(go, rust);
    })
    .assert_passed();
    oracle.finish();
}
