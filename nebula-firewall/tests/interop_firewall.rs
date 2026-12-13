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

/// Where the peer's unsafe network sits relative to our VPN network.
#[derive(Clone, Copy, Debug, Arbitrary)]
enum UnsafeShape {
    Disjoint,
    /// Every address in it belongs to our VPN network.
    Inside,
    /// It contains our whole VPN network.
    Covering,
}

#[derive(Clone, Debug, Arbitrary)]
struct Policy {
    ipv6: bool,
    default_local_any: bool,
    /// Whether the peer's own address is inside our VPN network.
    peer_in_vpn: bool,
    unsafe_shape: UnsafeShape,
    #[ephyra(gen = gens::vec(any::<Rule>()).len(0..=10))]
    rules: Vec<Rule>,
    // Correlate one selector with the first flow in some cases so successful
    // decisions are common even as the independent policy rules get complex.
    #[ephyra(gen = gens::int(0..=2))]
    anchor: usize,
}

#[derive(Clone, Copy, Debug, Arbitrary)]
struct Flow {
    incoming: bool,
    local: Endpoint,
    remote: Endpoint,
    fragment: bool,
    #[ephyra(gen = gens::int(0..=3))]
    protocol: usize,
    #[ephyra(gen = gens::int(0..=5))]
    local_port: usize,
    #[ephyra(gen = gens::int(0..=5))]
    remote_port: usize,
}

#[derive(Clone, Debug, Arbitrary)]
struct Case {
    policy: Policy,
    flow: Flow,
}

struct Networks {
    assigned: &'static str,
    peer_vpn: &'static str,
    local_unsafe: &'static str,
    peer_unsafe: &'static str,
    local_routed: &'static str,
    remote_routed: &'static str,
    /// Another node's address in our VPN network.
    unowned: &'static str,
}

impl Networks {
    fn new(policy: &Policy) -> Self {
        use UnsafeShape::*;
        let (peer_unsafe, remote_routed) = match (policy.ipv6, policy.unsafe_shape) {
            (false, Disjoint) => ("198.51.100.0/24", "198.51.100.1"),
            (false, Inside) => ("10.0.0.128/25", "10.0.0.130"),
            (false, Covering) => ("10.0.0.0/8", "10.200.0.1"),
            (true, Disjoint) => ("fd20::/64", "fd20::1"),
            (true, Inside) => ("fd00::100/120", "fd00::101"),
            (true, Covering) => ("fd00::/16", "fd00:1::1"),
        };
        if policy.ipv6 {
            Self {
                assigned: "fd00::1/64",
                peer_vpn: if policy.peer_in_vpn {
                    "fd00::2/64"
                } else {
                    "fd01::2/64"
                },
                local_unsafe: "fd10::/64",
                peer_unsafe,
                local_routed: "fd10::1",
                remote_routed,
                unowned: "fd00::9",
            }
        } else {
            Self {
                assigned: "10.0.0.1/24",
                peer_vpn: if policy.peer_in_vpn {
                    "10.0.0.2/24"
                } else {
                    "10.1.0.2/24"
                },
                local_unsafe: "192.0.2.0/24",
                peer_unsafe,
                local_routed: "192.0.2.1",
                remote_routed,
                unowned: "10.0.0.9",
            }
        }
    }

    fn packet(&self, ipv6: bool, flow: &Flow) -> Packet {
        let protocol = [6, 17, if ipv6 { 58 } else { 1 }, 47][flow.protocol].into();
        let ports = [1, 78, 79, 81, 82, 65535];
        let (local_port, remote_port) = match (flow.fragment, protocol) {
            (true, _) | (_, Protocol::Other(_)) => (0, 0),
            (_, Protocol::Icmp | Protocol::IcmpV6) => (0, ports[flow.remote_port]),
            _ => (ports[flow.local_port], ports[flow.remote_port]),
        };
        Packet {
            local_addr: endpoint(flow.local, self.assigned, self.local_routed, self.unowned),
            remote_addr: endpoint(flow.remote, self.peer_vpn, self.remote_routed, self.unowned),
            local_port,
            remote_port,
            protocol,
            fragment: flow.fragment,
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

/// Both firewalls for one policy, and the JSON describing it to Go.
struct Built {
    network: Networks,
    firewall: Firewall,
    peer: PeerIdentity,
    policy: serde_json::Value,
}

fn build(policy: &Policy, first: &Flow) -> Built {
    let network = Networks::new(policy);
    let mut rules: Vec<_> = policy
        .rules
        .iter()
        .map(|rule| WireRule::from_rule(rule, &network))
        .collect();
    let packet = network.packet(policy.ipv6, first);
    if policy.anchor != 0 {
        rules.push(WireRule {
            incoming: first.incoming,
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
            local_cidr: if policy.anchor == 1 { "any" } else { "" },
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
    let mut builder = RuleSetBuilder::new(assigned.clone(), true, policy.default_local_any);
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
            default_local_cidr_any: policy.default_local_any,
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
    let policy = json!({
        "Assigned": network.assigned, "LocalUnsafe": network.local_unsafe,
        "PeerVPN": network.peer_vpn, "PeerUnsafe": network.peer_unsafe,
        "DefaultLocalCIDRAny": policy.default_local_any, "Rules": rules,
    });
    Built {
        network,
        firewall,
        peer,
        policy,
    }
}

fn decision(result: Result<(), DropReason>) -> &'static str {
    match result {
        Ok(()) => "allow",
        Err(DropReason::InvalidRemoteIp) => "invalid_remote",
        Err(DropReason::PeerRejected) => "peer_rejected",
        Err(DropReason::UnsafeVpnOverlap) => "unsafe_overlap",
        Err(DropReason::InvalidLocalIp) => "invalid_local",
        Err(DropReason::NoMatchingRule) => "no_rule",
    }
}

fn wire_packet(packet: &Packet) -> serde_json::Value {
    json!({
        "LocalAddr": packet.local_addr, "RemoteAddr": packet.remote_addr,
        "LocalPort": packet.local_port, "RemotePort": packet.remote_port,
        "Protocol": protocol_number(packet.protocol), "Fragment": packet.fragment,
    })
}

fn oracle() -> GoOracle {
    let executable =
        std::env::var_os("NEBULA_FIREWALL_ORACLE").expect("use tests/interop/release.sh");
    GoOracle::start(Command::new(executable).arg("-test.run=^TestRustFirewallOracle$"))
}

#[test]
#[ignore = "requires the upstream Go oracle built by release.sh"]
fn go_release_ephyra_matches_generated_firewall_policies() {
    let mut oracle = oracle();
    let config = Config::default()
        .name("go_release_firewall")
        .seed(1120)
        .tests(2048);
    let report = check(&config, any::<Case>(), |Case { policy, flow }| {
        let built = build(&policy, &flow);
        let packet = built.network.packet(policy.ipv6, &flow);
        let rust = decision(built.firewall.evaluate(packet, flow.incoming, &built.peer));
        classify(policy.ipv6, "IPv6");
        classify(flow.incoming, "inbound");
        classify(packet.fragment, "fragment");
        classify(true, rust);
        let mut query = built.policy;
        query["Incoming"] = json!(flow.incoming);
        query["Packet"] = wire_packet(&packet);
        assert_eq!(oracle.query(query), rust);
    });
    oracle.finish();
    println!("{report}");
    report.assert_passed();
}

#[derive(Clone, Debug, Arbitrary)]
struct Sequence {
    policy: Policy,
    #[ephyra(gen = gens::vec(any::<Flow>()).len(1..=3))]
    flows: Vec<Flow>,
    /// Packets in order, as a flow (wrapped at the flow count) and a
    /// direction. The same tuple in the other direction is a reply, which
    /// conntrack admits once the first direction has been allowed.
    #[ephyra(gen = gens::vec((gens::int(0..=2usize), gens::bool())).len(1..=10))]
    steps: Vec<(usize, bool)>,
}

#[test]
#[ignore = "requires the upstream Go oracle built by release.sh"]
fn go_release_ephyra_matches_stateful_firewall_sequences() {
    let mut oracle = oracle();
    let config = Config::default()
        .name("go_release_firewall_sequence")
        .seed(1120)
        .tests(1024);
    let report = check(&config, any::<Sequence>(), |sequence| {
        let built = build(&sequence.policy, &sequence.flows[0]);
        let mut steps = Vec::new();
        let mut rust = Vec::new();
        let mut by_conntrack = false;
        for &(flow, incoming) in &sequence.steps {
            let flow = &sequence.flows[flow % sequence.flows.len()];
            let packet = built.network.packet(sequence.policy.ipv6, flow);
            let result = decision(built.firewall.evaluate(packet, incoming, &built.peer));
            // A fresh firewall shows what the rules alone decide.
            let fresh = build(&sequence.policy, &sequence.flows[0]);
            by_conntrack |= result == "allow"
                && fresh
                    .firewall
                    .evaluate(packet, incoming, &fresh.peer)
                    .is_err();
            steps.push(json!({"Packet": wire_packet(&packet), "Incoming": incoming}));
            rust.push(result);
        }
        classify(sequence.policy.ipv6, "IPv6");
        classify(by_conntrack, "allowed only by conntrack");
        classify(rust.contains(&"allow"), "some allowed");
        let mut query = built.policy;
        query["Steps"] = json!(steps);
        assert_eq!(oracle.query(query), json!(rust));
    });
    oracle.finish();
    println!("{report}");
    report.assert_passed();
}
