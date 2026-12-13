//! Generated packet streams through two real listeners. Node A forwards a
//! stream to node B, peers it cannot resolve and multicast groups; B then
//! answers every packet it was sent. The expected outcome comes from the
//! generated rules alone: B's tun receives exactly the packets A's outbound
//! and B's inbound rules allow, in order, and A's tun receives exactly the
//! replies to those, admitted only by conntrack on both nodes.
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::time::Duration;

use ephyra::{Arbitrary, Config, Gen, GenExt, any, check, classify, gens};
use ipnet::IpNet;
use nebula_firewall::{FirewallOptions, LocalCidrSpec, PortSpec, Protocol, RuleSetBuilder};
use nebula_listener::{Listener, ListenerConfig, ListenerStats};
use nebula_protocol::handshake::Cipher;
use nebula_protocol::session::{Session, SessionConfig};

const A: Ipv4Addr = Ipv4Addr::new(10, 100, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 100, 0, 2);
const PORTS: [u16; 4] = [53, 80, 443, 8080];
/// Both directions allow UDP to this port, which marks the end of a stream.
const SENTINEL_PORT: u16 = 9;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Arbitrary)]
enum Transport {
    Udp(#[ephyra(gen = gens::int(0..=3usize))] usize),
    Tcp(#[ephyra(gen = gens::int(0..=3usize))] usize),
    Icmp,
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum Destination {
    B,
    /// A VPN address with no static mapping and no lighthouse to ask.
    Unknown(#[ephyra(gen = gens::int(0..=3u8))] u8),
    Multicast,
    /// Bytes that do not parse as an IP packet.
    Garbage,
}

/// Mostly B, so that the rules decide most packets.
fn destinations() -> impl Gen<Value = Destination> {
    gens::frequency(vec![
        (5, gens::constant(Destination::B).boxed()),
        (3, any::<Destination>().boxed()),
    ])
}

#[derive(Clone, Copy, Debug, Arbitrary)]
struct Send {
    #[ephyra(gen = destinations())]
    destination: Destination,
    transport: Transport,
    #[ephyra(gen = gens::int(1024..=1040u16))]
    source_port: u16,
}

/// Which UDP ports, TCP ports and ICMP one direction of a firewall allows.
/// Three in four rules present, so both nodes often allow the same packet.
fn ports() -> impl Gen<Value = [bool; 4]> {
    let on = || gens::bool_with(0.75);
    (on(), on(), on(), on()).map(|(a, b, c, d)| [a, b, c, d])
}

#[derive(Clone, Copy, Debug, Arbitrary)]
struct Policy {
    #[ephyra(gen = ports())]
    udp: [bool; 4],
    #[ephyra(gen = ports())]
    tcp: [bool; 4],
    #[ephyra(gen = gens::bool_with(0.75))]
    icmp: bool,
}

impl Policy {
    fn allows(&self, transport: Transport) -> bool {
        match transport {
            Transport::Udp(port) => self.udp[port],
            Transport::Tcp(port) => self.tcp[port],
            Transport::Icmp => self.icmp,
        }
    }

    fn add_to(&self, builder: &mut RuleSetBuilder, incoming: bool) {
        let rules = PORTS
            .iter()
            .zip(self.udp)
            .map(|(port, on)| (Protocol::Udp, PortSpec::Single(*port), on))
            .chain(
                PORTS
                    .iter()
                    .zip(self.tcp)
                    .map(|(port, on)| (Protocol::Tcp, PortSpec::Single(*port), on)),
            )
            .chain([(Protocol::Icmp, PortSpec::Any, self.icmp)]);
        for (protocol, port, on) in rules {
            if on {
                add_rule(builder, incoming, protocol, port);
            }
        }
    }
}

#[derive(Clone, Debug, Arbitrary)]
struct Scenario {
    chacha: bool,
    /// Establish the tunnel to B before the stream, rather than having the
    /// first packet queue behind a connection attempt.
    preconnected: bool,
    a_outbound: Policy,
    b_inbound: Policy,
    /// At most one queue's worth, so the per-destination limit never applies
    /// and every outcome is independent of handshake timing.
    #[ephyra(gen = gens::vec(any::<Send>()).len(1..=16))]
    stream: Vec<Send>,
}

fn add_rule(builder: &mut RuleSetBuilder, incoming: bool, protocol: Protocol, port: PortSpec) {
    builder
        .add_rule(
            incoming,
            protocol,
            port,
            vec![],
            None,
            None,
            LocalCidrSpec::Any,
            None,
            None,
        )
        .unwrap();
}

/// An IPv4 packet whose payload names its position in the stream.
fn packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    transport: Transport,
    ports: (u16, u16),
    tag: u8,
) -> Vec<u8> {
    let (protocol, l4) = match transport {
        Transport::Udp(_) => {
            let mut udp = [
                ports.0.to_be_bytes(),
                ports.1.to_be_bytes(),
                9u16.to_be_bytes(),
            ]
            .concat();
            udp.extend([0, 0, tag]);
            (17, udp)
        }
        Transport::Tcp(_) => {
            let mut tcp = [ports.0.to_be_bytes(), ports.1.to_be_bytes()].concat();
            tcp.resize(20, 0);
            tcp[12] = 5 << 4;
            tcp.push(tag);
            (6, tcp)
        }
        // Echo request out, echo reply back, with the same identifier.
        Transport::Icmp => {
            let kind = if ports.0 == 0 { 8 } else { 0 };
            let mut icmp = vec![kind, 0, 0, 0];
            icmp.extend(ports.1.to_be_bytes());
            icmp.extend([0, 1, tag]);
            (1, icmp)
        }
    };
    let mut ip = vec![0x45, 0];
    ip.extend(((20 + l4.len()) as u16).to_be_bytes());
    ip.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]);
    ip.extend(src.octets());
    ip.extend(dst.octets());
    ip.extend(l4);
    ip
}

fn request(send: &Send, tag: u8) -> Vec<u8> {
    let dst = match send.destination {
        Destination::B => B,
        Destination::Unknown(host) => Ipv4Addr::new(10, 100, 0, 50 + host),
        Destination::Multicast => Ipv4Addr::new(224, 0, 0, 251),
        Destination::Garbage => return vec![0xff, tag],
    };
    let ports = match send.transport {
        Transport::Udp(port) | Transport::Tcp(port) => (send.source_port, PORTS[port]),
        Transport::Icmp => (0, send.source_port),
    };
    packet(A, dst, send.transport, ports, tag)
}

/// B's answer to a request: the same tuple, travelling the other way.
fn reply(send: &Send, tag: u8) -> Vec<u8> {
    let ports = match send.transport {
        Transport::Udp(port) | Transport::Tcp(port) => (PORTS[port], send.source_port),
        Transport::Icmp => (1, send.source_port),
    };
    packet(B, A, send.transport, ports, tag)
}

fn sentinel(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    packet(
        src,
        dst,
        Transport::Udp(0),
        (SENTINEL_PORT, SENTINEL_PORT),
        0xee,
    )
}

fn fixture(name: &str) -> Vec<u8> {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../nebula-protocol/tests/fixtures"
    );
    std::fs::read(format!("{base}/{name}")).unwrap()
}

struct Node {
    tun: UnixDatagram,
    stats: Arc<ListenerStats>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn start(
    session: Session,
    host: &str,
    outbound: &dyn Fn(&mut RuleSetBuilder),
    inbound: &dyn Fn(&mut RuleSetBuilder),
) -> Node {
    let assigned: Vec<IpNet> = vec![
        format!("{}/16", if host == "host-a" { A } else { B })
            .parse()
            .unwrap(),
    ];
    let mut rules = RuleSetBuilder::new(assigned.clone(), false, true);
    outbound(&mut rules);
    inbound(&mut rules);
    let timeout = Duration::from_secs(60);
    let (device, tun) = UnixDatagram::pair().unwrap();
    let listener = Listener::new(
        ListenerConfig {
            firewall_rules: rules.build(),
            firewall_options: FirewallOptions {
                tcp_timeout: timeout,
                udp_timeout: timeout,
                default_timeout: timeout,
                in_send_reject: false,
                out_send_reject: false,
                default_local_cidr_any: true,
            },
            assigned_networks: assigned,
            unsafe_networks: vec![],
            ca_name: String::new(),
            ca_sha: String::new(),
        },
        session,
        OwnedFd::from(device),
    )
    .unwrap();
    tun.set_nonblocking(true).unwrap();
    let stats = listener.stats();
    Node {
        tun,
        stats,
        task: tokio::spawn(listener.run()),
    }
}

/// Reads packets from a node's tun until the sentinel arrives.
async fn drain(node: &Node) -> Vec<Vec<u8>> {
    let tun = tokio::net::UnixDatagram::from_std(node.tun.try_clone().unwrap()).unwrap();
    let mut received = Vec::new();
    loop {
        let mut buf = [0; 2048];
        let len = tokio::time::timeout(DELIVERY_TIMEOUT, tun.recv(&mut buf))
            .await
            .expect("the sentinel should arrive")
            .unwrap();
        let packet = buf[..len].to_vec();
        if packet.last() == Some(&0xee) {
            return received;
        }
        received.push(packet);
    }
}

async fn exercise(scenario: Scenario) {
    let cipher = if scenario.chacha {
        Cipher::ChaChaPoly
    } else {
        Cipher::AesGcm
    };
    let config = |host: &str, static_hosts| SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture(&format!("{host}.crt")),
        host_key_pem: fixture(&format!("{host}.key")),
        cipher,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts,
    };
    let b_session = Session::new(config("host-b", vec![])).await.unwrap();
    let b_addr = b_session.local_addr().unwrap();
    let a_session = Session::new(config("host-a", vec![(IpAddr::V4(B), b_addr)]))
        .await
        .unwrap();
    if scenario.preconnected {
        a_session.connect(B.into()).await.unwrap();
    }
    let sentinel_rule = |incoming| {
        move |b: &mut RuleSetBuilder| {
            add_rule(b, incoming, Protocol::Udp, PortSpec::Single(SENTINEL_PORT))
        }
    };
    // Only A's outbound and B's inbound rules come from the scenario. B's
    // outbound and A's inbound allow nothing but the sentinel.
    let a = start(
        a_session,
        "host-a",
        &|b| {
            scenario.a_outbound.add_to(b, false);
            sentinel_rule(false)(b);
        },
        &sentinel_rule(true),
    );
    let b = start(b_session, "host-b", &sentinel_rule(false), &|b| {
        scenario.b_inbound.add_to(b, true);
        sentinel_rule(true)(b);
    });

    let mut delivered = Vec::new();
    let mut unreachable = 0;
    for (tag, send) in scenario.stream.iter().enumerate() {
        let bytes = request(send, tag as u8);
        a.tun.send(&bytes).unwrap();
        match send.destination {
            Destination::B
                if scenario.a_outbound.allows(send.transport)
                    && scenario.b_inbound.allows(send.transport) =>
            {
                delivered.push((tag, bytes));
            }
            Destination::Unknown(_) => unreachable += 1,
            _ => {}
        }
    }
    a.tun.send(&sentinel(A, B)).unwrap();
    let received = drain(&b).await;
    assert_eq!(
        received,
        delivered
            .iter()
            .map(|(_, bytes)| bytes.clone())
            .collect::<Vec<_>>(),
        "B receives exactly the allowed packets, in order"
    );

    // Unknown peers fail without a lighthouse; their packets are dropped once
    // the attempt is collected, which may follow the sentinel.
    tokio::time::timeout(DELIVERY_TIMEOUT, async {
        while a.stats.outbound_connect_drops() < unreachable {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("every packet to an unknown peer is counted");
    assert_eq!(a.stats.outbound_connect_drops(), unreachable);
    assert_eq!(a.stats.outbound_queue_drops(), 0);
    assert_eq!(a.stats.outbound_send_drops(), 0);

    // B answers everything it was sent. Only conntrack can admit a reply.
    for (tag, send) in scenario.stream.iter().enumerate() {
        if matches!(send.destination, Destination::B) {
            b.tun.send(&reply(send, tag as u8)).unwrap();
        }
    }
    b.tun.send(&sentinel(B, A)).unwrap();
    let replies = drain(&a).await;
    let expected: Vec<_> = delivered
        .iter()
        .map(|(tag, _)| reply(&scenario.stream[*tag], *tag as u8))
        .collect();
    assert_eq!(
        replies, expected,
        "A receives replies to delivered packets only"
    );
}

#[test]
fn ephyra_forwarding_follows_rules_queues_and_conntrack() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let config = Config::default()
        .name("listener_forwarding")
        .seed(1120)
        .tests(64);
    let report = check(&config, any::<Scenario>(), |scenario| {
        let to_b = scenario
            .stream
            .iter()
            .filter(|s| matches!(s.destination, Destination::B));
        let allowed = to_b
            .clone()
            .filter(|s| {
                scenario.a_outbound.allows(s.transport) && scenario.b_inbound.allows(s.transport)
            })
            .count();
        classify(allowed > 0, "some delivered");
        classify(allowed < to_b.count(), "some dropped by rules");
        classify(
            scenario
                .stream
                .iter()
                .any(|s| matches!(s.destination, Destination::Unknown(_))),
            "unknown peer",
        );
        classify(!scenario.preconnected, "queued behind connect");
        runtime.block_on(exercise(scenario));
    });
    println!("{report}");
    report.assert_passed();
}
