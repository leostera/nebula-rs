//! Differential packet parsing against Go Nebula v1.12.0's `newPacket`.
//!
//! The generator builds IPv4 and IPv6 layouts from parts that steer the
//! parser down each branch: header lengths, fragment words, extension-header
//! chains, upper-layer protocols, short transport headers and truncation.
//! Go and Rust parse the same bytes in both directions and must agree on
//! whether to drop the packet and, if not, on every firewall field.
use std::net::IpAddr;
use std::process::Command;

use ephyra::{Arbitrary, Config, Gen, GenExt, any, check, classify, gens};
use nebula_firewall::Packet;
use nebula_listener::packet::parse;
use serde_json::{Value, json};

#[path = "../../tests/support/go_oracle.rs"]
mod go_oracle;
use go_oracle::GoOracle;

/// Transport protocol numbers, including ones Nebula never inspects.
const PROTOCOLS: [u8; 10] = [6, 17, 1, 58, 0, 47, 50, 51, 59, 132];

#[derive(Clone, Debug, Arbitrary)]
struct Transport {
    #[ephyra(gen = gens::pick_from(PROTOCOLS.to_vec()))]
    protocol: u8,
    /// ICMP types are written over the first byte when there is one.
    #[ephyra(gen = gens::pick_from(vec![0u8, 1, 3, 8, 128, 129, 135]))]
    icmp_type: u8,
    #[ephyra(gen = gens::vec(any::<u8>()).len(0..=10))]
    bytes: Vec<u8>,
}

impl Transport {
    fn append(&self, raw: &mut Vec<u8>) {
        let start = raw.len();
        raw.extend(&self.bytes);
        if matches!(self.protocol, 1 | 58) && !self.bytes.is_empty() {
            raw[start] = self.icmp_type;
        }
    }
}

#[derive(Clone, Debug, Arbitrary)]
struct V4 {
    /// Mostly valid lengths, with the invalid and maximum values included.
    #[ephyra(gen = gens::pick_from(vec![5u8, 5, 5, 6, 8, 15, 0, 4]))]
    ihl: u8,
    /// No flags, DF, a first fragment, later fragments and the reserved bit.
    #[ephyra(gen = gens::pick_from(vec![0u16, 0x4000, 0x2000, 0x2001, 0x0001, 0x1fff, 0x8000]))]
    flags: u16,
    src: [u8; 4],
    dst: [u8; 4],
    transport: Transport,
}

impl V4 {
    fn bytes(&self) -> Vec<u8> {
        let mut raw = vec![0; 20.max(usize::from(self.ihl) * 4)];
        raw[0] = 0x40 | self.ihl;
        raw[6..8].copy_from_slice(&self.flags.to_be_bytes());
        raw[8] = 64;
        raw[9] = self.transport.protocol;
        raw[12..16].copy_from_slice(&self.src);
        raw[16..20].copy_from_slice(&self.dst);
        raw[20..].fill(1); // NOP options
        self.transport.append(&mut raw);
        let len = raw.len() as u16;
        raw[2..4].copy_from_slice(&len.to_be_bytes());
        raw
    }
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum Extension {
    HopByHop,
    Routing,
    Destination,
    Auth,
    FirstFragment,
    LaterFragment,
    /// A protocol Nebula does not treat as an extension header.
    Unknown,
}

#[derive(Clone, Copy, Debug, Arbitrary)]
struct Header {
    kind: Extension,
    /// The maximum value covers the 2KB header that once overflowed upstream.
    #[ephyra(gen = gens::pick_from(vec![0u8, 0, 1, 2, 255]))]
    length: u8,
}

impl Header {
    fn number(self) -> u8 {
        match self.kind {
            Extension::HopByHop => 0,
            Extension::Routing => 43,
            Extension::Destination => 60,
            Extension::Auth => 51,
            Extension::FirstFragment | Extension::LaterFragment => 44,
            Extension::Unknown => 47,
        }
    }

    fn size(self) -> usize {
        let length = usize::from(self.length);
        match self.kind {
            Extension::Auth => (length + 2) * 4,
            Extension::FirstFragment | Extension::LaterFragment => 8,
            _ => (length + 1) * 8,
        }
    }
}

#[derive(Clone, Debug, Arbitrary)]
struct V6 {
    src: [u8; 16],
    dst: [u8; 16],
    #[ephyra(gen = gens::vec(any::<Header>()).len(0..=10))]
    headers: Vec<Header>,
    transport: Transport,
}

impl V6 {
    fn bytes(&self) -> Vec<u8> {
        let mut raw = vec![0; 40];
        raw[0] = 0x60;
        raw[7] = 64;
        raw[8..24].copy_from_slice(&self.src);
        raw[24..40].copy_from_slice(&self.dst);
        let mut next = 6;
        for header in &self.headers {
            raw[next] = header.number();
            next = raw.len();
            raw.resize(next + header.size(), 0);
            match header.kind {
                Extension::FirstFragment => {}
                Extension::LaterFragment => raw[next + 3] = 0x08,
                _ => raw[next + 1] = header.length,
            }
        }
        raw[next] = self.transport.protocol;
        self.transport.append(&mut raw);
        let len = (raw.len() - 40) as u16;
        raw[4..6].copy_from_slice(&len.to_be_bytes());
        raw
    }
}

#[derive(Clone, Debug, Arbitrary)]
enum Layout {
    V4(V4),
    V6(V6),
    Raw(#[ephyra(gen = gens::vec(any::<u8>()).len(0..=48))] Vec<u8>),
}

/// Mostly structured packets, with some raw bytes for the version dispatch.
fn layouts() -> impl Gen<Value = Layout> {
    gens::frequency(vec![
        (9, any::<V4>().map(Layout::V4).boxed()),
        (9, any::<V6>().map(Layout::V6).boxed()),
        (2, any::<Layout>().boxed()),
    ])
}

#[derive(Clone, Debug, Arbitrary)]
struct Case {
    #[ephyra(gen = layouts())]
    layout: Layout,
    /// Cut a quarter of the packets to this many bytes, wrapping at their length.
    #[ephyra(gen = gens::frequency(vec![
        (3, gens::constant(None).boxed()),
        (1, any::<u16>().map(Some).boxed()),
    ]))]
    truncate: Option<u16>,
}

impl Case {
    fn bytes(&self) -> Vec<u8> {
        let mut raw = match &self.layout {
            Layout::V4(v4) => v4.bytes(),
            Layout::V6(v6) => v6.bytes(),
            Layout::Raw(raw) => raw.clone(),
        };
        if let Some(cut) = self.truncate {
            raw.truncate(usize::from(cut) % (raw.len() + 1));
        }
        raw
    }
}

fn go_packet(result: &Value) -> Option<Packet> {
    if result.get("Error").is_some() {
        return None;
    }
    let addr = |key: &str| result[key].as_str().unwrap().parse::<IpAddr>().unwrap();
    let number = |key: &str| result[key].as_u64().unwrap();
    Some(Packet {
        local_addr: addr("LocalAddr"),
        remote_addr: addr("RemoteAddr"),
        local_port: number("LocalPort") as u16,
        remote_port: number("RemotePort") as u16,
        protocol: (number("Protocol") as u8).into(),
        fragment: result["Fragment"].as_bool().unwrap(),
    })
}

#[test]
#[ignore = "requires the upstream Go oracle built by release.sh"]
fn go_release_ephyra_matches_generated_packet_parsing() {
    let executable =
        std::env::var_os("NEBULA_PACKET_ORACLE").expect("use tests/interop/release.sh");
    let mut oracle =
        GoOracle::start(Command::new(executable).arg("-test.run=^TestRustPacketOracle$"));
    let config = Config::default()
        .name("go_release_packet")
        .seed(1120)
        .tests(4096);
    let report = check(&config, any::<Case>(), |case| {
        let raw = case.bytes();
        match &case.layout {
            Layout::V4(_) => classify(true, "IPv4"),
            Layout::V6(v6) => {
                classify(true, "IPv6");
                classify(v6.headers.len() > 8, "over 8 extension headers");
            }
            Layout::Raw(_) => classify(true, "raw bytes"),
        }
        for incoming in [false, true] {
            let rust = parse(&raw, incoming);
            let go = oracle.query(json!({"Packet": hex(&raw), "Incoming": incoming}));
            if !incoming {
                classify(rust.is_some(), "parsed");
                classify(rust.is_some_and(|p| p.fragment), "later fragment");
            }
            assert_eq!(rust, go_packet(&go), "incoming={incoming} go={go}");
        }
    });
    oracle.finish();
    println!("{report}");
    report.assert_passed();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
