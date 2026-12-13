//! Generate packet layouts from known endpoints and check the tuple in both
//! directions. The expected result comes from the inputs, without decoding
//! any of the bytes written by the generator.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ephyra::{Config, any, check, gens};
use nebula_firewall::{Packet, Protocol};
use nebula_listener::packet::parse;

#[derive(Clone, Copy, Debug, ephyra::Arbitrary)]
enum Fragment {
    Whole,
    First,
    Later(#[ephyra(gen = gens::int(1..=8191))] u16),
}

#[derive(Clone, Copy, Debug, ephyra::Arbitrary)]
enum Payload {
    Tcp(u16, u16),
    Udp(u16, u16),
    Echo { reply: bool, id: u16 },
}

impl Payload {
    fn protocol(self, v6: bool) -> Protocol {
        match self {
            Self::Tcp(..) => Protocol::Tcp,
            Self::Udp(..) => Protocol::Udp,
            Self::Echo { .. } if v6 => Protocol::IcmpV6,
            Self::Echo { .. } => Protocol::Icmp,
        }
    }

    fn append(self, raw: &mut Vec<u8>, v6: bool) {
        let start = raw.len();
        match self {
            Self::Tcp(src, dst) | Self::Udp(src, dst) => {
                raw.extend(src.to_be_bytes());
                raw.extend(dst.to_be_bytes());
                if matches!(self, Self::Tcp(..)) {
                    raw.resize(start + 24, 0);
                    raw[start + 12] = 5 << 4;
                } else {
                    raw.extend([0, 8, 0, 0]);
                }
            }
            Self::Echo { reply, id } => {
                let kind = match (v6, reply) {
                    (false, false) => 8,
                    (false, true) => 0,
                    (true, false) => 128,
                    (true, true) => 129,
                };
                raw.extend([kind, 0, 0, 0]);
                raw.extend(id.to_be_bytes());
                raw.extend([0, 1]);
            }
        }
    }
}

fn check_tuple(raw: &[u8], src: IpAddr, dst: IpAddr, data: Payload, fragment: Fragment) {
    let later = matches!(fragment, Fragment::Later(_));
    for incoming in [false, true] {
        let (local_addr, remote_addr) = if incoming { (dst, src) } else { (src, dst) };
        let (local_port, remote_port) = match data {
            _ if later => (0, 0),
            Payload::Echo { id, .. } => (0, id),
            Payload::Tcp(s, d) | Payload::Udp(s, d) => {
                if incoming {
                    (d, s)
                } else {
                    (s, d)
                }
            }
        };
        let expected = Packet {
            local_addr,
            remote_addr,
            local_port,
            remote_port,
            protocol: data.protocol(src.is_ipv6()),
            fragment: later,
        };
        assert_eq!(parse(raw, incoming), Some(expected));
    }
}

#[test]
fn ephyra_ipv4_options_and_fragments_preserve_endpoints() {
    let cases = (
        any::<u32>(),
        any::<u32>(),
        gens::int(0u8..=10),
        any::<Fragment>(),
        any::<Payload>(),
    );
    check(
        &Config::default().tests(1500),
        cases,
        |(src, dst, options, fragment, data)| {
            let mut raw = vec![0; 20 + usize::from(options) * 4];
            raw[0] = 0x45 + options;
            let flags = match fragment {
                Fragment::Whole => 0u16,
                Fragment::First => 0x2000,
                Fragment::Later(offset) => offset,
            };
            raw[6..8].copy_from_slice(&flags.to_be_bytes());
            raw[8] = 64;
            raw[9] = data.protocol(false).as_u8();
            raw[12..16].copy_from_slice(&src.to_be_bytes());
            raw[16..20].copy_from_slice(&dst.to_be_bytes());
            raw[20..].fill(1); // NOP options
            data.append(&mut raw, false);
            let len = raw.len() as u16;
            raw[2..4].copy_from_slice(&len.to_be_bytes());
            check_tuple(
                &raw,
                Ipv4Addr::from(src).into(),
                Ipv4Addr::from(dst).into(),
                data,
                fragment,
            );
        },
    )
    .assert_passed();
}

#[test]
fn ephyra_ipv6_extensions_and_fragments_preserve_endpoints() {
    let cases = (
        any::<[u8; 16]>(),
        any::<[u8; 16]>(),
        gens::bool(),
        gens::bool(),
        gens::option(gens::int(0u8..=8)),
        any::<Fragment>(),
        any::<Payload>(),
    );
    check(
        &Config::default().tests(1500),
        cases,
        |(src, dst, hop, routing, options, fragment, data)| {
            let mut raw = vec![0; 40];
            raw[0] = 0x60;
            raw[7] = 64;
            raw[8..24].copy_from_slice(&src);
            raw[24..40].copy_from_slice(&dst);
            let mut next = 6;
            // These headers precede the fragment header. The final next-header
            // field identifies the upper layer even on continuation fragments.
            for (kind, length) in [
                (0, hop.then_some(0)),
                (60, options),
                (43, routing.then_some(0)),
            ] {
                if let Some(length) = length {
                    raw[next] = kind;
                    next = raw.len();
                    raw.resize(next + 8 * (usize::from(length) + 1), 0);
                    raw[next + 1] = length;
                }
            }
            if !matches!(fragment, Fragment::Whole) {
                raw[next] = 44;
                next = raw.len();
                let flags = if let Fragment::Later(offset) = fragment {
                    offset << 3
                } else {
                    1
                };
                raw.extend([0, 0]);
                raw.extend(flags.to_be_bytes());
                raw.extend([0, 0, 0, 1]);
            }
            raw[next] = data.protocol(true).as_u8();
            data.append(&mut raw, true);
            let len = (raw.len() - 40) as u16;
            raw[4..6].copy_from_slice(&len.to_be_bytes());
            check_tuple(
                &raw,
                Ipv6Addr::from(src).into(),
                Ipv6Addr::from(dst).into(),
                data,
                fragment,
            );
        },
    )
    .assert_passed();
}
