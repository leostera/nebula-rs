//! Confirms the protobuf codegen wires up correctly and matches nebula's
//! own wire format for the handshake payload message.
use prost::Message;

#[test]
fn nebula_handshake_round_trips() {
    let msg = nebula_protocol::wire::NebulaHandshake {
        details: Some(nebula_protocol::wire::NebulaHandshakeDetails {
            cert: vec![1, 2, 3],
            initiator_index: 42,
            responder_index: 0,
            cookie: 0,
            time: 1_234_567_890,
            cert_version: 2,
        }),
        hmac: vec![],
    };
    let mut buf = Vec::new();
    msg.encode(&mut buf).unwrap();
    let decoded = nebula_protocol::wire::NebulaHandshake::decode(buf.as_slice()).unwrap();
    assert_eq!(decoded, msg);
}

#[test]
fn ephyra_lighthouse_wire_preserves_families_order_and_mapped_addresses() {
    use ephyra::{Config, check, gens};
    use nebula_protocol::{lighthouse, wire::NebulaMeta};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    let addresses = gens::vec((
        gens::int(0u8..=2),
        gens::int::<u64>(..),
        gens::int::<u64>(..),
        gens::int::<u16>(..),
    ));
    check(&Config::default().tests(512), addresses, |cases| {
        let candidates: Vec<_> = cases
            .into_iter()
            .map(|(family, hi, lo, port)| {
                let v4 = Ipv4Addr::from(lo as u32);
                let ip = match family {
                    0 => v4.into(),
                    1 => v4.to_ipv6_mapped().into(),
                    _ => Ipv6Addr::from((u128::from(hi) << 64) | u128::from(lo)).into(),
                };
                SocketAddr::new(ip, port)
            })
            .collect();
        let msg = lighthouse::host_update_notification([10, 100, 0, 1].into(), &candidates);
        let decoded = NebulaMeta::decode(msg.encode_to_vec().as_slice()).unwrap();
        // Nebula uses two repeated fields. Preserve order within each family,
        // then canonicalize mapped IPs when reading the IPv6 field.
        let mut expected = candidates;
        expected.sort_by_key(SocketAddr::is_ipv6);
        for addr in &mut expected {
            addr.set_ip(addr.ip().to_canonical());
        }
        lighthouse::candidate_addrs(&decoded) == expected
    })
    .assert_passed();
}
