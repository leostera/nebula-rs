//! Confirms the protobuf codegen wires up correctly and matches nebula's
//! own wire format for the handshake payload message.
use nebula_protocol::{
    header::Header,
    wire::{NebulaHandshake, NebulaHandshakeDetails},
};
use prost::Message;

#[test]
fn nebula_handshake_round_trips() {
    let msg = NebulaHandshake {
        details: Some(NebulaHandshakeDetails {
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
    let decoded = NebulaHandshake::decode(buf.as_slice()).unwrap();
    assert_eq!(decoded, msg);
}

#[test]
#[ignore = "run tests/interop/release.sh to generate upstream vectors"]
fn go_release_wire_encoders() {
    let vectors = std::fs::read_to_string(std::env::var_os("NEBULA_VECTORS").unwrap()).unwrap();
    let lines = vectors.lines();
    assert_eq!(lines.clone().count(), 4096);
    for (i, line) in (0u32..).zip(lines) {
        let x = i.wrapping_mul(2654435761);
        let y = (u64::from(x) << 32) | u64::from(!x);
        let h = Header {
            version: 1,
            type_: (i % 7) as u8,
            subtype: i as u8,
            remote_index: x,
            message_counter: y,
        };
        let p = NebulaHandshake {
            details: Some(NebulaHandshakeDetails {
                cert: vec![i as u8; (i % 260) as usize],
                initiator_index: x,
                responder_index: i % 3,
                time: y,
                cert_version: 2,
                cookie: 0,
            }),
            hmac: vec![],
        };
        let bytes = hex::decode(line).unwrap();
        let mut buf = [0; 16];
        h.encode(&mut buf);
        assert_eq!(buf, bytes[..16]);
        assert_eq!(p.encode_to_vec(), bytes[16..]);
        assert_eq!(Header::parse(&bytes).unwrap(), h);
        assert_eq!(NebulaHandshake::decode(&bytes[16..]).unwrap(), p);
    }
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

#[path = "../../tests/support/go_oracle.rs"]
mod go_oracle;

#[test]
#[ignore = "run tests/interop/release.sh to build the pinned Go encoder"]
fn go_release_ephyra_generated_wire_fields() {
    use ephyra::{Config, GenExt, any, check, gens};
    use serde_json::json;
    use std::process::Command;

    let mut oracle =
        go_oracle::GoOracle::start(&mut Command::new(std::env::var_os("NEBULA_WIRE").unwrap()));
    // Mix arbitrary integers with values on either side of protobuf varint
    // boundaries. Exercise length prefixes independently of payload contents.
    let index = || {
        gens::one_of(vec![
            any::<u32>(),
            gens::pick_from(vec![0, 1, 127, 128, 16383, 16384, u32::MAX]).boxed(),
        ])
    };
    let cases = (
        (gens::int(0u8..=6), any::<u8>(), index(), any::<u64>()),
        (index(), index(), any::<u64>()),
        (
            gens::pick_from(vec![0usize, 1, 32, 126, 127, 128, 129, 255, 256, 1024]),
            any::<[u8; 16]>(),
        ),
    );
    let report = check(
        &Config::default().tests(1024),
        cases,
        |((kind, subtype, remote, counter), (initiator, responder, time), (len, pattern))| {
            let header = Header {
                version: 1,
                type_: kind,
                subtype,
                remote_index: remote,
                message_counter: counter,
            };
            let cert: Vec<_> = pattern.into_iter().cycle().take(len).collect();
            let expected_cert = hex::encode(&cert);
            let payload = NebulaHandshake {
                details: Some(NebulaHandshakeDetails {
                    cert,
                    initiator_index: initiator,
                    responder_index: responder,
                    time,
                    cert_version: 2,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let mut buf = [0; 16];
            header.encode(&mut buf);
            let mut bytes = buf.to_vec();
            payload.encode(&mut bytes).unwrap();
            let result = oracle.query(json!(hex::encode(&bytes)));
            assert_eq!(result["header"], json!([1, kind, subtype, remote, counter]));
            assert_eq!(
                result["details"],
                json!([expected_cert, initiator, responder, time, 2])
            );
            let go = hex::decode(result["encoded"].as_str().unwrap()).unwrap();
            assert_eq!(go, bytes);
            assert_eq!(Header::parse(&go).unwrap(), header);
            assert_eq!(NebulaHandshake::decode(&go[16..]).unwrap(), payload);
        },
    );
    oracle.finish();
    report.assert_passed();
}

#[test]
#[ignore = "run tests/interop/release.sh to build the pinned Go lighthouse oracle"]
fn go_release_ephyra_lighthouse_messages() {
    use ephyra::{Config, GenExt, check, classify, gens};
    use nebula_protocol::{
        lighthouse,
        wire::{NebulaMeta, nebula_meta::MessageType},
    };
    use serde_json::{Value, json};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::process::Command;

    let executable = std::env::var_os("NEBULA_META_ORACLE").unwrap();
    let mut oracle =
        go_oracle::GoOracle::start(Command::new(executable).arg("-test.run=^TestRustMetaOracle$"));
    // 0: IPv4, 1: IPv4-mapped IPv6, 2: IPv6.
    let ip = || {
        (
            gens::int(0u8..=2),
            gens::int::<u64>(..),
            gens::int::<u64>(..),
        )
            .map(|(family, hi, lo)| {
                let v4 = Ipv4Addr::from(lo as u32);
                match family {
                    0 => IpAddr::V4(v4),
                    1 => IpAddr::V6(v4.to_ipv6_mapped()),
                    _ => IpAddr::V6(Ipv6Addr::from((u128::from(hi) << 64) | u128::from(lo))),
                }
            })
    };
    let cases = (
        gens::bool(),
        ip(),
        gens::vec((ip(), gens::int::<u16>(..))).len(0..=12),
    );
    let parse = |value: &Value| -> Vec<SocketAddr> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().parse().unwrap())
            .collect()
    };
    let report = check(
        &Config::default()
            .name("go_release_lighthouse_messages")
            .seed(1120)
            .tests(1024),
        cases,
        |(query, vpn, addrs)| {
            let candidates: Vec<_> = addrs
                .into_iter()
                .map(|(ip, port)| SocketAddr::new(ip, port))
                .collect();
            classify(query, "HostQuery");
            classify(vpn.is_ipv6(), "IPv6 VPN address");
            classify(
                candidates.iter().any(|a| a.is_ipv4()) && candidates.iter().any(|a| a.is_ipv6()),
                "mixed families",
            );
            // Go reads both repeated fields in order, v4 first, and unmaps 4-in-6.
            let mut expected = candidates.clone();
            expected.sort_by_key(SocketAddr::is_ipv6);
            for addr in &mut expected {
                addr.set_ip(addr.ip().to_canonical());
            }

            // Rust encodes, Go decodes and re-encodes.
            let (message, kind) = if query {
                (lighthouse::host_query(vpn), MessageType::HostQuery)
            } else {
                (
                    lighthouse::host_update_notification(vpn, &candidates),
                    MessageType::HostUpdateNotification,
                )
            };
            let bytes = message.encode_to_vec();
            let go = oracle.query(json!({"Meta": hex::encode(&bytes)}));
            assert_eq!(go.get("Error"), None, "{go}");
            assert_eq!(go["Type"], json!(kind as i32));
            assert_eq!(go["Vpn"], json!(vpn.to_canonical().to_string()));
            assert_eq!(go["Version"], json!(2));
            let decoded = parse(&go["Addrs"]);
            assert_eq!(decoded, if query { vec![] } else { expected.clone() });
            assert_eq!(go["Encoded"], json!(hex::encode(&bytes)), "byte-identical");

            // Go encodes a lighthouse reply the way its cache does, Rust decodes.
            let listed: Vec<_> = candidates.iter().map(ToString::to_string).collect();
            let go = oracle.query(json!({"Reply": listed, "Vpn": vpn.to_string()}));
            let reply = hex::decode(go["Encoded"].as_str().unwrap()).unwrap();
            let reply = NebulaMeta::decode(reply.as_slice()).unwrap();
            assert_eq!(reply.r#type, MessageType::HostQueryReply as i32);
            let details = reply.details.as_ref().unwrap();
            assert_eq!(
                lighthouse::addr_to_ip(details.vpn_addr.as_ref().unwrap()),
                vpn.to_canonical()
            );
            assert_eq!(lighthouse::candidate_addrs(&reply), expected);
        },
    );
    oracle.finish();
    println!("{report}");
    report.assert_passed();
}
