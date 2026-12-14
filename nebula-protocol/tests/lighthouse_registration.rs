//! What a session bound to 0.0.0.0 tells its lighthouse about where it can
//! be reached.
//!
//! The test plays the lighthouse with the crate's own handshake and
//! transport, then decodes the registration. Go builds the same message from
//! its interface addresses (`localAddrs` in lighthouse.go), never from the
//! wildcard bind address, so other nodes only ever get addresses they can
//! send to.
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use nebula_protocol::cert::der::Certificate;
use nebula_protocol::cert::pem;
use nebula_protocol::handshake::{self, Cipher};
use nebula_protocol::header::{self, Header, message_type};
use nebula_protocol::lighthouse;
use nebula_protocol::session::{Session, SessionConfig};
use nebula_protocol::transport::Transport;
use nebula_protocol::wire::NebulaMeta;
use prost::Message;
use tokio::net::UdpSocket;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// Answers one stage-0 as host-b and returns the decrypted first
/// LIGHTHOUSE message.
async fn fake_lighthouse(sock: UdpSocket, cipher: Cipher) -> NebulaMeta {
    let cert = Certificate::decode(
        &pem::decode(&fixture("host-b.crt"), pem::CERTIFICATE_V2_BANNER).unwrap(),
    )
    .unwrap();
    let key: [u8; 32] = pem::decode(&fixture("host-b.key"), pem::X25519_PRIVATE_KEY_BANNER)
        .unwrap()
        .try_into()
        .unwrap();
    let mut buf = vec![0u8; 65535];
    let (n, from) = sock.recv_from(&mut buf).await.unwrap();
    let hdr = Header::parse(&buf[..n]).unwrap();
    assert_eq!(hdr.type_, message_type::HANDSHAKE);
    let (details, reply, keys) = handshake::respond(
        cipher,
        &key,
        cert.encode_for_handshake(),
        77,
        &buf[header::LEN..n],
    )
    .unwrap();
    let mut out = [0u8; header::LEN];
    Header {
        version: 1,
        type_: message_type::HANDSHAKE,
        subtype: 0,
        remote_index: details.initiator_index,
        message_counter: 2,
    }
    .encode(&mut out);
    let mut packet = out.to_vec();
    packet.extend_from_slice(&reply);
    sock.send_to(&packet, from).await.unwrap();
    let mut transport = Transport::new(cipher, keys.send_key, keys.recv_key);
    loop {
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        let hdr = Header::parse(&buf[..n]).unwrap();
        if hdr.type_ != message_type::LIGHTHOUSE {
            continue;
        }
        let mut plain = vec![0u8; n];
        let len = transport
            .decrypt(
                hdr.message_counter,
                &buf[..header::LEN],
                &buf[header::LEN..n],
                &mut plain,
            )
            .unwrap();
        return NebulaMeta::decode(&plain[..len]).unwrap();
    }
}

async fn advertised_addrs(bind: &str) -> Vec<SocketAddr> {
    let cipher = Cipher::AesGcm;
    let lh_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let lh_addr = lh_sock.local_addr().unwrap();
    let lh_vpn: IpAddr = "10.100.0.2".parse().unwrap();
    let lh = tokio::spawn(fake_lighthouse(lh_sock, cipher));
    let session = tokio::spawn(Session::new(SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher,
        bind_addr: bind.parse().unwrap(),
        lighthouses: vec![lh_vpn],
        static_hosts: vec![(lh_vpn, lh_addr)],
    }));
    let meta = tokio::time::timeout(Duration::from_secs(5), lh)
        .await
        .unwrap()
        .unwrap();
    let _session = session.await;
    lighthouse::candidate_addrs(&meta)
}

#[tokio::test]
async fn a_wildcard_bound_session_registers_reachable_addresses() {
    // A host with only loopback has nothing to advertise, so an empty list
    // is allowed here; what must never appear is the wildcard itself.
    let advertised = advertised_addrs("0.0.0.0:0").await;
    for a in &advertised {
        assert!(
            !a.ip().is_unspecified() && a.port() != 0,
            "bound to 0.0.0.0:0, the session registers {a} with its lighthouse (all: {advertised:?})"
        );
    }
}
