//! A pending initiator handshake must survive stray or forged packets
//! aimed at its index, so the genuine stage-2 reply can still complete it.
//! Matches nebula v1.11.0's handshake.Machine (#1656): a failed noise read
//! or a subtype mismatch drops the packet, not the handshake.
//!
//! The responder here is driven by hand over a raw UDP socket so the test
//! controls exactly what lands at the initiator's index, and in what order.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use nebula_protocol::cert::der::Certificate;
use nebula_protocol::cert::pem;
use nebula_protocol::handshake::{self, Cipher};
use nebula_protocol::header::{self, Header};
use nebula_protocol::session::{Session, SessionConfig};
use tokio::net::UdpSocket;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

const B_VPN: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2));

/// Stands in for host-b: answers handshakes using host-b's real cert and key
/// so the session's cert verification passes.
struct FakeResponder {
    socket: UdpSocket,
    key: [u8; 32],
    cert_bytes: Vec<u8>,
}

impl FakeResponder {
    async fn bind() -> Self {
        let key = pem::decode(&fixture("host-b.key"), pem::X25519_PRIVATE_KEY_BANNER)
            .unwrap()
            .try_into()
            .unwrap();
        let der = pem::decode(&fixture("host-b.crt"), pem::CERTIFICATE_V2_BANNER).unwrap();
        Self {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            key,
            cert_bytes: Certificate::decode(&der).unwrap().encode_for_handshake(),
        }
    }

    /// Waits for the initiator's stage-0 and returns its index, its source
    /// address, and the raw noise message.
    async fn recv_stage0(&self) -> (u32, SocketAddr, Vec<u8>) {
        let mut buf = vec![0u8; 65535];
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(5), self.socket.recv_from(&mut buf))
                .await
                .expect("stage 0 should arrive")
                .unwrap();
        let body = buf[header::LEN..n].to_vec();
        let (details, _, _) =
            handshake::respond(Cipher::AesGcm, &self.key, self.cert_bytes.clone(), 7, &body)
                .unwrap();
        (details.initiator_index, from, body)
    }

    async fn send_handshake(&self, to: SocketAddr, subtype: u8, initiator_index: u32, body: &[u8]) {
        let mut hdr = [0u8; header::LEN];
        Header {
            version: header::VERSION,
            type_: header::message_type::HANDSHAKE,
            subtype,
            remote_index: initiator_index,
            message_counter: 2,
        }
        .encode(&mut hdr);
        let mut packet = hdr.to_vec();
        packet.extend_from_slice(body);
        self.socket.send_to(&packet, to).await.unwrap();
    }

    /// A genuine stage-2 reply to `stage0`.
    fn stage2(&self, stage0: &[u8]) -> Vec<u8> {
        let (_, reply, _) = handshake::respond(
            Cipher::AesGcm,
            &self.key,
            self.cert_bytes.clone(),
            7,
            stage0,
        )
        .unwrap();
        reply
    }
}

async fn initiator(responder: &FakeResponder) -> Session {
    Session::new(SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![(B_VPN, responder.socket.local_addr().unwrap())],
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn junk_at_the_pending_index_does_not_kill_the_handshake() {
    let responder = FakeResponder::bind().await;
    let a = initiator(&responder).await;

    let drive = async {
        let (index, from, stage0) = responder.recv_stage0().await;
        // Long enough to parse as an ephemeral key plus ciphertext, so it
        // gets as far as the noise decrypt before failing.
        responder
            .send_handshake(
                from,
                header::handshake_subtype::IX_PSK0,
                index,
                &[0xAB; 128],
            )
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        responder
            .send_handshake(
                from,
                header::handshake_subtype::IX_PSK0,
                index,
                &responder.stage2(&stage0),
            )
            .await;
    };

    let (connected, ()) = tokio::join!(a.connect(B_VPN), drive);
    connected.expect("the genuine reply should still complete the handshake");
}

#[tokio::test]
async fn reply_with_the_wrong_subtype_is_ignored() {
    let responder = FakeResponder::bind().await;
    let a = initiator(&responder).await;

    let drive = async {
        let (index, from, stage0) = responder.recv_stage0().await;
        // A cryptographically valid reply, but under a subtype this
        // handshake wasn't started with: it must neither complete nor kill
        // the pending handshake.
        responder
            .send_handshake(from, 0x7f, index, &responder.stage2(&stage0))
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            a.peer_info(B_VPN).await.is_none(),
            "a wrong-subtype reply must not establish the tunnel"
        );
        responder
            .send_handshake(
                from,
                header::handshake_subtype::IX_PSK0,
                index,
                &responder.stage2(&stage0),
            )
            .await;
    };

    let (connected, ()) = tokio::join!(a.connect(B_VPN), drive);
    connected.expect("the right-subtype reply should complete the handshake");
}

async fn connects_despite_one_lost_handshake_packet(drop_reply: bool) {
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let config = |host: &str, static_hosts| SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture(&format!("{host}.crt")),
        host_key_pem: fixture(&format!("{host}.key")),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts,
    };
    let a_ip = "10.100.0.1".parse().unwrap();
    let b = Session::new(config("host-b", vec![])).await.unwrap();
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = Session::new(config(
        "host-a",
        vec![(B_VPN, silent.local_addr().unwrap()), (B_VPN, proxy_addr)],
    ))
    .await
    .unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let mut proxy_task = tokio::spawn(async move {
        let mut packet = [0; 2048];
        let mut dropped: Option<Vec<u8>> = None;
        loop {
            let (len, from) = proxy.recv_from(&mut packet).await.unwrap();
            let handshake =
                Header::parse(&packet[..len]).unwrap().type_ == header::message_type::HANDSHAKE;
            if handshake && (from == b_addr) == drop_reply {
                if let Some(original) = &dropped {
                    assert_eq!(&packet[..len], original.as_slice());
                } else {
                    dropped = Some(packet[..len].to_vec());
                    continue;
                }
            }
            let dest = if from == a_addr { b_addr } else { a_addr };
            proxy.send_to(&packet[..len], dest).await.unwrap();
        }
    });

    let exchange = tokio::time::timeout(Duration::from_secs(4), async {
        a.connect(B_VPN).await.unwrap();
        a.send(B_VPN, b"ping").await.unwrap();
        assert_eq!(b.recv().await.unwrap(), (a_ip, b"ping".to_vec()));
        b.send(a_ip, b"pong").await.unwrap();
        assert_eq!(a.recv().await.unwrap(), (B_VPN, b"pong".to_vec()));
    });
    tokio::select! {
        result = exchange => result.unwrap(),
        stopped = &mut proxy_task => panic!("proxy stopped: {stopped:?}"),
    }
    proxy_task.abort();
}

#[tokio::test]
async fn lost_request_and_unreachable_first_candidate_are_retried() {
    connects_despite_one_lost_handshake_packet(false).await;
}

#[tokio::test]
async fn lost_reply_is_retransmitted_with_the_original_keys() {
    connects_despite_one_lost_handshake_packet(true).await;
}
