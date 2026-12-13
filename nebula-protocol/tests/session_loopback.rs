//! Two directly connected Rust sessions on loopback.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use nebula_protocol::handshake::Cipher;
use nebula_protocol::session::{Session, SessionConfig};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

const A_VPN: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1));
const B_VPN: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2));

async fn pair(cipher: Cipher) -> (Session, Session) {
    let ca = fixture("ca.crt");

    let a_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let b_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let a = Session::new(SessionConfig {
        ca_cert_pem: ca.clone(),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher,
        bind_addr: a_addr,
        lighthouses: vec![],
        static_hosts: vec![],
    })
    .await
    .unwrap();
    let a_local = a.local_addr().unwrap();

    let b = Session::new(SessionConfig {
        ca_cert_pem: ca,
        host_cert_pem: fixture("host-b.crt"),
        host_key_pem: fixture("host-b.key"),
        cipher,
        bind_addr: b_addr,
        lighthouses: vec![],
        static_hosts: vec![(A_VPN, a_local)],
    })
    .await
    .unwrap();

    (a, b)
}

#[tokio::test]
async fn two_sessions_handshake_and_exchange_bytes_over_loopback() {
    let (a, b) = pair(Cipher::AesGcm).await;
    b.connect(A_VPN).await.expect("handshake should complete");
    b.send(A_VPN, b"hello from b").await.unwrap();

    let (from, bytes) = tokio::time::timeout(Duration::from_secs(5), a.recv())
        .await
        .expect("a should receive within 5s")
        .unwrap();
    assert_eq!(from, B_VPN);
    assert_eq!(bytes, b"hello from b");

    // And the reverse direction, over the now-established tunnel.
    a.send(B_VPN, b"hello from a").await.unwrap();
    let (from, bytes) = tokio::time::timeout(Duration::from_secs(5), b.recv())
        .await
        .expect("b should receive within 5s")
        .unwrap();
    assert_eq!(from, A_VPN);
    assert_eq!(bytes, b"hello from a");
}

#[test]
fn ephyra_cancelling_connect_waiters_keeps_the_tunnel_usable() {
    use ephyra::{Config, check, gens};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let schedules = (gens::int(0u8..=1), gens::vec(gens::int(0u8..=1)).len(2..=8));
    check(&Config::default().tests(24), schedules, |(cipher, keep)| {
        let cipher = if cipher == 0 {
            Cipher::AesGcm
        } else {
            Cipher::ChaChaPoly
        };
        runtime.block_on(async {
            let (a, b) = pair(cipher).await;
            let mut waiters = Vec::new();
            // Poll each connect once without yielding the single-threaded reactor.
            // All callers join before the responder can process the first request.
            for _ in &keep {
                let mut waiter = Box::pin(b.connect(A_VPN));
                tokio::select! {
                    biased;
                    result = &mut waiter => panic!("unexpected immediate result {result:?}"),
                    () = std::future::ready(()) => waiters.push(waiter),
                }
            }
            let mut survivors: Vec<_> = waiters
                .into_iter()
                .zip(keep)
                .filter_map(|(waiter, keep)| (keep == 1).then_some(waiter))
                .collect();
            if survivors.is_empty() {
                // All callers cancelled. A new attempt must still succeed.
                survivors.push(Box::pin(b.connect(A_VPN)));
            }
            for waiter in survivors {
                waiter.await.unwrap();
            }
            b.send(A_VPN, b"ok").await.unwrap();
            let (from, payload) = tokio::time::timeout(Duration::from_secs(2), a.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, B_VPN);
            assert_eq!(payload, b"ok");
        });
    })
    .assert_passed();
}
