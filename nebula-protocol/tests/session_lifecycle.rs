//! Generated UDP delivery schedules with both sessions using their public API.
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use ephyra::{Arbitrary, Config, any, check, classify, gens};
use nebula_protocol::error::Error;
use nebula_protocol::handshake::Cipher;
use nebula_protocol::header::{Header, message_type};
use nebula_protocol::session::{Session, SessionConfig};
use tokio::net::UdpSocket;
use tokio::time::{advance, pause, resume, timeout};

const A_VPN: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 100, 0, 1));
const B_VPN: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 100, 0, 2));
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Arbitrary)]
struct Loss {
    #[ephyra(gen = gens::int(0..=2))]
    requests: u8,
    #[ephyra(gen = gens::int(0..=2))]
    replies: u8,
}

#[derive(Clone, Debug, Arbitrary)]
struct Schedule {
    chacha: bool,
    exhaust_first_attempt: bool,
    #[ephyra(gen = gens::vec(any::<bool>()).len(1..=4))]
    keep_waiters: Vec<bool>,
    initial: Loss,
    #[ephyra(gen = gens::vec(any::<Loss>()).len(0..=2))]
    restarts: Vec<Loss>,
}

fn config(initiator: bool, cipher: Cipher, relay: SocketAddr) -> SessionConfig {
    let (host_cert, host_key, static_hosts) = if initiator {
        (
            include_bytes!("fixtures/host-a.crt").as_slice(),
            include_bytes!("fixtures/host-a.key").as_slice(),
            vec![(B_VPN, relay)],
        )
    } else {
        (
            include_bytes!("fixtures/host-b.crt").as_slice(),
            include_bytes!("fixtures/host-b.key").as_slice(),
            vec![],
        )
    };
    SessionConfig {
        ca_cert_pem: include_bytes!("fixtures/ca.crt").to_vec(),
        host_cert_pem: host_cert.to_vec(),
        host_key_pem: host_key.to_vec(),
        cipher,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts,
    }
}

struct Link {
    relay: UdpSocket,
    initiator: SocketAddr,
    responder: SocketAddr,
}

impl Link {
    async fn read_packet(&self, from: SocketAddr, kind: u8, remote_index_zero: bool) -> Vec<u8> {
        timeout(DELIVERY_TIMEOUT, async {
            let mut bytes = [0; 2048];
            loop {
                let (len, sender) = self.relay.recv_from(&mut bytes).await.unwrap();
                let header = Header::parse(&bytes[..len]).unwrap();
                if sender == from
                    && header.type_ == kind
                    && (kind != message_type::HANDSHAKE
                        || (header.remote_index == 0) == remote_index_zero)
                {
                    return bytes[..len].to_vec();
                }
            }
        })
        .await
        .expect("relay did not receive the expected packet")
    }

    async fn request(&self) -> Vec<u8> {
        self.read_packet(self.initiator, message_type::HANDSHAKE, true)
            .await
    }

    async fn reply(&self) -> Vec<u8> {
        self.read_packet(self.responder, message_type::HANDSHAKE, false)
            .await
    }

    async fn complete_handshake(&self, initial_request: &[u8], loss: Loss) {
        for _ in 0..loss.requests {
            // The request was received by the proxy but never sent onward.
            skip_to_next_retry().await;
            assert_eq!(
                self.request().await,
                initial_request,
                "retry must retain the pending Noise request"
            );
        }
        self.relay
            .send_to(initial_request, self.responder)
            .await
            .unwrap();
        let reply = self.reply().await;
        for _ in 0..loss.replies {
            // The responder processed the request but the reply was lost.
            skip_to_next_retry().await;
            let request = self.request().await;
            assert_eq!(request, initial_request);
            self.relay.send_to(&request, self.responder).await.unwrap();
            assert_eq!(
                self.reply().await,
                reply,
                "retry must return the original Noise reply"
            );
        }
        self.relay.send_to(&reply, self.initiator).await.unwrap();
    }

    async fn transfer(&self, a: &Session, b: &Session, generation: u8) {
        // Deliver the responder's first data packet immediately after the
        // handshake reply. The proxy sends both from the same UDP socket.
        b.send(A_VPN, &[generation, 0]).await.unwrap();
        let packet = self
            .read_packet(self.responder, message_type::MESSAGE, false)
            .await;
        self.relay.send_to(&packet, self.initiator).await.unwrap();
        let delivered = timeout(DELIVERY_TIMEOUT, a.recv()).await.unwrap().unwrap();
        assert_eq!(delivered, (B_VPN, vec![generation, 0]));

        a.send(B_VPN, &[generation, 1]).await.unwrap();
        let packet = self
            .read_packet(self.initiator, message_type::MESSAGE, false)
            .await;
        self.relay.send_to(&packet, self.responder).await.unwrap();
        let delivered = timeout(DELIVERY_TIMEOUT, b.recv()).await.unwrap().unwrap();
        assert_eq!(delivered, (A_VPN, vec![generation, 1]));
    }
}

async fn advance_timer(duration: Duration) {
    // Let Tokio deliver real UDP readiness at the current time. Pause
    // only around each explicit clock jump so the runtime can't skip ahead
    // while the kernel is waking the reactor for a datagram.
    pause();
    advance(duration).await;
    tokio::task::yield_now().await;
    resume();
}

async fn skip_to_next_retry() {
    advance_timer(Duration::from_millis(510)).await;
}

async fn start_attempt<F: Future>(mut future: Pin<&mut F>) {
    tokio::select! {
        biased;
        _ = &mut future => panic!("the proxy has yet to deliver a response"),
        () = std::future::ready(()) => {}
    }
}

async fn exercise(schedule: Schedule) {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cipher = if schedule.chacha {
        Cipher::ChaChaPoly
    } else {
        Cipher::AesGcm
    };
    let a = Session::new(config(true, cipher, relay_addr))
        .await
        .unwrap();
    let mut b = Session::new(config(false, cipher, relay_addr))
        .await
        .unwrap();
    let mut link = Link {
        relay,
        initiator: a.local_addr().unwrap(),
        responder: b.local_addr().unwrap(),
    };

    if schedule.exhaust_first_attempt {
        let mut initial = Box::pin(a.connect(B_VPN));
        start_attempt(initial.as_mut()).await;
        link.request().await;
        advance_timer(Duration::from_secs(6)).await;
        assert!(matches!(initial.await, Err(Error::Timeout("handshake"))));
        assert!(a.peer_info(B_VPN).await.is_none());
    }

    let mut attempts = Vec::new();
    for _ in &schedule.keep_waiters {
        let mut attempt = Box::pin(a.connect(B_VPN));
        start_attempt(attempt.as_mut()).await;
        attempts.push(attempt);
    }
    let mut request = link.request().await;
    attempts = attempts
        .into_iter()
        .zip(schedule.keep_waiters)
        .filter_map(|(attempt, keep)| keep.then_some(attempt))
        .collect();
    if attempts.is_empty() {
        let mut fresh = Box::pin(a.connect(B_VPN));
        start_attempt(fresh.as_mut()).await;
        let fresh_request = link.request().await;
        assert_ne!(fresh_request, request);
        request = fresh_request;
        attempts.push(fresh);
    }

    link.complete_handshake(&request, schedule.initial).await;
    for attempt in attempts {
        timeout(DELIVERY_TIMEOUT, attempt).await.unwrap().unwrap();
    }
    link.transfer(&a, &b, 0).await;

    for (generation, loss) in schedule.restarts.into_iter().enumerate() {
        drop(b);
        b = Session::new(config(false, cipher, relay_addr))
            .await
            .unwrap();
        link.responder = b.local_addr().unwrap();
        assert!(b.peer_info(A_VPN).await.is_none());
        // The live client must repair its established session without
        // another application-initiated connect.
        advance_timer(Duration::from_secs(16)).await;
        let next_request = link.request().await;
        assert_ne!(request, next_request);
        request = next_request;
        link.complete_handshake(&request, loss).await;
        link.transfer(&a, &b, generation as u8 + 1).await;
    }
}

#[test]
fn ephyra_generated_session_loss_cancellation_and_restart() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let config = Config::default()
        .name("session_lifecycle")
        .seed(1120)
        .tests(32);
    check(&config, any::<Schedule>(), |schedule| {
        classify(schedule.chacha, "ChaChaPoly");
        classify(schedule.exhaust_first_attempt, "initial timeout");
        classify(
            schedule.keep_waiters.iter().all(|keep| !keep),
            "all callers cancelled",
        );
        classify(!schedule.restarts.is_empty(), "peer restart");
        classify(schedule.initial.requests > 0, "initial request lost");
        classify(schedule.initial.replies > 0, "initial reply lost");
        runtime.block_on(exercise(schedule));
    })
    .assert_passed();
}

#[derive(Clone, Debug, Arbitrary)]
struct Delivery {
    chacha: bool,
    #[ephyra(gen = gens::int(1..=24))]
    packets: usize,
    /// Positions among the sent packets, in delivery order and wrapped at
    /// `packets`. Missing positions are lost and repeats are duplicates.
    #[ephyra(gen = gens::vec(gens::int(0..=23usize)).len(0..=48))]
    order: Vec<usize>,
}

async fn deliver(delivery: Delivery) {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cipher = if delivery.chacha {
        Cipher::ChaChaPoly
    } else {
        Cipher::AesGcm
    };
    let a = Session::new(config(true, cipher, relay_addr))
        .await
        .unwrap();
    let b = Session::new(config(false, cipher, relay_addr))
        .await
        .unwrap();
    let link = Link {
        relay,
        initiator: a.local_addr().unwrap(),
        responder: b.local_addr().unwrap(),
    };
    let mut connect = Box::pin(a.connect(B_VPN));
    start_attempt(connect.as_mut()).await;
    let request = link.request().await;
    link.complete_handshake(
        &request,
        Loss {
            requests: 0,
            replies: 0,
        },
    )
    .await;
    timeout(DELIVERY_TIMEOUT, connect).await.unwrap().unwrap();

    let mut sent = Vec::new();
    for index in 0..delivery.packets {
        a.send(B_VPN, &[index as u8]).await.unwrap();
        sent.push(
            link.read_packet(link.initiator, message_type::MESSAGE, false)
                .await,
        );
    }
    let mut expected = Vec::new();
    for position in &delivery.order {
        let index = position % delivery.packets;
        link.relay
            .send_to(&sent[index], link.responder)
            .await
            .unwrap();
        if !expected.contains(&index) {
            expected.push(index);
        }
    }
    // A final packet marks the end; everything before it has been handled.
    a.send(B_VPN, b"end").await.unwrap();
    let end = link
        .read_packet(link.initiator, message_type::MESSAGE, false)
        .await;
    link.relay.send_to(&end, link.responder).await.unwrap();

    let mut received = Vec::new();
    loop {
        let (from, payload) = timeout(DELIVERY_TIMEOUT, b.recv()).await.unwrap().unwrap();
        assert_eq!(from, A_VPN);
        if payload == b"end" {
            break;
        }
        received.push(usize::from(payload[0]));
    }
    assert_eq!(received, expected, "each surviving packet exactly once");
}

#[test]
fn ephyra_lost_duplicated_and_reordered_data_is_delivered_once() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let config = Config::default()
        .name("session_delivery")
        .seed(1120)
        .tests(64);
    check(&config, any::<Delivery>(), |delivery| {
        let wrapped = delivery.order.iter().map(|p| p % delivery.packets);
        let distinct: std::collections::HashSet<_> = wrapped.clone().collect();
        classify(distinct.len() < delivery.packets, "loss");
        classify(distinct.len() < delivery.order.len(), "duplicates");
        classify(
            wrapped.clone().zip(wrapped.skip(1)).any(|(x, y)| y < x),
            "reordered",
        );
        runtime.block_on(deliver(delivery));
    })
    .assert_passed();
}
