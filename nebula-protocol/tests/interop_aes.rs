//! Docker AES interoperability and local Go release checks for both ciphers.
//! Run tests/interop/release.sh for the pinned suite with fresh certificates.
//!
//! cargo test --test interop_aes handshake_and_icmp -- --ignored
//! NEBULA_BIN=/path/to/nebula cargo test --test interop_aes restart -- --ignored
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::time::Duration;

use nebula_protocol::handshake::Cipher;
use nebula_protocol::session::{Session, SessionConfig};

#[path = "interop/icmp.rs"]
pub mod icmp;
use icmp::build_icmp_echo_request;

#[tokio::test]
#[ignore]
async fn handshake_and_icmp_echo_with_real_nebula() {
    let harness = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/interop/docker");
    let status = Command::new("bash")
        .arg("run.sh")
        .env("CIPHER", "aes")
        .current_dir(&harness)
        .status()
        .expect("failed to invoke run.sh");
    assert!(status.success(), "docker interop harness failed to start");

    let build = harness.join("build");
    let session = Session::new(SessionConfig {
        ca_cert_pem: std::fs::read(build.join("ca.crt")).unwrap(),
        host_cert_pem: std::fs::read(build.join("rust-peer.crt")).unwrap(),
        host_key_pem: std::fs::read(build.join("rust-peer.key")).unwrap(),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1))],
        // Both the lighthouse (10.100.0.1) and host2 (10.100.0.2) are pinned
        // directly rather than relying on lighthouse-learned addresses: the
        // Docker harness runs both real-nebula containers with
        // --network host on distinct ports (4242/4243, see
        // tests/interop/docker/build.sh) sharing the host's loopback
        // namespace with this Rust test process, and real nebula's
        // HostUpdateNotification advertises the addresses *it* was
        // configured to listen on, not necessarily the exact loopback port
        // this test needs — pinning both here removes that as a variable.
        static_hosts: vec![
            (
                IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1)),
                "127.0.0.1:4242".parse::<SocketAddr>().unwrap(),
            ),
            (
                IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2)),
                "127.0.0.1:4243".parse::<SocketAddr>().unwrap(),
            ),
        ],
    })
    .await
    .expect("session should start");

    let host2 = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2));
    session
        .connect(host2)
        .await
        .expect("handshake with real nebula host2 should complete");

    let rust_peer = Ipv4Addr::new(10, 100, 0, 3);
    let echo = build_icmp_echo_request(rust_peer, Ipv4Addr::new(10, 100, 0, 2), 1, 1);
    session
        .send(host2, &echo)
        .await
        .expect("send should succeed");

    let (from, reply) = tokio::time::timeout(Duration::from_secs(5), session.recv())
        .await
        .expect("should receive an ICMP echo reply within 5s")
        .expect("recv should succeed");
    assert_eq!(from, host2);
    assert!(
        reply.len() >= 21,
        "reply too short to be an IP+ICMP packet: {} bytes",
        reply.len()
    );
    assert_eq!(
        reply[20], 0,
        "expected ICMP type 0 (echo reply), got {}",
        reply[20]
    );

    Command::new("bash")
        .arg("cleanup.sh")
        .current_dir(&harness)
        .status()
        .ok();
}

// The disabled Go tun answers ICMP echo requests without Docker or privileges.
struct GoPeer {
    child: std::process::Child,
    config: std::path::PathBuf,
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}

fn fixture_dir() -> std::path::PathBuf {
    std::env::var_os("NEBULA_FIXTURES")
        .map(Into::into)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"))
}

fn session_config(host: &str, cipher: Cipher, addr: SocketAddr) -> SessionConfig {
    let dir = fixture_dir();
    SessionConfig {
        ca_cert_pem: std::fs::read(dir.join("ca.crt")).unwrap(),
        host_cert_pem: std::fs::read(dir.join(format!("{host}.crt"))).unwrap(),
        host_key_pem: std::fs::read(dir.join(format!("{host}.key"))).unwrap(),
        cipher,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![(IpAddr::from([10, 100, 0, 2]), addr)],
    }
}

impl GoPeer {
    async fn start(addr: SocketAddr, cipher: Cipher, lighthouse: bool) -> Self {
        let cipher = match cipher {
            Cipher::AesGcm => "aes",
            Cipher::ChaChaPoly => "chachapoly",
        };
        let config = std::env::temp_dir().join(format!(
            "nebula-restart-{}-{}.yml",
            std::process::id(),
            addr.port()
        ));
        let dir = fixture_dir();
        let fixtures = dir.display();
        use std::io::Write;
        writeln!(
            std::fs::File::create_new(&config).unwrap(),
            r#"
pki:
  ca: {fixtures}/ca.crt
  cert: {fixtures}/host-b.crt
  key: {fixtures}/host-b.key
listen:
  host: 127.0.0.1
  port: {}
tun:
  disabled: true
cipher: {cipher}
lighthouse:
  am_lighthouse: {lighthouse}
logging:
  level: error
firewall:
  inbound:
    - {{port: any, proto: icmp, host: any}}
  outbound:
    - {{port: any, proto: icmp, host: any}}"#,
            addr.port()
        )
        .unwrap();
        let mut peer = Self {
            child: Command::new(std::env::var_os("NEBULA_BIN").unwrap_or_else(|| "nebula".into()))
                .arg("-config")
                .arg(&config)
                .spawn()
                .unwrap(),
            config,
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                assert!(peer.child.try_wait().unwrap().is_none(), "Go Nebula exited");
                if let Err(e) = std::net::UdpSocket::bind(addr) {
                    assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("Go peer should bind");
        peer
    }
}

#[tokio::test]
#[ignore = "requires Go Nebula binary"]
async fn go_release_aes_restart() {
    recover_after_go_peer_restart(Cipher::AesGcm).await;
}

#[tokio::test]
#[ignore = "requires Go Nebula binary"]
async fn go_release_chachapoly_restart() {
    recover_after_go_peer_restart(Cipher::ChaChaPoly).await;
}

async fn recover_after_go_peer_restart(cipher: Cipher) {
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let peer = GoPeer::start(addr, cipher, false).await;
    let a = Ipv4Addr::new(10, 100, 0, 1);
    let b = Ipv4Addr::new(10, 100, 0, 2);
    let session = Session::new(session_config("host-a", cipher, addr))
        .await
        .unwrap();
    session.connect(b.into()).await.unwrap();
    let echo = async |seq| {
        let packet = build_icmp_echo_request(a, b, 42, seq);
        loop {
            session.send(b.into(), &packet).await.unwrap();
            if let Ok(Ok((from, reply))) =
                tokio::time::timeout(Duration::from_millis(250), session.recv()).await
            {
                assert_eq!(from, IpAddr::V4(b));
                assert_eq!(reply[20], 0);
                assert_eq!(&reply[24..], &packet[24..]);
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(3), echo(1))
        .await
        .expect("before restart");
    drop(peer);
    let _replacement = GoPeer::start(addr, cipher, false).await;
    tokio::time::timeout(Duration::from_secs(20), echo(2))
        .await
        .expect("after restart");
}

#[tokio::test]
#[ignore = "run tests/interop/release.sh for three fresh Go certificates"]
async fn go_release_lighthouse_discovery() {
    discover_through_go_lighthouse(false).await;
}

#[tokio::test]
#[ignore = "run tests/interop/release.sh for three fresh Go certificates"]
async fn go_release_lighthouse_reregistration() {
    discover_through_go_lighthouse(true).await;
}

async fn discover_through_go_lighthouse(restart: bool) {
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut peer = GoPeer::start(addr, Cipher::AesGcm, true).await;
    let client = |host| {
        let mut cfg = session_config(host, Cipher::AesGcm, addr);
        cfg.lighthouses.push(IpAddr::from([10, 100, 0, 2]));
        Session::new(cfg)
    };
    let c = client("host-c").await.unwrap();
    // A fresh client has no cached route. The replacement lighthouse can
    // learn host-c only if the existing client sends another registration.
    if restart {
        drop(peer);
        peer = GoPeer::start(addr, Cipher::AesGcm, true).await;
    }
    let a = client("host-a").await.unwrap();
    let dst = IpAddr::from([10, 100, 0, 3]);
    tokio::time::timeout(Duration::from_secs(if restart { 40 } else { 8 }), async {
        loop {
            match a.connect(dst).await {
                Ok(()) => break,
                Err(nebula_protocol::Error::PeerUnreachable(_)) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => panic!("discovery handshake failed: {e}"),
            }
        }
    })
    .await
    .expect("lighthouse should learn the registered client");
    drop(peer);
    a.send(dst, b"through discovery").await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(3), c.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        received,
        (IpAddr::from([10, 100, 0, 1]), b"through discovery".to_vec())
    );
}
