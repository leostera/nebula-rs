//! Ties `cert`, `handshake`, `transport`, and `lighthouse` together
//! behind an async `Session` API. A test harness, a tun device, or
//! (eventually) a smoltcp stack can all drive `send`/`recv` without
//! knowing protocol internals.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use snow::HandshakeState;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time::{Instant, timeout};

use crate::cert::der::{Certificate, Curve, Network};
use crate::cert::verify::verify_host_cert;
use crate::error::Error;
use crate::handshake::{self, Cipher};
use crate::header::{self, Header};
use crate::lighthouse;
use crate::transport::Transport;
use crate::wire::NebulaMeta;
use crate::wire::nebula_meta::MessageType as LighthouseMessageType;

pub struct SessionConfig {
    pub ca_cert_pem: Vec<u8>,
    pub host_cert_pem: Vec<u8>,
    pub host_key_pem: Vec<u8>,
    pub cipher: Cipher,
    pub bind_addr: SocketAddr,
    /// VPN addresses of this session's lighthouses (real nebula's
    /// `lighthouse.hosts`) — their reachable UDP addresses must come from
    /// `static_hosts` below, exactly like any other peer, since lighthouse
    /// traffic is only ever sent over an authenticated, handshaked tunnel
    /// (see `register_with_lighthouses`).
    pub lighthouses: Vec<IpAddr>,
    pub static_hosts: Vec<(IpAddr, SocketAddr)>,
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_INTERVAL: Duration = Duration::from_secs(3);
const TEST_REQUEST: u8 = 0;
const TEST_REPLY: u8 = 1;

struct Pending {
    hs: HandshakeState,
    target: IpAddr,
    previous: Option<u32>,
    deadline: Instant,
    ready: Option<oneshot::Sender<()>>,
}

// Only the dialer probes idle tunnels. Keep the current tunnel usable
// while negotiating its replacement, even if all probes were lost.
struct Liveness {
    last_rx: Instant,
    retry_at: Instant,
    backoff: Duration,
}

impl Liveness {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            last_rx: now,
            retry_at: now + 4 * PROBE_INTERVAL,
            backoff: 2 * PROBE_INTERVAL,
        }
    }
}

enum PeerState {
    Handshaking(Pending),
    Established {
        transport: Transport,
        liveness: Option<Liveness>,
        remote: SocketAddr,
        vpn_addr: IpAddr,
        /// The peer's verified certificate, kept so the listener can build
        /// a firewall `PeerIdentity` for it (name/groups/networks).
        cert: Certificate,
        /// The *peer's* local index, stamped on the `remote_index` header
        /// field of every data packet we send them (nebula's
        /// `hostinfo.remoteIndexId`). Distinct from the key this session is
        /// stored under in `peers_by_index`, which is *our* local index.
        remote_index: u32,
    },
}

struct Inner {
    socket: Arc<UdpSocket>,
    ca_cert: Certificate,
    host_cert: Certificate,
    host_private_key: [u8; 32],
    cipher: Cipher,
    vpn_addr: IpAddr,
    lighthouses: Vec<IpAddr>,
    known_addrs: HashMap<IpAddr, SocketAddr>,
    peers_by_index: HashMap<u32, PeerState>,
    index_by_vpn_addr: HashMap<IpAddr, u32>,
    lighthouse_waiters: HashMap<IpAddr, oneshot::Sender<Vec<SocketAddr>>>,
    inbox_tx: mpsc::UnboundedSender<(IpAddr, Vec<u8>)>,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is before 1970")
        .as_secs() as i64
}

fn rand_index() -> u32 {
    // Not key material, but it is the only thing an off-path sender has to
    // guess to aim forged packets at a tunnel, so draw it from the OS RNG
    // like nebula's `generateIndex` (`rand.Read`) rather than the clock.
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("OS RNG is unavailable");
    u32::from_ne_bytes(b)
}

fn allocate_index(inner: &mut Inner) -> u32 {
    loop {
        let candidate = rand_index();
        if candidate != 0 && !inner.peers_by_index.contains_key(&candidate) {
            return candidate;
        }
    }
}

fn set_current(inner: &mut Inner, vpn_addr: IpAddr, index: u32) {
    if let Some(old) = inner.index_by_vpn_addr.insert(vpn_addr, index) {
        // A peer we dialed may later initiate a new tunnel itself.
        // Continue monitoring it across that change of direction.
        if let Some(PeerState::Established {
            liveness: Some(_), ..
        }) = inner.peers_by_index.remove(&old)
            && let Some(PeerState::Established { liveness, .. }) =
                inner.peers_by_index.get_mut(&index)
        {
            *liveness = Some(Liveness::new());
        }
    }
}

async fn handle_handshake(inner: &mut Inner, hdr: &Header, body: &[u8], from: SocketAddr) {
    // IX is the only handshake we speak. Anything else is a stray packet or
    // a protocol violation; drop it without touching a pending handshake so
    // the genuine reply can still land (handshake/machine.go's
    // ErrSubtypeMismatch, v1.11.0, #1656).
    if hdr.subtype != header::handshake_subtype::IX_PSK0 {
        return;
    }
    if hdr.remote_index == 0 {
        // Fresh stage-0 from an initiator (matches nebula's convention:
        // stage-0 is always sent with remote_index unset). Allocate our own
        // local index up front so it can be embedded as `responder_index` in
        // the stage-2 reply — the initiator stamps it on every data packet it
        // sends us, and we key this session by it below.
        let index = allocate_index(inner);
        let cert_bytes = inner.host_cert.encode_for_handshake();
        let Ok((their_details, reply, keys)) = handshake::respond(
            inner.cipher,
            &inner.host_private_key,
            cert_bytes,
            index,
            body,
        ) else {
            return;
        };
        let Ok(their_cert) =
            Certificate::recombine(&their_details.cert, &keys.remote_static, Curve::Curve25519)
        else {
            return;
        };
        if verify_host_cert(&their_cert, &inner.ca_cert, now_unix()).is_err() {
            return;
        }
        let Some(vpn_addr) = their_cert.details.networks.first().map(|n| n.addr) else {
            return;
        };

        let mut header_bytes = [0u8; header::LEN];
        Header {
            version: header::VERSION,
            type_: header::message_type::HANDSHAKE,
            subtype: header::handshake_subtype::IX_PSK0,
            remote_index: their_details.initiator_index,
            message_counter: 2,
        }
        .encode(&mut header_bytes);
        let mut packet = header_bytes.to_vec();
        packet.extend_from_slice(&reply);
        if inner.socket.send_to(&packet, from).await.is_err() {
            return;
        }

        inner.peers_by_index.insert(
            index,
            PeerState::Established {
                transport: Transport::new(inner.cipher, keys.send_key, keys.recv_key),
                liveness: None,
                remote: from,
                vpn_addr,
                cert: their_cert,
                // The initiator's index — where our outbound data packets go.
                remote_index: their_details.initiator_index,
            },
        );
        set_current(inner, vpn_addr, index);
    } else {
        // We are the initiator; hdr.remote_index is our own local index
        // for this in-progress handshake.
        let Some(PeerState::Handshaking(pending)) = inner.peers_by_index.get_mut(&hdr.remote_index)
        else {
            return;
        };
        if pending.deadline <= Instant::now() {
            inner.peers_by_index.remove(&hdr.remote_index);
            return;
        }
        let result = handshake::finish_initiator(&mut pending.hs, body);
        // A failed noise read leaves `hs` rolled back: the packet was junk or
        // forged, so keep waiting for the real reply. Past that point noise
        // has advanced and the handshake is spent either way.
        if matches!(result, Err(Error::Noise(_))) {
            return;
        }
        let previous = pending.previous;
        let target = pending.target;
        let ready = pending.ready.take();
        inner.peers_by_index.remove(&hdr.remote_index);
        let Ok((their_details, keys)) = result else {
            return;
        };
        let Ok(their_cert) =
            Certificate::recombine(&their_details.cert, &keys.remote_static, Curve::Curve25519)
        else {
            return;
        };
        if verify_host_cert(&their_cert, &inner.ca_cert, now_unix()).is_err() {
            return;
        }
        let Some(vpn_addr) = their_cert.details.networks.first().map(|n| n.addr) else {
            return;
        };
        if vpn_addr != target {
            return;
        }
        // Crossed handshakes can otherwise leave each side using the
        // tunnel the other just retired. Prefer the lower IP's initiation
        // only when a new incoming tunnel appeared during this attempt.
        let current = inner.index_by_vpn_addr.get(&target).copied();
        if current != previous
            && inner.vpn_addr > target
            && let Some(PeerState::Established { liveness, .. }) =
                current.and_then(|index| inner.peers_by_index.get_mut(&index))
        {
            *liveness = Some(Liveness::new());
            if let Some(tx) = ready {
                let _ = tx.send(());
            }
            return;
        }
        inner.peers_by_index.insert(
            hdr.remote_index,
            PeerState::Established {
                transport: Transport::new(inner.cipher, keys.send_key, keys.recv_key),
                liveness: Some(Liveness::new()),
                remote: from,
                vpn_addr,
                cert: their_cert,
                // The responder's index, learned from the stage-2 reply — where
                // our outbound data packets go.
                remote_index: their_details.responder_index,
            },
        );
        set_current(inner, vpn_addr, hdr.remote_index);
        if let Some(tx) = ready {
            let _ = tx.send(());
        }
    }
}

// Only authenticated traffic counts as proof of liveness. In particular,
// an unauthenticated RecvError must never tear down a working tunnel.
fn handle_encrypted(inner: &mut Inner, hdr: &Header, aad: &[u8], body: &[u8]) {
    let Some(PeerState::Established {
        transport,
        vpn_addr,
        liveness,
        ..
    }) = inner.peers_by_index.get_mut(&hdr.remote_index)
    else {
        return;
    };
    let mut out = vec![0u8; body.len()];
    let Ok(len) = transport.decrypt(hdr.message_counter, aad, body, &mut out) else {
        return;
    };
    if let Some(watch) = liveness {
        *watch = Liveness::new();
    }
    out.truncate(len);
    let vpn_addr = *vpn_addr;
    match hdr.type_ {
        header::message_type::MESSAGE => {
            let _ = inner.inbox_tx.send((vpn_addr, out));
        }
        header::message_type::LIGHTHOUSE => handle_lighthouse(inner, &out),
        header::message_type::TEST if hdr.subtype == TEST_REQUEST => {
            send_test(inner, vpn_addr, TEST_REPLY, &out);
        }
        _ => {}
    }
}

fn handle_lighthouse(inner: &mut Inner, body: &[u8]) {
    let Ok(meta) = NebulaMeta::decode(body) else {
        return;
    };
    if meta.r#type == LighthouseMessageType::HostQueryReply as i32
        || meta.r#type == LighthouseMessageType::HostUpdateNotification as i32
    {
        let addrs = lighthouse::candidate_addrs(&meta);
        if addrs.is_empty() {
            return;
        }
        if let Some(vpn_addr) = meta
            .details
            .as_ref()
            .and_then(|d| d.vpn_addr.as_ref())
            .map(lighthouse::addr_to_ip)
        {
            inner.known_addrs.insert(vpn_addr, addrs[0]);
            if let Some(tx) = inner.lighthouse_waiters.remove(&vpn_addr) {
                let _ = tx.send(addrs);
            }
        }
    }
}

fn begin_handshake(
    inner: &mut Inner,
    target: IpAddr,
    ready: Option<oneshot::Sender<()>>,
) -> Result<Vec<u8>, Error> {
    let index = allocate_index(inner);
    let cert_bytes = inner.host_cert.encode_for_handshake();
    let (hs, msg) = handshake::stage0(inner.cipher, &inner.host_private_key, cert_bytes, index)?;
    inner.peers_by_index.insert(
        index,
        PeerState::Handshaking(Pending {
            hs,
            target,
            previous: inner.index_by_vpn_addr.get(&target).copied(),
            ready,
            deadline: Instant::now() + HANDSHAKE_TIMEOUT,
        }),
    );

    let mut header_bytes = [0u8; header::LEN];
    Header {
        version: header::VERSION,
        type_: header::message_type::HANDSHAKE,
        subtype: header::handshake_subtype::IX_PSK0,
        remote_index: 0,
        message_counter: 1,
    }
    .encode(&mut header_bytes);
    let mut packet = header_bytes.to_vec();
    packet.extend_from_slice(&msg);
    Ok(packet)
}

fn encrypted_packet(
    inner: &mut Inner,
    vpn_addr: IpAddr,
    type_: u8,
    subtype: u8,
    payload: &[u8],
) -> Result<(Vec<u8>, SocketAddr), Error> {
    // Our own local index — how we find the session.
    let index = *inner
        .index_by_vpn_addr
        .get(&vpn_addr)
        .ok_or(Error::PeerUnreachable(vpn_addr))?;
    let Some(PeerState::Established {
        transport,
        remote,
        remote_index,
        ..
    }) = inner.peers_by_index.get_mut(&index)
    else {
        return Err(Error::PeerUnreachable(vpn_addr));
    };
    // Data packets carry the *peer's* index in the header so the peer
    // can look the tunnel up by its own local index (inside.go:359).
    let peer_index = *remote_index;
    // The header must be built *before* encryption: it's the AEAD
    // associated data (nebula authenticates the header alongside
    // the payload — see the module-level comment in `transport`),
    // so the counter it embeds has to already be chosen.
    let counter = transport.next_counter();
    let mut header_bytes = [0u8; header::LEN];
    Header {
        version: header::VERSION,
        type_,
        subtype,
        remote_index: peer_index,
        message_counter: counter,
    }
    .encode(&mut header_bytes);

    let mut ciphertext = vec![0u8; payload.len() + 32];
    let len = transport.encrypt(counter, &header_bytes, payload, &mut ciphertext)?;
    ciphertext.truncate(len);

    let mut packet = header_bytes.to_vec();
    packet.extend_from_slice(&ciphertext);
    Ok((packet, *remote))
}

// The receive loop must not block on a full socket while holding Inner.
// Probes and background handshakes are best effort and retried on ticks.
fn send_test(inner: &mut Inner, vpn_addr: IpAddr, subtype: u8, payload: &[u8]) {
    if let Ok((packet, remote)) = encrypted_packet(
        inner,
        vpn_addr,
        header::message_type::TEST,
        subtype,
        payload,
    ) {
        let _ = inner.socket.try_send_to(&packet, remote);
    }
}

fn maintain(inner: &mut Inner) {
    let now = Instant::now();
    let mut probes = Vec::new();
    let mut retries = Vec::new();
    inner.peers_by_index.retain(|_, peer| {
        match peer {
            PeerState::Handshaking(pending) => {
                return pending.deadline > now
                    && !pending
                        .ready
                        .as_ref()
                        .is_some_and(oneshot::Sender::is_closed);
            }
            PeerState::Established {
                vpn_addr,
                remote,
                liveness: Some(watch),
                ..
            } => {
                if now >= watch.retry_at {
                    retries.push((*vpn_addr, *remote));
                    watch.retry_at = now + watch.backoff;
                    watch.backoff = (watch.backoff * 2).min(Duration::from_secs(30));
                } else if now.duration_since(watch.last_rx) >= PROBE_INTERVAL {
                    probes.push(*vpn_addr);
                }
            }
            _ => {}
        }
        true
    });
    for addr in probes {
        send_test(inner, addr, TEST_REQUEST, &[]);
    }
    for (addr, remote) in retries {
        if let Ok(packet) = begin_handshake(inner, addr, None) {
            let _ = inner.socket.try_send_to(&packet, remote);
        }
    }
}

fn spawn_recv_loop(
    socket: Arc<UdpSocket>,
    inner: Arc<Mutex<Inner>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut ticks = tokio::time::interval(PROBE_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let (n, from) = tokio::select! {
                result = socket.recv_from(&mut buf) => match result {
                    Ok(packet) => packet,
                    Err(_) => continue,
                },
                _ = ticks.tick() => {
                    maintain(&mut *inner.lock().await);
                    continue;
                }
            };
            let Ok(hdr) = Header::parse(&buf[..n]) else {
                continue;
            };
            let header_bytes = buf[..header::LEN].to_vec();
            let body = buf[header::LEN..n].to_vec();
            let mut inner_guard = inner.lock().await;
            match hdr.type_ {
                t if t == header::message_type::HANDSHAKE => {
                    handle_handshake(&mut inner_guard, &hdr, &body, from).await;
                }
                header::message_type::MESSAGE
                | header::message_type::LIGHTHOUSE
                | header::message_type::TEST => {
                    handle_encrypted(&mut inner_guard, &hdr, &header_bytes, &body);
                }
                _ => {}
            }
        }
    })
}

impl Drop for Session {
    fn drop(&mut self) {
        // The receiver holds both the socket and Inner while waiting for
        // packets, including during fallible lighthouse registration.
        self.receiver.abort();
    }
}

pub struct Session {
    receiver: tokio::task::JoinHandle<()>,
    inner: Arc<Mutex<Inner>>,
    inbox_rx: Mutex<mpsc::UnboundedReceiver<(IpAddr, Vec<u8>)>>,
    local_addr: SocketAddr,
}

/// The verified certificate identity of an established peer, in the plain
/// shape nebula-listener converts into a `nebula_firewall::PeerIdentity`.
/// Uses the cert crate's own `Network` type so `ipnet` stays out of
/// nebula-protocol's dependency list — the listener does the conversion.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub name: String,
    pub groups: Vec<String>,
    pub networks: Vec<Network>,
    pub unsafe_networks: Vec<Network>,
}

impl Session {
    pub async fn new(config: SessionConfig) -> Result<Self, Error> {
        let socket = UdpSocket::bind(config.bind_addr).await?;
        Self::build(config, socket).await
    }

    /// Builds a `Session` around an already-bound `std::net::UdpSocket`.
    ///
    /// The socket's network namespace is fixed at the point its fd was
    /// created; this constructor registers that fd with the *Session's*
    /// tokio runtime via `from_std`, so the runtime never has to be in the
    /// socket's netns. `config.bind_addr` is unused on this path.
    pub async fn from_socket(
        config: SessionConfig,
        sock: std::net::UdpSocket,
    ) -> Result<Self, Error> {
        sock.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(sock)?;
        Self::build(config, socket).await
    }

    async fn build(config: SessionConfig, socket: UdpSocket) -> Result<Self, Error> {
        let ca_der =
            crate::cert::pem::decode(&config.ca_cert_pem, crate::cert::pem::CERTIFICATE_V2_BANNER)?;
        let ca_cert = Certificate::decode(&ca_der)?;
        let host_der = crate::cert::pem::decode(
            &config.host_cert_pem,
            crate::cert::pem::CERTIFICATE_V2_BANNER,
        )?;
        let host_cert = Certificate::decode(&host_der)?;
        let key_bytes = crate::cert::pem::decode(
            &config.host_key_pem,
            crate::cert::pem::X25519_PRIVATE_KEY_BANNER,
        )?;
        let host_private_key: [u8; 32] = key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::Pem("host private key is not 32 bytes".into()))?;
        let vpn_addr = host_cert
            .details
            .networks
            .first()
            .ok_or(Error::CertNoNetworks)?
            .addr;

        let socket = Arc::new(socket);
        let local_addr = socket.local_addr()?;
        let (inbox_tx, inbox_rx) = mpsc::unbounded_channel();

        let inner = Arc::new(Mutex::new(Inner {
            socket: socket.clone(),
            ca_cert,
            host_cert,
            host_private_key,
            cipher: config.cipher,
            vpn_addr,
            lighthouses: config.lighthouses.clone(),
            known_addrs: config.static_hosts.into_iter().collect(),
            peers_by_index: HashMap::new(),
            index_by_vpn_addr: HashMap::new(),
            lighthouse_waiters: HashMap::new(),
            inbox_tx,
        }));

        let session = Session {
            receiver: spawn_recv_loop(socket, inner.clone()),
            inner,
            inbox_rx: Mutex::new(inbox_rx),
            local_addr,
        };
        session.register_with_lighthouses().await?;
        Ok(session)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.local_addr)
    }

    /// Returns the verified certificate identity of the established peer
    /// reachable at `vpn_addr`, or `None` if no handshake has completed for
    /// it yet.
    pub async fn peer_info(&self, vpn_addr: IpAddr) -> Option<PeerInfo> {
        let inner = self.inner.lock().await;
        let index = *inner.index_by_vpn_addr.get(&vpn_addr)?;
        let PeerState::Established { cert, .. } = inner.peers_by_index.get(&index)? else {
            return None;
        };
        Some(PeerInfo {
            name: cert.details.name.clone(),
            groups: cert.details.groups.clone(),
            networks: cert.details.networks.clone(),
            unsafe_networks: cert.details.unsafe_networks.clone(),
        })
    }

    /// Handshakes with each configured lighthouse (their reachable UDP
    /// address must come from `static_hosts`, resolved via the ordinary
    /// `resolve` path) and sends this host's `HostUpdateNotification` as an
    /// encrypted `LIGHTHOUSE`-type packet over that tunnel — matching real
    /// nebula, which never accepts an unauthenticated lighthouse packet.
    async fn register_with_lighthouses(&self) -> Result<(), Error> {
        let (lighthouses, vpn_addr) = {
            let inner = self.inner.lock().await;
            (inner.lighthouses.clone(), inner.vpn_addr)
        };
        if lighthouses.is_empty() {
            return Ok(());
        }
        let meta = lighthouse::host_update_notification(vpn_addr, &[self.local_addr]);
        let payload = meta.encode_to_vec();
        for lh in lighthouses {
            self.connect(lh).await?;
            self.send_typed(lh, header::message_type::LIGHTHOUSE, &payload)
                .await?;
        }
        Ok(())
    }

    async fn resolve(&self, vpn_addr: IpAddr) -> Result<SocketAddr, Error> {
        {
            let inner = self.inner.lock().await;
            if let Some(addr) = inner.known_addrs.get(&vpn_addr) {
                return Ok(*addr);
            }
        }
        let (rx, lighthouses) = {
            let mut inner = self.inner.lock().await;
            let (tx, rx) = oneshot::channel();
            inner.lighthouse_waiters.insert(vpn_addr, tx);
            (rx, inner.lighthouses.clone())
        };
        let meta = lighthouse::host_query(vpn_addr);
        let payload = meta.encode_to_vec();
        for lh in lighthouses {
            // Lighthouses are already established by `register_with_lighthouses`
            // before a `Session` is ever handed out, so this send targets an
            // existing tunnel; a failure here just means that lighthouse won't
            // get a chance to answer, not that the whole resolve should abort.
            let _ = self
                .send_typed(lh, header::message_type::LIGHTHOUSE, &payload)
                .await;
        }
        let addrs = timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| Error::PeerUnreachable(vpn_addr))?
            .map_err(|_| Error::PeerUnreachable(vpn_addr))?;
        addrs
            .first()
            .copied()
            .ok_or(Error::PeerUnreachable(vpn_addr))
    }

    pub async fn connect(&self, vpn_addr: IpAddr) -> Result<(), Error> {
        let remote = self.resolve(vpn_addr).await?;
        let (tx, rx) = oneshot::channel();
        let (socket, packet) = {
            let mut inner = self.inner.lock().await;
            let packet = begin_handshake(&mut inner, vpn_addr, Some(tx))?;
            (inner.socket.clone(), packet)
        };
        socket.send_to(&packet, remote).await?;
        timeout(HANDSHAKE_TIMEOUT, rx)
            .await
            .map_err(|_| Error::Timeout("handshake"))?
            .map_err(|_| Error::HandshakeFailed("cancelled".into()))
    }

    pub async fn send(&self, vpn_addr: IpAddr, payload: &[u8]) -> Result<(), Error> {
        self.send_typed(vpn_addr, header::message_type::MESSAGE, payload)
            .await
    }

    /// Encrypts `payload` for the established peer at `vpn_addr` and sends
    /// it tagged with wire header type `type_`. `send` (data) and
    /// `register_with_lighthouses`/`resolve` (lighthouse control traffic)
    /// share this: real nebula uses one `ConnectionState` — and one
    /// monotonic counter — per peer regardless of packet type, so the
    /// `Message` and `LightHouse` types sent to the same peer must reuse
    /// the same `Transport`.
    async fn send_typed(&self, vpn_addr: IpAddr, type_: u8, payload: &[u8]) -> Result<(), Error> {
        let (packet, remote, socket) = {
            let mut inner = self.inner.lock().await;
            let (packet, remote) = encrypted_packet(&mut inner, vpn_addr, type_, 0, payload)?;
            (packet, remote, inner.socket.clone())
        };
        socket.send_to(&packet, remote).await?;
        Ok(())
    }

    pub async fn recv(&self) -> Result<(IpAddr, Vec<u8>), Error> {
        self.inbox_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(Error::Timeout("session closed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rand_index_draws_from_the_whole_u32_range() {
        // The index is the only thing an off-path sender has to guess to
        // aim packets at a tunnel, so it must not be derived from the
        // clock. Across 64 draws a uniform u32 sees both values of the top
        // bit with overwhelming probability; a time-derived one never does.
        let draws: Vec<u32> = (0..64).map(|_| rand_index()).collect();
        assert!(draws.iter().any(|i| i & 0x8000_0000 != 0));
        assert!(draws.iter().any(|i| i & 0x8000_0000 == 0));
    }
}
