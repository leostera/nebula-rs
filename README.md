# nebula-crates

Three Rust libraries for building clients for [Nebula](https://github.com/slackhq/nebula), an encrypted overlay network. You can exchange data with a peer from a Tokio application, evaluate firewall rules independently, or combine both to route Linux network traffic through a tunnel.

This Cargo workspace has no default executable or `nebula.yml` loader. Applications configure the libraries through Rust types. The [example node](nebula-listener/examples/node.rs) shows how to run a client using environment variables.

## Which crate do I need?

| I want to… | Start with | What it does |
| --- | --- | --- |
| Exchange encrypted payloads without creating a network interface | [`nebula-protocol`](nebula-protocol/src/session.rs) | `Session` handles certificates, peer discovery, handshakes, and encrypted UDP transport. Your application calls `connect`, `send`, and `recv`. |
| Decide whether a packet should pass | [`nebula-firewall`](nebula-firewall/README.md) | Build rules with `RuleSetBuilder` and pass a `Packet`, direction, and `PeerIdentity` to `Firewall::evaluate`. It tracks connections and returns a reason for rejected packets. It needs no sockets or protocol dependency. |
| Give Linux applications access to the overlay | [`nebula-listener`](nebula-listener/src/listener.rs) | `Listener::run` moves IP packets between a Linux TUN interface and a `Session`, applying the firewall in both directions. |

For example, when a local application sends a packet to a peer's VPN address, Linux routes it to the TUN interface. The listener checks outbound policy and hands allowed traffic to the session for encryption. The receiving session decrypts the packet, and the remote listener checks inbound policy before writing it to its TUN interface. **Using `Session` directly leaves policy enforcement to your application.**

## Try it locally

Use stable Rust with edition 2024 support. Building `nebula-protocol` or `nebula-listener` also requires `protoc` on your PATH (`protobuf-compiler` on Debian and Ubuntu). Use Linux for the full workspace.

Run these commands from the repository root. None requires root, Docker, or an existing Nebula network.

1. **Check firewall decisions without networking.** The [firewall tests](nebula-firewall/tests/firewall_drop.rs) show how an inbound rule admits a packet, connection tracking allows the reply, and a mismatched peer address causes a drop.

   ```sh
   cargo test --locked -p nebula-firewall --test firewall_drop
   ```

2. **Exchange messages over local UDP.** The [session example](nebula-protocol/tests/session_loopback.rs) creates two peers with test certificates. Only one knows the other's UDP address. After a handshake, both send and receive messages over the same tunnel.

   ```sh
   cargo test --locked -p nebula-protocol --test session_loopback two_sessions_handshake_and_exchange_bytes_over_loopback
   ```

3. **Forward IP packets on Linux.** The [forwarding tests](nebula-listener/tests/loopback_forward.rs) connect two listeners over local UDP and use Unix sockets in place of kernel TUN devices.

   ```sh
   cargo test --locked -p nebula-listener --test loopback_forward
   ```

## Use the libraries in a Rust project

For a checkout next to your application, add the crates you use to your application's `Cargo.toml`. Adjust the paths relative to that manifest.

```toml
[dependencies]
nebula-protocol = { path = "../nebula-crates/nebula-protocol" }
nebula-firewall = { path = "../nebula-crates/nebula-firewall" }
nebula-listener = { path = "../nebula-crates/nebula-listener" }
```

To connect a session, supply a trusted CA bundle, host certificate, and host private key as PEM bytes in `SessionConfig`. Use `Session::new` to bind a UDP socket or `Session::from_socket` to supply one you already bound.

Nebula uses two kinds of addresses. A **VPN address** identifies a peer inside the overlay. A **UDP endpoint** is the IP address and port your machine can reach on the underlying network.

- For a known peer, add its VPN address and UDP endpoint to `static_hosts`, then call `connect` with the VPN address.
- For discovery, add the lighthouse's VPN address to `lighthouses` and its mapping to `static_hosts`. A lighthouse helps clients find other peers. This workspace implements the client side.

## Run the Linux example node

The [node example](nebula-listener/examples/node.rs) creates a real TUN interface and **allows all inbound and outbound traffic**. Use an isolated test network. Replace its `allow_any` rules before using it on a network that needs access controls. The keys in the repository are public test fixtures. Use your own credentials.

Build as your regular user. Run the binary with access to `/dev/net/tun` and permission to configure the interface (typically `CAP_NET_ADMIN` in the target network namespace).

```sh
cargo build --locked -p nebula-listener --example node
```

In this example the local certificate assigns `10.100.0.3/16`, and the lighthouse at `10.100.0.1` is reachable over UDP at `192.0.2.10:4242`. Replace the paths and addresses with your test network's values.

```sh
NEBULA_CA=/path/to/ca.crt \
NEBULA_CERT=/path/to/host.crt \
NEBULA_KEY=/path/to/host.key \
NEBULA_TUN_NAME=nebula0 \
NEBULA_TUN_ADDR=10.100.0.3/16 \
NEBULA_BIND=0.0.0.0:4242 \
NEBULA_LIGHTHOUSES=10.100.0.1 \
NEBULA_STATIC_HOSTS=10.100.0.1=192.0.2.10:4242 \
NEBULA_CIPHER=aes \
./target/debug/examples/node
```

Match the network's cipher (`aes` by default or `chachapoly`). Both host mappings and lighthouse addresses accept comma-separated lists. For a direct connection, omit `NEBULA_LIGHTHOUSES` and map the peer in `NEBULA_STATIC_HOSTS`. Once the node reports that the interface is up, try pinging a peer's VPN address from the same namespace if the peer allows ICMP.

## Compatibility and testing

The supported client path uses v2 certificates, Curve25519, and the Noise IX handshake. [CI](.github/workflows/nebula.yml) runs the workspace tests and compares selected behavior against Go Nebula **v1.12.0**.

```sh
cargo test --locked --workspace
```

The separate [interoperability suite](nebula-protocol/tests/interop/release.sh) exercises tunnels with Go peers, lighthouse discovery, and comparisons of wire formats, certificates, replay protection, packet parsing, and firewall decisions. It uses IPv4 loopback with the Go TUN disabled. For a real kernel forwarding test, see the opt-in [network namespace test](nebula-listener/tests/netns_ping.rs), which requires root and Docker.

Run the interoperability suite on Linux amd64 with Bash, Go 1.26 or newer, curl, tar, sha256sum, and network access to download the pinned release, source, and Go dependencies.

```sh
nebula-protocol/tests/interop/release.sh
```
