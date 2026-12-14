//! A peer whose certificate is signed by the second CA in `ca_cert_pem` is
//! trusted, as Nebula trusts every CA in `pki.ca`.
use ed25519_dalek::{Signer, SigningKey};
use nebula_protocol::cert::der::Certificate;
use nebula_protocol::cert::pem;
use nebula_protocol::handshake::Cipher;
use nebula_protocol::session::{Session, SessionConfig};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn ca() -> Certificate {
    Certificate::decode(&pem::decode(&fixture("ca.crt"), pem::CERTIFICATE_V2_BANNER).unwrap())
        .unwrap()
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

/// Minimal two's-complement DER INTEGER content.
fn int(v: i64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut i = 0;
    while i < 7 && b[i] == 0 && b[i + 1] & 0x80 == 0 {
        i += 1;
    }
    b[i..].to_vec()
}

/// A self-signed CA (PEM) for a fresh key, with no constraints.
fn other_ca() -> Vec<u8> {
    let key = SigningKey::from_bytes(&[1; 32]);
    let public_key = key.verifying_key().to_bytes();
    let fixture_ca = ca();
    let fields = [
        tlv(0x80, b"other ca"),
        tlv(0x84, &[0xff]),
        tlv(0x85, &int(fixture_ca.details.not_before)),
        tlv(0x86, &int(fixture_ca.details.not_after)),
    ];
    let raw_details = tlv(0xA0, &fields.concat());
    let mut msg = raw_details.clone();
    msg.push(0);
    msg.extend_from_slice(&public_key);
    let mut body = raw_details;
    body.extend(tlv(0x82, &public_key));
    body.extend(tlv(0x83, &key.sign(&msg).to_bytes()));
    pem::encode(pem::CERTIFICATE_V2_BANNER, &tlv(0x30, &body)).into_bytes()
}

#[tokio::test]
async fn a_peer_signed_by_the_second_ca_in_the_bundle_is_trusted() {
    let mut bundle = other_ca();
    bundle.extend(fixture("ca.crt"));
    let b = Session::new(SessionConfig {
        ca_cert_pem: bundle,
        host_cert_pem: fixture("host-b.crt"),
        host_key_pem: fixture("host-b.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![],
    })
    .await
    .unwrap();
    let b_vpn = "10.100.0.2".parse().unwrap();
    let a = Session::new(SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![(b_vpn, b.local_addr().unwrap())],
    })
    .await
    .unwrap();
    a.connect(b_vpn)
        .await
        .expect("B trusts every CA in its bundle");
}
