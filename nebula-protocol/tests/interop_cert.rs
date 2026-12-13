//! Differential v2 certificate signing, decoding and verification against
//! the `cert` package of Nebula v1.12.0.
//!
//! Go builds a self-signed CA from generated constraints. Each case starts
//! from a host request that CA accepts and applies up to two faults, each
//! aimed at one signing rule. Both sides sign the result: Ed25519 is
//! deterministic, so both must refuse the same requests and produce
//! identical bytes for the rest. The Rust certificate, sometimes truncated
//! or with a bit flipped, is then decoded and verified at a generated time
//! by both.
use std::net::IpAddr;
use std::process::Command;

use ephyra::{Arbitrary, Config, Gen, GenExt, any, check, classify, gens};
use nebula_protocol::Error;
use nebula_protocol::cert::der::{Certificate, Details, Network};
use nebula_protocol::cert::pem;
use nebula_protocol::cert::sign::CaKey;
use nebula_protocol::cert::verify::verify_host_cert;
use serde_json::{Value, json};

#[path = "../../tests/support/go_oracle.rs"]
mod go_oracle;
use go_oracle::GoOracle;

const CA_NOT_BEFORE: i64 = 1_000_000;
const CA_NOT_AFTER: i64 = 2_000_000;
const CA_V4: &str = "10.100.0.0/16";
const CA_V6: &str = "fd00::/48";
const CA_UNSAFE_V4: &str = "192.168.0.0/16";
const CA_UNSAFE_V6: &str = "fd99::/32";
const CA_GROUPS: [&str; 2] = ["ops", "dev"];

/// Inside the CA's networks, whichever it restricts.
const NETWORKS: [&str; 4] = ["10.100.0.5/16", "10.100.0.9/24", "fd00::5/64", "fd00::9/48"];
const UNSAFE_NETWORKS: [&str; 3] = ["192.168.1.0/24", "192.168.0.0/16", "fd99::/64"];

fn net(s: &str) -> Network {
    let (addr, bits) = s.split_once('/').unwrap();
    Network {
        addr: addr.parse().unwrap(),
        prefix_len: bits.parse().unwrap(),
    }
}

/// Go's `Prefix.Contains(addr) && outer.Bits() <= inner.Bits()`.
fn within(outer: &str, inner: &Network) -> bool {
    let outer = net(outer);
    let (o, i, width) = match (outer.addr, inner.addr) {
        (IpAddr::V4(o), IpAddr::V4(i)) => (u128::from(u32::from(o)), u128::from(u32::from(i)), 32),
        (IpAddr::V6(o), IpAddr::V6(i)) => (u128::from(o), u128::from(i), 128),
        _ => return false,
    };
    let host_bits = width - u32::from(outer.prefix_len);
    outer.prefix_len <= inner.prefix_len && o.checked_shr(host_bits) == i.checked_shr(host_bits)
}

/// The CA's constraints, each usually absent so that most requests sign.
#[derive(Clone, Copy, Debug, Arbitrary)]
struct Authority {
    #[ephyra(gen = gens::int(0..=3u8))]
    seed: u8,
    #[ephyra(gen = gens::bool_with(0.3))]
    v4: bool,
    #[ephyra(gen = gens::bool_with(0.3))]
    v6: bool,
    #[ephyra(gen = gens::bool_with(0.3))]
    unsafe_v4: bool,
    #[ephyra(gen = gens::bool_with(0.3))]
    unsafe_v6: bool,
    #[ephyra(gen = gens::bool_with(0.3))]
    groups: bool,
}

impl Authority {
    fn networks(&self) -> Vec<&'static str> {
        [(self.v4, CA_V4), (self.v6, CA_V6)]
            .into_iter()
            .filter_map(|(on, n)| on.then_some(n))
            .collect()
    }

    fn unsafe_networks(&self) -> Vec<&'static str> {
        [
            (self.unsafe_v4, CA_UNSAFE_V4),
            (self.unsafe_v6, CA_UNSAFE_V6),
        ]
        .into_iter()
        .filter_map(|(on, n)| on.then_some(n))
        .collect()
    }

    fn permits(restrictions: &[&str], n: &Network) -> bool {
        restrictions.is_empty() || restrictions.iter().any(|r| within(r, n))
    }

    fn spec(&self) -> Value {
        let nets = |list: Vec<&str>| network_json(&list.into_iter().map(net).collect::<Vec<_>>());
        json!({
            "Name": "ca",
            "Networks": nets(self.networks()),
            "UnsafeNetworks": nets(self.unsafe_networks()),
            "Groups": if self.groups { CA_GROUPS.to_vec() } else { vec![] },
            "IsCA": true,
            "NotBefore": CA_NOT_BEFORE,
            "NotAfter": CA_NOT_AFTER,
        })
    }

    /// Narrows a request to what this CA allows, keeping at least one
    /// network and giving each unsafe network an address of its family.
    fn accepted(&self, mut d: Details) -> Details {
        let networks = self.networks();
        d.networks.retain(|n| Self::permits(&networks, n));
        if d.networks.is_empty() {
            d.networks.push(net(if self.v4 || !self.v6 {
                NETWORKS[0]
            } else {
                NETWORKS[2]
            }));
        }
        let unsafe_networks = self.unsafe_networks();
        let (v4, v6) = (
            d.networks.iter().any(|n| n.addr.is_ipv4()),
            d.networks.iter().any(|n| n.addr.is_ipv6()),
        );
        d.unsafe_networks.retain(|n| {
            Self::permits(&unsafe_networks, n) && if n.addr.is_ipv4() { v4 } else { v6 }
        });
        if self.groups {
            d.groups.retain(|g| CA_GROUPS.contains(&g.as_str()));
        }
        d
    }
}

/// One way to break a request, each aimed at a rule in Go's `SignWith`,
/// `checkCAConstraints` or `validate`. Some only break under a restricting CA.
#[derive(Clone, Copy, Debug, Arbitrary)]
enum Fault {
    EmptyName,
    LongName,
    EmptyGroup,
    ForeignGroup,
    NoNetworks,
    DuplicateNetwork,
    WiderNetwork,
    OutsideNetwork(bool),
    ZeroAddress(bool),
    FourInSix,
    OverlongPrefix(bool),
    UnsafeOutside,
    UnsafeWithoutFamily,
    OverlongUnsafePrefix,
    DuplicateUnsafe,
    IsCa,
    StartsBeforeCa,
    EndsAfterCa,
    EmptyPublicKey,
}

impl Fault {
    fn apply(self, d: &mut Details, public_key: &mut Vec<u8>) {
        let family = |v6: bool, v4: &str, v6s: &str| net(if v6 { v6s } else { v4 });
        match self {
            Fault::EmptyName => d.name.clear(),
            Fault::LongName => d.name = "x".repeat(254),
            Fault::EmptyGroup => d.groups.push(String::new()),
            Fault::ForeignGroup => d.groups.push("web".into()),
            Fault::NoNetworks => d.networks.clear(),
            Fault::DuplicateNetwork => {
                if let Some(n) = d.networks.first().cloned() {
                    d.networks.push(n);
                }
            }
            Fault::WiderNetwork => d.networks.push(net("10.100.0.5/8")),
            Fault::OutsideNetwork(v6) => {
                d.networks.push(family(v6, "10.200.0.1/16", "fd01::1/64"));
            }
            Fault::ZeroAddress(v6) => d.networks.push(family(v6, "0.0.0.0/16", "::/64")),
            Fault::FourInSix => d.networks.push(net("::ffff:10.100.0.5/112")),
            Fault::OverlongPrefix(v6) => {
                d.networks.push(family(v6, "10.100.0.5/33", "fd00::5/129"));
            }
            Fault::UnsafeOutside => d.unsafe_networks.push(net("172.16.0.0/24")),
            Fault::UnsafeWithoutFamily => {
                let v6 = d.networks.iter().all(|n| n.addr.is_ipv4());
                d.unsafe_networks
                    .push(family(v6, "192.168.7.0/24", "fd99::7:0/112"));
            }
            Fault::OverlongUnsafePrefix => d.unsafe_networks.push(net("192.168.1.0/33")),
            Fault::DuplicateUnsafe => {
                d.unsafe_networks.push(net("192.168.1.0/24"));
                d.unsafe_networks.push(net("192.168.1.0/24"));
            }
            Fault::IsCa => d.is_ca = true,
            Fault::StartsBeforeCa => d.not_before = CA_NOT_BEFORE - 1,
            Fault::EndsAfterCa => d.not_after = CA_NOT_AFTER + 1,
            Fault::EmptyPublicKey => public_key.clear(),
        }
    }
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum Damage {
    Truncate(#[ephyra(gen = gens::int(0..=400usize))] usize),
    Flip(
        #[ephyra(gen = gens::int(0..=400usize))] usize,
        #[ephyra(gen = gens::int(0..=7u8))] u8,
    ),
}

fn subset(items: &'static [&'static str]) -> impl Gen<Value = Vec<&'static str>> {
    gens::vec(gens::bool())
        .len(items.len()..=items.len())
        .map(move |picks| {
            items
                .iter()
                .zip(picks)
                .filter_map(|(item, on)| on.then_some(*item))
                .collect()
        })
}

#[derive(Clone, Debug, Arbitrary)]
struct Case {
    authority: Authority,
    #[ephyra(gen = gens::pick_from(vec!["host".to_string(), "x".repeat(253), "nœud".to_string()]))]
    name: String,
    #[ephyra(gen = subset(&NETWORKS))]
    networks: Vec<&'static str>,
    #[ephyra(gen = subset(&UNSAFE_NETWORKS))]
    unsafe_networks: Vec<&'static str>,
    #[ephyra(gen = subset(&CA_GROUPS))]
    groups: Vec<&'static str>,
    #[ephyra(gen = gens::pick_from(vec![CA_NOT_BEFORE, CA_NOT_BEFORE + 1, 1_500_000]))]
    not_before: i64,
    #[ephyra(gen = gens::pick_from(vec![1_500_001, CA_NOT_AFTER - 1, CA_NOT_AFTER]))]
    not_after: i64,
    public_key: u8,
    #[ephyra(gen = gens::frequency(vec![
        (2, gens::constant(vec![]).boxed()),
        (2, gens::vec(any::<Fault>()).len(1..=1).boxed()),
        (1, gens::vec(any::<Fault>()).len(2..=2).boxed()),
    ]))]
    faults: Vec<Fault>,
    #[ephyra(gen = gens::pick_from(vec![
        CA_NOT_BEFORE - 1, CA_NOT_BEFORE, 1_250_000, 1_500_000, 1_500_001,
        CA_NOT_AFTER - 1, CA_NOT_AFTER, CA_NOT_AFTER + 1,
    ]))]
    now: i64,
    #[ephyra(gen = gens::frequency(vec![
        (1, gens::constant(None).boxed()),
        (1, any::<Damage>().map(Some).boxed()),
    ]))]
    damage: Option<Damage>,
}

impl Case {
    fn request(&self) -> (Details, Vec<u8>) {
        let mut details = self.authority.accepted(Details {
            name: self.name.clone(),
            networks: self.networks.iter().map(|n| net(n)).collect(),
            unsafe_networks: self.unsafe_networks.iter().map(|n| net(n)).collect(),
            groups: self.groups.iter().map(|g| g.to_string()).collect(),
            is_ca: false,
            not_before: self.not_before,
            not_after: self.not_after,
            issuer: vec![],
        });
        let mut public_key = vec![self.public_key; 32];
        for fault in &self.faults {
            fault.apply(&mut details, &mut public_key);
        }
        (details, public_key)
    }
}

fn network_json(networks: &[Network]) -> Vec<Value> {
    networks
        .iter()
        .map(|n| json!({"Addr": n.addr.to_string(), "Bits": n.prefix_len}))
        .collect()
}

fn prefix_strings(networks: &[Network]) -> Vec<String> {
    networks
        .iter()
        .map(|n| match n.addr {
            // netip prints an IPv4-mapped address in its IPv6 form.
            IpAddr::V6(a) if a.to_ipv4_mapped().is_some() => {
                format!("::ffff:{}/{}", a.to_ipv4_mapped().unwrap(), n.prefix_len)
            }
            addr => format!("{addr}/{}", n.prefix_len),
        })
        .collect()
}

/// What Go's `Certificate` accessors report for a decoded certificate.
fn decoded_json(cert: &Certificate) -> Value {
    let d = &cert.details;
    json!({
        "name": d.name,
        "networks": prefix_strings(&d.networks),
        "unsafe_networks": prefix_strings(&d.unsafe_networks),
        "groups": d.groups,
        "is_ca": d.is_ca,
        "not_before": d.not_before,
        "not_after": d.not_after,
        "issuer": hex::encode(&d.issuer),
        "public_key": hex::encode(&cert.public_key),
        "signature": hex::encode(&cert.signature),
    })
}

fn damage(mut bytes: Vec<u8>, damage: Option<Damage>) -> Vec<u8> {
    match damage {
        None => {}
        Some(Damage::Truncate(at)) => bytes.truncate(at % bytes.len()),
        Some(Damage::Flip(at, bit)) => {
            let at = at % bytes.len();
            bytes[at] ^= 1 << bit;
        }
    }
    bytes
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

#[test]
#[ignore = "requires the upstream Go oracle built by release.sh"]
fn go_release_ephyra_matches_certificate_signing_and_verification() {
    let executable = std::env::var_os("NEBULA_CERT_ORACLE").expect("use tests/interop/release.sh");
    let mut oracle =
        GoOracle::start(Command::new(executable).arg("-test.run=^TestRustCertOracle$"));
    let config = Config::default()
        .name("go_release_cert")
        .seed(1120)
        .tests(4096);
    let report = check(&config, any::<Case>(), |case| {
        let authority = oracle.query(json!({
            "Op": "ca",
            "Seed": hex::encode([case.authority.seed; 32]),
            "Spec": case.authority.spec(),
        }));
        let ca_der = hex::decode(text(&authority["cert"])).unwrap();
        let ca_key = hex::decode(text(&authority["key"])).unwrap();
        let ca = Certificate::decode(&ca_der).expect("Rust decodes a Go CA");
        let key = CaKey::from_pem(pem::encode(pem::ED25519_PRIVATE_KEY_BANNER, &ca_key).as_bytes())
            .expect("Rust reads a Go CA key");

        let (details, public_key) = case.request();
        let spec = json!({
            "Name": details.name,
            "Networks": network_json(&details.networks),
            "UnsafeNetworks": network_json(&details.unsafe_networks),
            "Groups": details.groups,
            "IsCA": details.is_ca,
            "NotBefore": details.not_before,
            "NotAfter": details.not_after,
        });
        let signed = key.sign(&ca, details, &public_key);
        let check_bytes = signed
            .as_ref()
            .ok()
            .map(|cert| damage(cert.encode(), case.damage));
        let go = oracle.query(json!({
            "Op": "sign",
            "CA": hex::encode(&ca_der),
            "Key": hex::encode(&ca_key),
            "PublicKey": hex::encode(&public_key),
            "Check": check_bytes.as_ref().map(hex::encode).unwrap_or_default(),
            "Now": case.now,
            "Spec": spec,
        }));

        classify(case.faults.is_empty(), "no fault");
        classify(signed.is_ok(), "signed");
        assert!(
            !case.faults.is_empty() || signed.is_ok(),
            "a request without faults signs: {:?}",
            signed.as_ref().err()
        );
        match (&signed, text(&go["cert"])) {
            (Ok(cert), go_cert) if !go_cert.is_empty() => {
                assert_eq!(
                    hex::encode(cert.encode()),
                    go_cert,
                    "identical certificates"
                );
            }
            (Err(_), "") => {}
            (rust, _) => panic!(
                "Rust signed: {:?}, Go error: {:?}",
                rust.as_ref().map(|_| ()),
                go["sign_error"]
            ),
        }

        let Some(bytes) = check_bytes else { return };
        classify(case.damage.is_some(), "damaged");
        let decoded = Certificate::decode(&bytes);
        classify(decoded.is_ok(), "decoded");
        match (&decoded, &go["decoded"]) {
            (Ok(cert), Value::Object(_)) => assert_eq!(decoded_json(cert), go["decoded"]),
            (Err(_), Value::Null) => return,
            // Go keeps names and groups as raw bytes; Rust refuses invalid
            // UTF-8 rather than conflate distinct names. Go's JSON shows the
            // bytes it accepted as U+FFFD.
            (Err(Error::Der(message)), Value::Object(_)) if message.contains("utf-8") => {
                classify(true, "invalid UTF-8");
                assert!(
                    go["decoded"].to_string().contains('\u{fffd}'),
                    "Go decoded valid UTF-8: {}",
                    go["decoded"]
                );
                return;
            }
            (rust, _) => panic!(
                "Rust decoded: {:?}, Go: {:?}",
                rust.as_ref().map(decoded_json),
                go["decode_error"]
            ),
        }
        let verified = verify_host_cert(decoded.as_ref().unwrap(), &ca, case.now);
        classify(verified.is_ok(), "verified");
        assert_eq!(
            verified.is_ok(),
            go["verify_error"].is_null(),
            "Rust verify: {verified:?}, Go: {:?}",
            go["verify_error"]
        );
    });
    oracle.finish();
    println!("{report}");
    report.assert_passed();
}
