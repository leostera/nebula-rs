//! CA-side signing for Curve25519 CAs, mirroring `TBSCertificate.SignWith`
//! (cert/sign.go) and `certificateV2.validate` (cert/cert_v2.go) in
//! slackhq/nebula v1.10.3: the CA's constraints and the v2 validity rules
//! are enforced here, so a signed cert is one Go peers accept.

use ed25519_dalek::{Signer, SigningKey};

use std::net::IpAddr;

use crate::cert::der::{Certificate, Curve, Details, Network, encode_details};
use crate::cert::pem;
use crate::error::Error;

/// Go's `MaxNameLength` (cert_v2.go): longer names don't parse.
pub const MAX_NAME_LEN: usize = 253;

/// A nebula CA's Ed25519 signing key.
pub struct CaKey(SigningKey);

impl CaKey {
    /// Parses a `NEBULA ED25519 PRIVATE KEY` PEM as `nebula-cert ca` writes
    /// it: Go's 64-byte `ed25519.PrivateKey`, seed || public key.
    pub fn from_pem(input: &[u8]) -> Result<CaKey, Error> {
        let raw = pem::decode(input, pem::ED25519_PRIVATE_KEY_BANNER)?;
        let raw: [u8; 64] = raw
            .as_slice()
            .try_into()
            .map_err(|_| Error::Der(format!("ca key: want 64 bytes, got {}", raw.len())))?;
        let seed: [u8; 32] = raw[..32].try_into().expect("32 bytes");
        let key = SigningKey::from_bytes(&seed);
        if key.verifying_key().as_bytes() != &raw[32..] {
            return Err(Error::Der(
                "ca key: public half does not match the seed".into(),
            ));
        }
        Ok(CaKey(key))
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Signs `details` as a host cert for `public_key` under `ca`, the CA
    /// cert this key belongs to. As in Go, the issuer is set here (whatever
    /// `details.issuer` held), the CA's constraints are enforced, and the
    /// networks are put in canonical order, since Go re-sorts them before
    /// checking the signature.
    pub fn sign(
        &self,
        ca: &Certificate,
        mut details: Details,
        public_key: &[u8],
    ) -> Result<Certificate, Error> {
        let fail = |m: String| Err(Error::CertSign(m));
        if !ca.details.is_ca {
            return fail("signing certificate is not a CA".into());
        }
        if ca.curve != Curve::Curve25519 {
            return fail("only Curve25519 CAs are supported".into());
        }
        if ca.public_key.as_slice() != self.public_key().as_slice() {
            return fail("CA key does not match the signing certificate".into());
        }
        if details.is_ca {
            return fail("can not sign a CA certificate with another".into());
        }
        check_ca_constraints(ca, &details)?;
        validate(&mut details, public_key)?;
        details.issuer = hex::decode(ca.fingerprint()).expect("fingerprint is hex");

        let mut cert = Certificate {
            raw_details: encode_details(&details),
            details,
            curve: Curve::Curve25519,
            public_key: public_key.to_vec(),
            signature: vec![],
        };
        cert.signature = self.0.sign(&cert.signing_bytes()).to_bytes().to_vec();
        Ok(cert)
    }
}

/// Address bits for the network's family.
fn family_bits(n: &Network) -> u8 {
    if n.addr.is_ipv4() { 32 } else { 128 }
}

/// Go's `signingNetwork.Contains(cert.Addr()) && signing.Bits() <= cert.Bits()`.
fn contains(outer: &Network, inner: &Network) -> bool {
    let (o, i) = match (outer.addr, inner.addr) {
        (IpAddr::V4(o), IpAddr::V4(i)) => (u128::from(u32::from(o)), u128::from(u32::from(i))),
        (IpAddr::V6(o), IpAddr::V6(i)) => (u128::from(o), u128::from(i)),
        _ => return false,
    };
    if outer.prefix_len > inner.prefix_len || outer.prefix_len > family_bits(outer) {
        return false;
    }
    let shift = u32::from(family_bits(outer) - outer.prefix_len);
    shift >= 128 || o >> shift == i >> shift
}

fn show(n: &Network) -> String {
    format!("{}/{}", n.addr, n.prefix_len)
}

/// `checkCAConstraints` (cert/ca_pool.go).
fn check_ca_constraints(ca: &Certificate, d: &Details) -> Result<(), Error> {
    let fail = |m: String| Err(Error::CertSign(m));
    if d.not_after > ca.details.not_after {
        return fail("certificate expires after signing certificate".into());
    }
    if d.not_before < ca.details.not_before {
        return fail("certificate is valid before the signing certificate".into());
    }
    if !ca.details.groups.is_empty()
        && let Some(g) = d.groups.iter().find(|g| !ca.details.groups.contains(g))
    {
        return fail(format!(
            "certificate contained a group not present on the signing ca: {g}"
        ));
    }
    for (ca_nets, nets, what) in [
        (&ca.details.networks, &d.networks, "network assignment"),
        (
            &ca.details.unsafe_networks,
            &d.unsafe_networks,
            "unsafe network",
        ),
    ] {
        if ca_nets.is_empty() {
            continue;
        }
        if let Some(n) = nets
            .iter()
            .find(|n| !ca_nets.iter().any(|c| contains(c, n)))
        {
            return fail(format!(
                "certificate contained a {what} outside the limitations of the signing ca: {}",
                show(n)
            ));
        }
    }
    Ok(())
}

/// Sorts `nets` the way Go's `comparePrefix` does (IPv4 before IPv6, then
/// address, then prefix length) and rejects duplicates.
fn canonicalize(nets: &mut [Network]) -> Result<(), Error> {
    nets.sort_by_key(|n| (n.addr, n.prefix_len));
    match nets.windows(2).find(|w| w[0] == w[1]) {
        Some(w) => Err(Error::CertSign(format!(
            "duplicate network detected: {}",
            show(&w[1])
        ))),
        None => Ok(()),
    }
}

/// `certificateV2.validate` for a host cert, plus the name bounds Go's
/// decoder enforces and the 32-byte X25519 key.
fn validate(d: &mut Details, public_key: &[u8]) -> Result<(), Error> {
    let fail = |m: String| Err(Error::CertSign(m));
    if d.name.is_empty() || d.name.len() > MAX_NAME_LEN {
        return fail(format!(
            "name must be 1-{MAX_NAME_LEN} bytes, got {}",
            d.name.len()
        ));
    }
    if public_key.len() != 32 {
        return fail(format!(
            "public key must be 32 bytes (X25519), got {}",
            public_key.len()
        ));
    }
    if d.networks.is_empty() {
        return fail("non-CA certificate must contain at least 1 network".into());
    }
    for n in &d.networks {
        if n.prefix_len > family_bits(n) {
            return fail(format!("invalid network: {}", show(n)));
        }
        if n.addr.is_unspecified() {
            return fail(format!(
                "non-CA certificates must not use the zero address as a network: {}",
                show(n)
            ));
        }
        if let IpAddr::V6(a) = n.addr
            && a.to_ipv4_mapped().is_some()
        {
            return fail(format!("4in6 networks are not allowed: {}", show(n)));
        }
    }
    canonicalize(&mut d.networks)?;
    let has_v4 = d.networks.iter().any(|n| n.addr.is_ipv4());
    let has_v6 = d.networks.iter().any(|n| n.addr.is_ipv6());
    for n in &d.unsafe_networks {
        if n.prefix_len > family_bits(n) {
            return fail(format!("invalid unsafe network: {}", show(n)));
        }
        if n.addr.is_ipv6() && !has_v6 {
            return fail(format!(
                "IPv6 unsafe networks require an IPv6 address assignment: {}",
                show(n)
            ));
        }
        if n.addr.is_ipv4() && !has_v4 {
            return fail(format!(
                "IPv4 unsafe networks require an IPv4 address assignment: {}",
                show(n)
            ));
        }
    }
    canonicalize(&mut d.unsafe_networks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::verify::verify_host_cert;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn load(name: &str) -> Certificate {
        let der = pem::decode(&fixture(name), pem::CERTIFICATE_V2_BANNER).unwrap();
        Certificate::decode(&der).unwrap()
    }

    /// The fixture CA: 10.100.0.0/16, no groups, no unsafe networks.
    fn ca() -> Certificate {
        load("ca.crt")
    }

    fn key() -> CaKey {
        CaKey::from_pem(&fixture("ca.key")).unwrap()
    }

    fn net(s: &str) -> Network {
        let (a, l) = s.split_once('/').unwrap();
        Network {
            addr: a.parse().unwrap(),
            prefix_len: l.parse().unwrap(),
        }
    }

    /// Valid host details inside the fixture CA.
    fn details() -> Details {
        let ca = ca();
        Details {
            name: "signed".into(),
            networks: vec![net("10.100.0.50/16")],
            unsafe_networks: vec![],
            groups: vec![],
            is_ca: false,
            not_before: ca.details.not_before + 1,
            not_after: ca.details.not_after - 1,
            issuer: vec![],
        }
    }

    fn rejected(ca: &Certificate, d: Details, pk: &[u8], want: &str) {
        match key().sign(ca, d, pk) {
            Err(Error::CertSign(m)) => assert!(m.contains(want), "{m:?} lacks {want:?}"),
            other => panic!("want CertSign({want:?}), got {other:?}"),
        }
    }

    #[test]
    fn ca_key_matches_its_cert() {
        assert_eq!(key().public_key().as_slice(), ca().public_key.as_slice());
    }

    #[test]
    fn a_host_key_is_not_a_ca_key() {
        assert!(CaKey::from_pem(&fixture("host-a.key")).is_err());
    }

    #[test]
    fn a_key_whose_halves_disagree_is_rejected() {
        let mut raw = pem::decode(&fixture("ca.key"), pem::ED25519_PRIVATE_KEY_BANNER).unwrap();
        raw[63] ^= 1;
        let bad = pem::encode(pem::ED25519_PRIVATE_KEY_BANNER, &raw);
        assert!(CaKey::from_pem(bad.as_bytes()).is_err());
    }

    #[test]
    fn signed_cert_round_trips_and_verifies() {
        let ca = ca();
        let cert = key().sign(&ca, details(), &[7u8; 32]).unwrap();
        let decoded = Certificate::decode(&cert.encode()).unwrap();
        assert_eq!(decoded, cert);
        assert_eq!(decoded.details.name, "signed");
        verify_host_cert(&decoded, &ca, ca.details.not_before + 60).unwrap();
    }

    #[test]
    fn the_issuer_is_set_from_the_ca_whatever_the_caller_passed() {
        let ca = ca();
        let mut d = details();
        d.issuer = vec![1, 2, 3];
        let cert = key().sign(&ca, d, &[7u8; 32]).unwrap();
        assert_eq!(hex::encode(&cert.details.issuer), ca.fingerprint());
    }

    #[test]
    fn changing_the_public_key_breaks_the_signature() {
        let ca = ca();
        let mut cert = key().sign(&ca, details(), &[7u8; 32]).unwrap();
        cert.public_key = vec![8u8; 32];
        assert!(cert.check_signature(&ca.public_key).is_err());
    }

    #[test]
    fn signs_only_under_this_keys_own_ca_cert() {
        rejected(&load("host-a.crt"), details(), &[7u8; 32], "not a CA");
        let mut other = ca();
        other.public_key = vec![0u8; 32];
        rejected(&other, details(), &[7u8; 32], "does not match");
    }

    #[test]
    fn refuses_ca_details() {
        let mut d = details();
        d.is_ca = true;
        rejected(&ca(), d, &[7u8; 32], "CA certificate");
    }

    #[test]
    fn validity_must_lie_within_the_ca() {
        let ca = ca();
        let mut d = details();
        d.not_after = ca.details.not_after + 1;
        rejected(&ca, d, &[7u8; 32], "expires after");
        let mut d = details();
        d.not_before = ca.details.not_before - 1;
        rejected(&ca, d, &[7u8; 32], "valid before");
    }

    #[test]
    fn networks_must_lie_within_the_ca() {
        let mut d = details();
        d.networks = vec![net("10.200.0.1/16")];
        rejected(&ca(), d, &[7u8; 32], "outside");
        // Inside by address but wider than the CA's /16.
        let mut d = details();
        d.networks = vec![net("10.100.0.1/8")];
        rejected(&ca(), d, &[7u8; 32], "outside");
        let mut d = details();
        d.networks = vec![net("fd00::1/64")];
        rejected(&ca(), d, &[7u8; 32], "outside");
    }

    #[test]
    fn groups_must_be_on_a_restricted_ca() {
        let mut restricted = ca();
        restricted.details.groups = vec!["ops".into()];
        let mut d = details();
        d.groups = vec!["ops".into()];
        key().sign(&restricted, d, &[7u8; 32]).unwrap();
        let mut d = details();
        d.groups = vec!["dev".into()];
        rejected(&restricted, d, &[7u8; 32], "group");
    }

    #[test]
    fn unsafe_networks_must_be_on_a_restricted_ca() {
        let mut restricted = ca();
        restricted.details.unsafe_networks = vec![net("192.168.0.0/16")];
        let mut d = details();
        d.unsafe_networks = vec![net("192.168.1.0/24")];
        key().sign(&restricted, d, &[7u8; 32]).unwrap();
        let mut d = details();
        d.unsafe_networks = vec![net("172.16.0.0/24")];
        rejected(&restricted, d, &[7u8; 32], "outside");
    }

    #[test]
    fn unsafe_networks_need_an_assignment_of_their_family() {
        let mut d = details();
        d.unsafe_networks = vec![net("fd99::/64")];
        rejected(&ca(), d, &[7u8; 32], "IPv6 unsafe");
    }

    #[test]
    fn names_are_1_to_253_bytes() {
        let mut d = details();
        d.name = "x".repeat(MAX_NAME_LEN);
        key().sign(&ca(), d, &[7u8; 32]).unwrap();
        let mut d = details();
        d.name = "x".repeat(MAX_NAME_LEN + 1);
        rejected(&ca(), d, &[7u8; 32], "name");
        let mut d = details();
        d.name = String::new();
        rejected(&ca(), d, &[7u8; 32], "name");
    }

    #[test]
    fn the_public_key_is_32_bytes() {
        rejected(&ca(), details(), &[7u8; 31], "public key");
    }

    #[test]
    fn bad_networks_are_rejected() {
        // Go checks CA constraints first; an unrestricted CA (no networks)
        // lets these reach the structural checks.
        let mut unrestricted = ca();
        unrestricted.details.networks = vec![];
        for (nets, want) in [
            (vec![], "at least 1 network"),
            (vec![net("0.0.0.0/16")], "zero address"),
            (vec![net("::ffff:10.100.0.5/112")], "4in6"),
            (vec![net("10.100.0.5/33")], "invalid network"),
            (
                vec![net("10.100.0.5/16"), net("10.100.0.5/16")],
                "duplicate",
            ),
        ] {
            let mut d = details();
            d.networks = nets;
            rejected(&unrestricted, d, &[7u8; 32], want);
        }
    }

    #[test]
    fn networks_are_signed_in_gos_canonical_order() {
        let mut d = details();
        d.networks = vec![net("10.100.0.9/16"), net("10.100.0.3/16")];
        let cert = key().sign(&ca(), d, &[7u8; 32]).unwrap();
        assert_eq!(
            cert.details.networks,
            vec![net("10.100.0.3/16"), net("10.100.0.9/16")]
        );
    }

    /// Ground truth: Go's `nebula-cert verify` accepts what we sign. Skipped
    /// when nebula-cert isn't installed (it's a fixture tool, not a build dep).
    #[test]
    fn go_nebula_cert_accepts_a_signed_cert() {
        if std::process::Command::new("nebula-cert")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skipping: nebula-cert not on PATH");
            return;
        }
        let ca = ca();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut d = details();
        d.not_before = now - 60;
        d.not_after = (now + 3600).min(ca.details.not_after);
        // Two networks, given out of order: Go re-sorts before checking the
        // signature, so this also proves the canonical order.
        d.networks = vec![net("10.100.0.9/16"), net("10.100.0.3/16")];
        d.name = "x".repeat(MAX_NAME_LEN);
        // A real X25519 public key isn't needed for verify; any 32 bytes do.
        let cert = key().sign(&ca, d, &[9u8; 32]).unwrap();
        let dir = std::env::temp_dir().join(format!("nebula-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.crt"), fixture("ca.crt")).unwrap();
        std::fs::write(
            dir.join("host.crt"),
            pem::encode(pem::CERTIFICATE_V2_BANNER, &cert.encode()),
        )
        .unwrap();
        let out = std::process::Command::new("nebula-cert")
            .args(["verify", "-ca"])
            .arg(dir.join("ca.crt"))
            .arg("-crt")
            .arg(dir.join("host.crt"))
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            out.status.success(),
            "nebula-cert verify: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
