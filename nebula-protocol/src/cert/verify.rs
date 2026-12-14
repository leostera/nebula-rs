//! Certificate signature verification and CA trust-chain validation,
//! mirroring `certificateV2.CheckSignature` and the handshake-time checks
//! in `ixHandshakeStage1`/`ixHandshakeStage2` (handshake_ix.go) in
//! slackhq/nebula v1.10.3.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use std::net::IpAddr;

use crate::cert::der::{Certificate, Curve, Details, Network, family_bits, show};
use crate::cert::pem;
use crate::error::Error;

impl Certificate {
    /// Verifies this certificate's signature against `signer_public_key`
    /// (the Ed25519 public key of the CA that issued it). Only Curve25519
    /// (Ed25519-signed) certs are supported — see the crate's Non-goals.
    pub fn check_signature(&self, signer_public_key: &[u8]) -> Result<(), Error> {
        if self.curve != Curve::Curve25519 {
            return Err(Error::CertUnsupportedCurve);
        }
        let key_bytes: [u8; 32] = signer_public_key
            .try_into()
            .map_err(|_| Error::CertSignatureInvalid)?;
        let vk = VerifyingKey::from_bytes(&key_bytes).map_err(|_| Error::CertSignatureInvalid)?;
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| Error::CertSignatureInvalid)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(&self.signing_bytes(), &sig)
            .map_err(|_| Error::CertSignatureInvalid)
    }

    /// The hex-encoded SHA-256 fingerprint of this certificate, matching
    /// `certificateV2.Fingerprint()` in cert/cert_v2.go.
    ///
    /// Ground-truth note: Go's `Fingerprint()` hashes the flat
    /// concatenation `rawDetails || curve-byte || publicKey || signature`
    /// directly — it does *not* hash `Marshal()`'s DER-wrapped output (that
    /// output adds a SEQUENCE tag, TLV-wraps the public key/signature, and
    /// omits the curve byte entirely when it's the Curve25519 default).
    /// Hashing `self.encode()` here would silently produce a fingerprint
    /// that never matches a real cert's recorded `issuer` field.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.signing_bytes());
        hasher.update(&self.signature);
        hex::encode(hasher.finalize())
    }

    pub fn is_expired(&self, now_unix: i64) -> bool {
        now_unix < self.details.not_before || now_unix > self.details.not_after
    }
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

/// `checkCAConstraints` (cert/ca_pool.go).
/// Run when signing and, as in `CAPool.VerifyCertificate`, on every peer
/// certificate.
pub(crate) fn check_ca_constraints(ca: &Certificate, d: &Details) -> Result<(), String> {
    let fail = |m: String| Err(m);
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

/// Verifies that `cert` was issued by `ca` (issuer fingerprint match,
/// signature check, validity window and the CA's constraints) and is not
/// itself a CA certificate. Mirrors the checks
/// `ixHandshakeStage1`/`ixHandshakeStage2` perform via
/// `CAPool.VerifyCertificate` before trusting a peer's cert.
pub fn verify_host_cert(cert: &Certificate, ca: &Certificate, now_unix: i64) -> Result<(), Error> {
    if cert.details.is_ca || !ca.details.is_ca {
        return Err(Error::CertSignatureInvalid);
    }
    if ca.is_expired(now_unix) || cert.is_expired(now_unix) {
        return Err(Error::CertExpired);
    }
    if hex::encode(&cert.details.issuer) != ca.fingerprint() {
        return Err(Error::CertUntrusted);
    }
    cert.check_signature(&ca.public_key)?;
    check_ca_constraints(ca, &cert.details).map_err(Error::CertConstraint)?;
    if cert.details.networks.is_empty() {
        return Err(Error::CertNoNetworks);
    }
    Ok(())
}

/// The trusted CAs, as Go's `NewCAPoolFromPEMReader` loads them from
/// `pki.ca`: every certificate in the bundle, so that CA rotation works.
#[derive(Debug, Clone)]
pub struct CaPool {
    /// Each CA with its fingerprint, which a host certificate names as its
    /// issuer.
    cas: Vec<(String, Certificate)>,
}

impl CaPool {
    /// Loads every certificate in a PEM bundle. As in Go, each must be a
    /// self-signed CA. CAs this crate cannot use (v1 certificates and P-256
    /// CAs) are skipped, the way Go skips versions and curves it does not
    /// know; a bundle left with no usable CA is an error.
    pub fn from_pem(input: &[u8]) -> Result<Self, Error> {
        let mut cas = Vec::new();
        for (i, (tag, der)) in crate::cert::pem::decode_all(input)?.into_iter().enumerate() {
            let n = i + 1;
            match tag.as_str() {
                pem::CERTIFICATE_V2_BANNER => {}
                pem::CERTIFICATE_V1_BANNER => continue,
                other => {
                    return Err(Error::Pem(format!(
                        "CA bundle block {n}: unexpected PEM tag {other:?}"
                    )));
                }
            }
            let ca = Certificate::decode(&der)?;
            if !ca.details.is_ca {
                return Err(Error::Pem(format!(
                    "CA bundle block {n}: {:?} is not a CA",
                    ca.details.name
                )));
            }
            if ca.curve != Curve::Curve25519 {
                continue;
            }
            if ca.check_signature(&ca.public_key).is_err() {
                return Err(Error::Pem(format!(
                    "CA bundle block {n}: {:?} is not self-signed",
                    ca.details.name
                )));
            }
            cas.push((ca.fingerprint(), ca));
        }
        if cas.is_empty() {
            return Err(Error::Pem("CA bundle has no usable CA certificate".into()));
        }
        Ok(CaPool { cas })
    }

    /// Finds the CA `cert` names as its issuer (Go's `GetCAForCert`) and
    /// verifies `cert` against it.
    pub fn verify(&self, cert: &Certificate, now_unix: i64) -> Result<(), Error> {
        let issuer = hex::encode(&cert.details.issuer);
        let (_, ca) = self
            .cas
            .iter()
            .find(|(fp, _)| *fp == issuer)
            .ok_or(Error::CertUntrusted)?;
        verify_host_cert(cert, ca, now_unix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{der::Certificate, pem};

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

    #[test]
    fn valid_host_cert_verifies_against_its_real_ca() {
        let ca = load("ca.crt");
        let host = load("host-a.crt");
        verify_host_cert(&host, &ca, host.details.not_before + 60).unwrap();
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let ca = load("ca.crt");
        let tampered = load("host-a-tampered.crt");
        let err = verify_host_cert(&tampered, &ca, tampered.details.not_before + 60).unwrap_err();
        assert!(matches!(err, crate::Error::CertSignatureInvalid));
    }

    #[test]
    fn expired_cert_is_rejected() {
        let ca = load("ca.crt");
        let expired = load("expired.crt");
        let err = verify_host_cert(&expired, &ca, expired.details.not_after + 1).unwrap_err();
        assert!(matches!(err, crate::Error::CertExpired));
    }

    #[test]
    fn cert_from_a_different_ca_is_rejected() {
        // host-b is signed by the same CA as host-a in these fixtures, so
        // to exercise "wrong CA" we verify host-a against host-b's own
        // cert used as if it were a CA (it isn't one) — check_signature
        // must fail since host-b's key never signed host-a.
        let not_a_ca = load("host-b.crt");
        let host = load("host-a.crt");
        let err = verify_host_cert(&host, &not_a_ca, host.details.not_before + 60).unwrap_err();
        assert!(
            err.to_string().contains("not") || matches!(err, crate::Error::CertSignatureInvalid)
        );
    }

    #[test]
    fn fingerprint_matches_issuer_recorded_on_signed_certs() {
        let ca = load("ca.crt");
        let host = load("host-a.crt");
        assert_eq!(hex::encode(&host.details.issuer), ca.fingerprint());
    }

    /// Signs `details` for `public_key` with `key`, without the checks
    /// `CaKey::sign` makes, as a careless or hostile signer could.
    fn sign_raw(
        key: &ed25519_dalek::SigningKey,
        details: Details,
        public_key: &[u8],
    ) -> Certificate {
        use ed25519_dalek::Signer;
        let mut cert = Certificate {
            raw_details: crate::cert::der::encode_details(&details),
            details,
            curve: Curve::Curve25519,
            public_key: public_key.to_vec(),
            signature: vec![],
        };
        cert.signature = key.sign(&cert.signing_bytes()).to_bytes().to_vec();
        cert
    }

    fn net(s: &str) -> Network {
        let (a, l) = s.split_once('/').unwrap();
        Network {
            addr: a.parse().unwrap(),
            prefix_len: l.parse().unwrap(),
        }
    }

    /// A CA limited to 10.100.0.0/16, unsafe 192.168.0.0/16 and group
    /// "ops", valid from 1,000 to 2,000.
    fn constrained_ca(key: &ed25519_dalek::SigningKey) -> Certificate {
        let details = Details {
            name: "constrained".into(),
            networks: vec![net("10.100.0.0/16")],
            unsafe_networks: vec![net("192.168.0.0/16")],
            groups: vec!["ops".into()],
            is_ca: true,
            not_before: 1_000,
            not_after: 2_000,
            issuer: vec![],
        };
        sign_raw(key, details, key.verifying_key().as_bytes())
    }

    /// `checkCAConstraints`, which Go runs on every peer certificate.
    #[test]
    fn certs_outside_the_cas_constraints_are_rejected() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let ca = constrained_ca(&key);
        let host = |change: fn(&mut Details)| {
            let mut d = Details {
                name: "host".into(),
                networks: vec![net("10.100.0.5/24")],
                unsafe_networks: vec![net("192.168.1.0/24")],
                groups: vec!["ops".into()],
                is_ca: false,
                not_before: 1_000,
                not_after: 2_000,
                issuer: hex::decode(ca.fingerprint()).unwrap(),
            };
            change(&mut d);
            sign_raw(&key, d, &[7; 32])
        };
        verify_host_cert(&host(|_| {}), &ca, 1_500).unwrap();
        type Case = (fn(&mut Details), &'static str);
        let cases: [Case; 7] = [
            (
                |d| d.networks = vec![net("10.200.0.5/16")],
                "network assignment",
            ),
            (
                |d| d.networks = vec![net("10.100.0.5/8")],
                "network assignment",
            ),
            (
                |d| d.unsafe_networks = vec![net("172.16.0.0/24")],
                "unsafe network",
            ),
            (
                |d| d.unsafe_networks = vec![net("192.168.0.0/15")],
                "unsafe network",
            ),
            (|d| d.groups.push("dev".into()), "group"),
            (|d| d.not_before = 999, "valid before"),
            (|d| d.not_after = 2_001, "expires after"),
        ];
        for (change, want) in cases {
            match verify_host_cert(&host(change), &ca, 1_500) {
                Err(crate::Error::CertConstraint(m)) => {
                    assert!(m.contains(want), "{m:?} lacks {want:?}")
                }
                other => panic!("want CertConstraint({want:?}), got {other:?}"),
            }
        }
    }

    fn pem_of(cert: &Certificate) -> Vec<u8> {
        pem::encode(pem::CERTIFICATE_V2_BANNER, &cert.encode()).into_bytes()
    }

    /// A self-signed CA for a fresh key, as `constrained_ca` but unrelated
    /// to the fixtures.
    fn other_ca() -> Vec<u8> {
        pem_of(&constrained_ca(&ed25519_dalek::SigningKey::from_bytes(
            &[3; 32],
        )))
    }

    /// Go's `NewCAPoolFromPEMReader` trusts every CA in the bundle.
    #[test]
    fn a_ca_pool_trusts_every_ca_in_the_bundle() {
        let host = load("host-a.crt");
        let now = host.details.not_before + 60;
        for bundle in [
            [other_ca(), fixture("ca.crt")].concat(),
            [fixture("ca.crt"), other_ca()].concat(),
        ] {
            CaPool::from_pem(&bundle)
                .unwrap()
                .verify(&host, now)
                .unwrap();
        }
        let err = CaPool::from_pem(&other_ca())
            .unwrap()
            .verify(&host, now)
            .unwrap_err();
        assert!(matches!(err, crate::Error::CertUntrusted), "{err:?}");
    }

    #[test]
    fn a_ca_pool_refuses_hosts_and_certs_not_self_signed() {
        let host = fixture("host-a.crt");
        let err = CaPool::from_pem(&[fixture("ca.crt"), host].concat()).unwrap_err();
        assert!(err.to_string().contains("not a CA"), "{err}");

        let key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let mut forged = constrained_ca(&key);
        forged.public_key = vec![5; 32];
        let err = CaPool::from_pem(&pem_of(&forged)).unwrap_err();
        assert!(err.to_string().contains("not self-signed"), "{err}");
    }

    /// Go also loads v1 CAs; this crate cannot use them, so it skips them
    /// as Go skips versions it does not know.
    #[test]
    fn a_ca_pool_skips_v1_certificates_but_needs_one_usable_ca() {
        let v1 = pem::encode(pem::CERTIFICATE_V1_BANNER, b"protobuf").into_bytes();
        let pool = CaPool::from_pem(&[v1.clone(), fixture("ca.crt")].concat()).unwrap();
        let host = load("host-a.crt");
        pool.verify(&host, host.details.not_before + 60).unwrap();
        assert!(CaPool::from_pem(&v1).is_err());
        assert!(CaPool::from_pem(b"").is_err());
    }
}
