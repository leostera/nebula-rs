//! CA-side signing for Curve25519 CAs, mirroring `TBSCertificate.Sign`
//! (cert/cert_v2.go): the details are encoded, then the CA's Ed25519 key
//! signs `rawDetails || curve || publicKey`.

use ed25519_dalek::{Signer, SigningKey};

use crate::cert::der::{Certificate, Curve, Details, encode_details};
use crate::cert::pem;
use crate::error::Error;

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

    /// A Curve25519 cert for `public_key` with `details`, signed by this CA.
    pub fn sign(&self, details: &Details, public_key: &[u8]) -> Certificate {
        let mut cert = Certificate {
            details: details.clone(),
            raw_details: encode_details(details),
            curve: Curve::Curve25519,
            public_key: public_key.to_vec(),
            signature: vec![],
        };
        cert.signature = self.0.sign(&cert.signing_bytes()).to_bytes().to_vec();
        cert
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::der::Network;
    use crate::cert::pem;
    use crate::cert::verify::verify_host_cert;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn ca() -> Certificate {
        let der = pem::decode(&fixture("ca.crt"), pem::CERTIFICATE_V2_BANNER).unwrap();
        Certificate::decode(&der).unwrap()
    }

    fn details(ca: &Certificate, not_before: i64, not_after: i64) -> Details {
        Details {
            name: "signed".into(),
            networks: vec![Network {
                addr: "10.100.0.50".parse().unwrap(),
                prefix_len: 16,
            }],
            unsafe_networks: vec![],
            groups: vec![],
            is_ca: false,
            not_before,
            not_after,
            issuer: hex::decode(ca.fingerprint()).unwrap(),
        }
    }

    #[test]
    fn ca_key_matches_its_cert() {
        let key = CaKey::from_pem(&fixture("ca.key")).unwrap();
        assert_eq!(key.public_key().as_slice(), ca().public_key.as_slice());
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
        let key = CaKey::from_pem(&fixture("ca.key")).unwrap();
        let d = details(&ca, ca.details.not_before + 1, ca.details.not_after - 1);
        let cert = key.sign(&d, &[7u8; 32]);
        let decoded = Certificate::decode(&cert.encode()).unwrap();
        assert_eq!(decoded, cert);
        assert_eq!(decoded.details, d);
        verify_host_cert(&decoded, &ca, ca.details.not_before + 60).unwrap();
    }

    #[test]
    fn changing_the_public_key_breaks_the_signature() {
        let ca = ca();
        let key = CaKey::from_pem(&fixture("ca.key")).unwrap();
        let mut cert = key.sign(
            &details(&ca, ca.details.not_before + 1, ca.details.not_after - 1),
            &[7u8; 32],
        );
        cert.public_key = vec![8u8; 32];
        assert!(cert.check_signature(&ca.public_key).is_err());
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
        let key = CaKey::from_pem(&fixture("ca.key")).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        // A real X25519 public key isn't needed for verify; any 32 bytes do.
        let cert = key.sign(
            &details(&ca, now - 60, (now + 3600).min(ca.details.not_after)),
            &[9u8; 32],
        );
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
        assert!(
            out.status.success(),
            "nebula-cert verify: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
