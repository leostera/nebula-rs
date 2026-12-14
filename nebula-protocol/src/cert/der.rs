//! A minimal DER TLV codec for Nebula's certificate v2 wire format.
//!
//! This is intentionally not a general-purpose ASN.1 library: nebula v2
//! certs use a small, fixed set of context-specific tags (copied below
//! from `cert/cert_v2.go`'s `TagCert*`/`TagDetails*` constants in
//! slackhq/nebula v1.10.3) and DER's definite-length encoding only. A
//! generic ASN.1 crate would still need every one of these tags spelled
//! out by hand to match nebula's exact (non-canonical) encoding, so a
//! small dedicated codec is both simpler and easier to audit against the
//! Go source directly.

use std::net::IpAddr;

use crate::error::Error;

const CLASS_CONSTRUCTED: u8 = 0x20;
const CLASS_CONTEXT: u8 = 0x80;

const TAG_CERT_DETAILS: u8 = CLASS_CONSTRUCTED | CLASS_CONTEXT; // 0xA0
const TAG_CERT_CURVE: u8 = 1 | CLASS_CONTEXT; // 0x81
const TAG_CERT_PUBLIC_KEY: u8 = 2 | CLASS_CONTEXT; // 0x82
const TAG_CERT_SIGNATURE: u8 = 3 | CLASS_CONTEXT; // 0x83

const TAG_DETAILS_NAME: u8 = CLASS_CONTEXT; // 0x80
const TAG_DETAILS_NETWORKS: u8 = 1 | CLASS_CONSTRUCTED | CLASS_CONTEXT; // 0xA1
const TAG_DETAILS_UNSAFE_NETWORKS: u8 = 2 | CLASS_CONSTRUCTED | CLASS_CONTEXT; // 0xA2
const TAG_DETAILS_GROUPS: u8 = 3 | CLASS_CONSTRUCTED | CLASS_CONTEXT; // 0xA3
const TAG_DETAILS_IS_CA: u8 = 4 | CLASS_CONTEXT; // 0x84
const TAG_DETAILS_NOT_BEFORE: u8 = 5 | CLASS_CONTEXT; // 0x85
const TAG_DETAILS_NOT_AFTER: u8 = 6 | CLASS_CONTEXT; // 0x86
const TAG_DETAILS_ISSUER: u8 = 7 | CLASS_CONTEXT; // 0x87

const UNIVERSAL_OCTET_STRING: u8 = 0x04;
const UNIVERSAL_UTF8_STRING: u8 = 0x0C;
const UNIVERSAL_SEQUENCE: u8 = 0x30;

fn write_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    write_length(out, content.len());
    out.extend_from_slice(content);
}

fn write_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first_nonzero = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let significant = &bytes[first_nonzero..];
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_length(&mut self) -> Result<usize, Error> {
        let first = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::Der("truncated length".into()))?;
        self.pos += 1;
        if first & 0x80 == 0 {
            return Ok(first as usize);
        }
        // DER, as `cryptobyte` reads it: at most four length octets, and
        // the long form only when the short form cannot hold the length.
        let num_bytes = (first & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            return Err(Error::Der("unsupported length encoding".into()));
        }
        let end = self
            .pos
            .checked_add(num_bytes)
            .ok_or_else(|| Error::Der("length overflow".into()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| Error::Der("truncated length".into()))?;
        let mut buf = [0u8; 8];
        buf[8 - num_bytes..].copy_from_slice(slice);
        self.pos = end;
        let len = u64::from_be_bytes(buf);
        if len < 0x80 || slice[0] == 0 {
            return Err(Error::Der("non-minimal length encoding".into()));
        }
        Ok(len as usize)
    }

    /// Reads a TLV whose tag must exactly match `expected_tag`, returning its content bytes.
    fn read_tlv(&mut self, expected_tag: u8) -> Result<&'a [u8], Error> {
        let tag = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::Der("truncated tag".into()))?;
        if tag != expected_tag {
            return Err(Error::Der(format!(
                "expected tag {expected_tag:#x}, got {tag:#x}"
            )));
        }
        self.pos += 1;
        let len = self.read_length()?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Error::Der("length overflow".into()))?;
        let content = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| Error::Der("truncated content".into()))?;
        self.pos = end;
        Ok(content)
    }

    /// Like `read_tlv`, but returns the full tag+length+content bytes —
    /// needed to reproduce nebula's `rawDetails`, which the certificate
    /// signature covers verbatim (see `signing_bytes` below).
    fn read_tlv_raw(&mut self, expected_tag: u8) -> Result<&'a [u8], Error> {
        let start = self.pos;
        self.read_tlv(expected_tag)?;
        Ok(&self.data[start..self.pos])
    }

    /// Reads a TLV only if the next tag matches `expected_tag`; otherwise
    /// leaves the cursor untouched. Mirrors nebula's `ReadOptionalASN1`.
    fn read_tlv_opt(&mut self, expected_tag: u8) -> Result<Option<&'a [u8]>, Error> {
        if self.peek_tag() == Some(expected_tag) {
            Ok(Some(self.read_tlv(expected_tag)?))
        } else {
            Ok(None)
        }
    }
}

/// Standard DER INTEGER encoding: minimal big-endian two's complement.
/// Nebula's timestamps are always non-negative unix seconds, so this
/// assumes `v >= 0` (matches `cryptobyte.AddASN1Int64WithTag`'s output for
/// non-negative input).
fn encode_der_int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut i = 0;
    while i < 7 && bytes[i] == 0 && (bytes[i + 1] & 0x80) == 0 {
        i += 1;
    }
    bytes[i..].to_vec()
}

fn decode_der_int(b: &[u8]) -> Result<i64, Error> {
    if b.is_empty() || b.len() > 8 {
        return Err(Error::Der("invalid integer length".into()));
    }
    // `cryptobyte`'s `checkASN1Integer`: no redundant leading 0x00 or 0xff.
    if b.len() > 1 && ((b[0] == 0 && b[1] & 0x80 == 0) || (b[0] == 0xff && b[1] & 0x80 != 0)) {
        return Err(Error::Der("non-minimal integer encoding".into()));
    }
    let mut buf = if b[0] & 0x80 != 0 {
        [0xffu8; 8]
    } else {
        [0u8; 8]
    };
    buf[8 - b.len()..].copy_from_slice(b);
    Ok(i64::from_be_bytes(buf))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    Curve25519,
    P256,
}

impl Curve {
    fn from_byte(b: u8) -> Result<Self, Error> {
        match b {
            0 => Ok(Curve::Curve25519),
            1 => Ok(Curve::P256),
            _ => Err(Error::Der(format!("unknown curve {b}"))),
        }
    }
    fn to_byte(self) -> u8 {
        match self {
            Curve::Curve25519 => 0,
            Curve::P256 => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub addr: std::net::IpAddr,
    pub prefix_len: u8,
}

impl Network {
    /// Nebula encodes a network as `Network ::= OCTET STRING (SIZE (5,17))`
    /// — 4 or 16 address bytes followed by one prefix-length byte, matching
    /// Go's `netip.Prefix.MarshalBinary`/`UnmarshalBinary`.
    fn decode(b: &[u8]) -> Result<Self, Error> {
        match b.len() {
            5 => Ok(Network {
                addr: std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).into(),
                prefix_len: b[4],
            }),
            17 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&b[..16]);
                Ok(Network {
                    addr: std::net::Ipv6Addr::from(octets).into(),
                    prefix_len: b[16],
                })
            }
            n => Err(Error::Der(format!("invalid network length {n}"))),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut v = match self.addr {
            std::net::IpAddr::V4(a) => a.octets().to_vec(),
            std::net::IpAddr::V6(a) => a.octets().to_vec(),
        };
        v.push(self.prefix_len);
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Details {
    pub name: String,
    pub networks: Vec<Network>,
    pub unsafe_networks: Vec<Network>,
    pub groups: Vec<String>,
    pub is_ca: bool,
    pub not_before: i64,
    pub not_after: i64,
    /// Raw fingerprint bytes of the issuing CA (hex-decoded on the Go
    /// side before being stored in the cert); empty for a CA certificate.
    pub issuer: Vec<u8>,
}

/// Go's `MaxNameLength` (cert_v2.go).
pub const MAX_NAME_LEN: usize = 253;

pub(crate) fn family_bits(n: &Network) -> u8 {
    if n.addr.is_ipv4() { 32 } else { 128 }
}

pub(crate) fn show(n: &Network) -> String {
    format!("{}/{}", n.addr, n.prefix_len)
}

/// Sorts `nets` the way Go's `comparePrefix` does (IPv4 before IPv6, then
/// address, then prefix length) and rejects duplicates.
fn canonicalize(nets: &mut [Network]) -> Result<(), String> {
    nets.sort_by_key(|n| (n.addr, n.prefix_len));
    match nets.windows(2).find(|w| w[0] == w[1]) {
        Some(w) => Err(format!("duplicate network detected: {}", show(&w[1]))),
        None => Ok(()),
    }
}

/// `certificateV2.validate` (cert/cert_v2.go), which Nebula v1.12.0 runs
/// both when signing and on every decode, including the handshake's
/// `Recombine`. It puts the networks in canonical order; the signature still
/// covers the details as they were encoded.
pub(crate) fn validate(d: &mut Details, public_key: &[u8]) -> Result<(), String> {
    if d.name.is_empty() || d.name.len() > MAX_NAME_LEN {
        return Err(format!(
            "name must be 1-{MAX_NAME_LEN} bytes, got {}",
            d.name.len()
        ));
    }
    if d.groups.iter().any(String::is_empty) {
        return Err("groups may not be empty".into());
    }
    if public_key.is_empty() {
        return Err("invalid public key".into());
    }
    if !d.is_ca && d.networks.is_empty() {
        return Err("non-CA certificate must contain at least 1 network".into());
    }
    for n in &d.networks {
        if n.prefix_len > family_bits(n) {
            return Err(format!("invalid network: {}", show(n)));
        }
        if n.addr.is_unspecified() {
            return Err(format!(
                "non-CA certificates must not use the zero address as a network: {}",
                show(n)
            ));
        }
        if let IpAddr::V6(a) = n.addr
            && a.to_ipv4_mapped().is_some()
        {
            return Err(format!("4in6 networks are not allowed: {}", show(n)));
        }
    }
    canonicalize(&mut d.networks)?;
    let has_v4 = d.networks.iter().any(|n| n.addr.is_ipv4());
    let has_v6 = d.networks.iter().any(|n| n.addr.is_ipv6());
    for n in &d.unsafe_networks {
        if n.prefix_len > family_bits(n) {
            return Err(format!("invalid unsafe network: {}", show(n)));
        }
        if d.is_ca {
            continue;
        }
        if n.addr.is_ipv6() && !has_v6 {
            return Err(format!(
                "IPv6 unsafe networks require an IPv6 address assignment: {}",
                show(n)
            ));
        }
        if n.addr.is_ipv4() && !has_v4 {
            return Err(format!(
                "IPv4 unsafe networks require an IPv4 address assignment: {}",
                show(n)
            ));
        }
    }
    canonicalize(&mut d.unsafe_networks)
}

pub(crate) fn encode_details(d: &Details) -> Vec<u8> {
    let mut inner = Vec::new();
    write_tlv(&mut inner, TAG_DETAILS_NAME, d.name.as_bytes());

    if !d.networks.is_empty() {
        let mut nets = Vec::new();
        for n in &d.networks {
            write_tlv(&mut nets, UNIVERSAL_OCTET_STRING, &n.encode());
        }
        write_tlv(&mut inner, TAG_DETAILS_NETWORKS, &nets);
    }
    if !d.unsafe_networks.is_empty() {
        let mut nets = Vec::new();
        for n in &d.unsafe_networks {
            write_tlv(&mut nets, UNIVERSAL_OCTET_STRING, &n.encode());
        }
        write_tlv(&mut inner, TAG_DETAILS_UNSAFE_NETWORKS, &nets);
    }
    if !d.groups.is_empty() {
        let mut groups = Vec::new();
        for g in &d.groups {
            write_tlv(&mut groups, UNIVERSAL_UTF8_STRING, g.as_bytes());
        }
        write_tlv(&mut inner, TAG_DETAILS_GROUPS, &groups);
    }
    if d.is_ca {
        write_tlv(&mut inner, TAG_DETAILS_IS_CA, &[0xff]);
    }
    write_tlv(
        &mut inner,
        TAG_DETAILS_NOT_BEFORE,
        &encode_der_int(d.not_before),
    );
    write_tlv(
        &mut inner,
        TAG_DETAILS_NOT_AFTER,
        &encode_der_int(d.not_after),
    );
    if !d.issuer.is_empty() {
        write_tlv(&mut inner, TAG_DETAILS_ISSUER, &d.issuer);
    }

    let mut out = Vec::new();
    write_tlv(&mut out, TAG_CERT_DETAILS, &inner);
    out
}

fn decode_details(raw_tlv: &[u8]) -> Result<Details, Error> {
    let mut outer = Reader::new(raw_tlv);
    let inner_bytes = outer.read_tlv(TAG_CERT_DETAILS)?;
    let mut r = Reader::new(inner_bytes);

    let name_bytes = r.read_tlv(TAG_DETAILS_NAME)?;
    let name = String::from_utf8(name_bytes.to_vec())
        .map_err(|_| Error::Der("name is not valid utf-8".into()))?;

    let mut networks = Vec::new();
    if let Some(nets) = r.read_tlv_opt(TAG_DETAILS_NETWORKS)? {
        let mut nr = Reader::new(nets);
        while !nr.is_empty() {
            networks.push(Network::decode(nr.read_tlv(UNIVERSAL_OCTET_STRING)?)?);
        }
    }

    let mut unsafe_networks = Vec::new();
    if let Some(nets) = r.read_tlv_opt(TAG_DETAILS_UNSAFE_NETWORKS)? {
        let mut nr = Reader::new(nets);
        while !nr.is_empty() {
            unsafe_networks.push(Network::decode(nr.read_tlv(UNIVERSAL_OCTET_STRING)?)?);
        }
    }

    let mut groups = Vec::new();
    if let Some(gs) = r.read_tlv_opt(TAG_DETAILS_GROUPS)? {
        let mut gr = Reader::new(gs);
        while !gr.is_empty() {
            let g = gr.read_tlv(UNIVERSAL_UTF8_STRING)?;
            groups.push(
                String::from_utf8(g.to_vec())
                    .map_err(|_| Error::Der("group is not valid utf-8".into()))?,
            );
        }
    }

    // Go's `readOptionalASN1Boolean`: one content byte, any non-zero
    // value is true.
    let is_ca = match r.read_tlv_opt(TAG_DETAILS_IS_CA)? {
        None => false,
        Some([b]) => *b > 0,
        Some(_) => return Err(Error::Der("invalid is_ca encoding".into())),
    };
    let not_before = decode_der_int(r.read_tlv(TAG_DETAILS_NOT_BEFORE)?)?;
    let not_after = decode_der_int(r.read_tlv(TAG_DETAILS_NOT_AFTER)?)?;
    let issuer = r.read_tlv_opt(TAG_DETAILS_ISSUER)?.unwrap_or(&[]).to_vec();

    Ok(Details {
        name,
        networks,
        unsafe_networks,
        groups,
        is_ca,
        not_before,
        not_after,
        issuer,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub details: Details,
    /// The complete `TAG_CERT_DETAILS` TLV, verbatim — this exact byte
    /// range (plus curve and public key) is what the CA's signature
    /// covers. See `signing_bytes`.
    pub raw_details: Vec<u8>,
    pub curve: Curve,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Certificate {
    pub fn decode(der_bytes: &[u8]) -> Result<Self, Error> {
        let mut top = Reader::new(der_bytes);
        let envelope = top.read_tlv(UNIVERSAL_SEQUENCE)?;
        let mut r = Reader::new(envelope);

        let raw_details = r.read_tlv_raw(TAG_CERT_DETAILS)?.to_vec();
        let details = decode_details(&raw_details)?;

        let curve = match r.read_tlv_opt(TAG_CERT_CURVE)? {
            Some(b) if b.len() == 1 => Curve::from_byte(b[0])?,
            Some(_) => return Err(Error::Der("invalid curve encoding".into())),
            None => Curve::Curve25519, // DEFAULT value per cert_v2.asn1
        };

        let public_key = r.read_tlv(TAG_CERT_PUBLIC_KEY)?.to_vec();
        let signature = r.read_tlv(TAG_CERT_SIGNATURE)?.to_vec();
        let mut details = details;
        validate(&mut details, &public_key).map_err(Error::Der)?;

        Ok(Certificate {
            details,
            raw_details,
            curve,
            public_key,
            signature,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(&self.raw_details);
        if self.curve != Curve::Curve25519 {
            write_tlv(&mut inner, TAG_CERT_CURVE, &[self.curve.to_byte()]);
        }
        write_tlv(&mut inner, TAG_CERT_PUBLIC_KEY, &self.public_key);
        write_tlv(&mut inner, TAG_CERT_SIGNATURE, &self.signature);

        let mut out = Vec::new();
        write_tlv(&mut out, UNIVERSAL_SEQUENCE, &inner);
        out
    }

    /// The exact bytes the CA's Ed25519 signature covers:
    /// `rawDetails || curve-byte || publicKey`, per
    /// `certificateV2.marshalForSigning` in cert/cert_v2.go.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.raw_details.len() + 1 + self.public_key.len());
        b.extend_from_slice(&self.raw_details);
        b.push(self.curve.to_byte());
        b.extend_from_slice(&self.public_key);
        b
    }

    /// The reduced encoding carried inside a handshake message
    /// (`NebulaHandshakeDetails.cert`): `rawDetails || signature` only —
    /// curve and public key are omitted because they're already conveyed
    /// by the Noise static key exchange itself. Mirrors
    /// `MarshalForHandshakes` in cert_v2.go.
    pub fn encode_for_handshake(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(&self.raw_details);
        write_tlv(&mut inner, TAG_CERT_SIGNATURE, &self.signature);
        let mut out = Vec::new();
        write_tlv(&mut out, UNIVERSAL_SEQUENCE, &inner);
        out
    }

    /// Reconstructs a full `Certificate` from the reduced handshake-message
    /// encoding plus the peer's Noise static public key learned from the
    /// handshake itself. Mirrors `cert.Recombine` in cert_v2.go.
    pub fn recombine(
        handshake_bytes: &[u8],
        peer_public_key: &[u8],
        curve: Curve,
    ) -> Result<Self, Error> {
        let mut top = Reader::new(handshake_bytes);
        let envelope = top.read_tlv(UNIVERSAL_SEQUENCE)?;
        let mut r = Reader::new(envelope);

        let raw_details = r.read_tlv_raw(TAG_CERT_DETAILS)?.to_vec();
        let details = decode_details(&raw_details)?;
        let signature = r.read_tlv(TAG_CERT_SIGNATURE)?.to_vec();
        let mut details = details;
        validate(&mut details, peer_public_key).map_err(Error::Der)?;

        Ok(Certificate {
            details,
            raw_details,
            curve,
            public_key: peer_public_key.to_vec(),
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::pem;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn fixture_json() -> serde_json::Value {
        let raw = fixture("fixtures.json");
        serde_json::from_slice(&raw).unwrap()
    }

    #[test]
    fn decodes_real_ca_cert() {
        let der = pem::decode(&fixture("ca.crt"), pem::CERTIFICATE_V2_BANNER).unwrap();
        let cert = Certificate::decode(&der).unwrap();
        let manifest = fixture_json();
        assert_eq!(cert.details.name, manifest["ca"]["name"]);
        assert!(cert.details.is_ca);
        assert_eq!(
            cert.details.not_before,
            manifest["ca"]["not_before"].as_i64().unwrap()
        );
        assert_eq!(
            cert.details.not_after,
            manifest["ca"]["not_after"].as_i64().unwrap()
        );
        assert_eq!(cert.curve, Curve::Curve25519);
        assert_eq!(hex::encode(&cert.public_key).len(), 64);
    }

    #[test]
    fn decodes_real_host_cert_with_networks_and_groups() {
        let der = pem::decode(&fixture("host-a.crt"), pem::CERTIFICATE_V2_BANNER).unwrap();
        let cert = Certificate::decode(&der).unwrap();
        assert_eq!(cert.details.name, "host-a");
        assert_eq!(cert.details.groups, vec!["test".to_string()]);
        assert_eq!(cert.details.networks.len(), 1);
        assert_eq!(
            cert.details.networks[0].addr,
            "10.100.0.1".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(cert.details.networks[0].prefix_len, 16);
        assert!(!cert.details.issuer.is_empty());
    }

    #[test]
    fn encode_round_trips_a_decoded_cert() {
        let der = pem::decode(&fixture("host-a.crt"), pem::CERTIFICATE_V2_BANNER).unwrap();
        let cert = Certificate::decode(&der).unwrap();
        assert_eq!(cert.encode(), der);
    }

    #[test]
    fn decode_rejects_truncated_input() {
        let der = pem::decode(&fixture("host-a.crt"), pem::CERTIFICATE_V2_BANNER).unwrap();
        assert!(Certificate::decode(&der[..der.len() - 5]).is_err());
        assert!(Certificate::decode(&[]).is_err());
    }

    #[test]
    fn encode_for_handshake_omits_curve_and_public_key() {
        let der = pem::decode(&fixture("host-a.crt"), pem::CERTIFICATE_V2_BANNER).unwrap();
        let cert = Certificate::decode(&der).unwrap();
        let hs_bytes = cert.encode_for_handshake();
        assert!(hs_bytes.len() < der.len());
        let recombined = Certificate::recombine(&hs_bytes, &cert.public_key, cert.curve).unwrap();
        assert_eq!(recombined, cert);
    }

    #[test]
    fn encode_details_reproduces_raw_details() {
        // `Certificate::encode` reuses the verbatim `raw_details`, so nothing
        // else exercises the `encode_details` builder against real bytes. A
        // well-formed cert must re-encode its details byte-for-byte — this is
        // the only test that would catch a field-order/int-encoding bug in the
        // encode side. Covers both the host cert (groups + issuer present) and
        // the CA cert (is_ca set, no groups, no issuer).
        for name in ["host-a.crt", "ca.crt"] {
            let der = pem::decode(&fixture(name), pem::CERTIFICATE_V2_BANNER).unwrap();
            let cert = Certificate::decode(&der).unwrap();
            assert_eq!(encode_details(&cert.details), cert.raw_details, "{name}");
        }
    }

    /// The fixture host cert with its details changed and re-encoded. The
    /// signature no longer matches, which decoding does not check.
    fn reencoded(change: impl FnOnce(&mut Details)) -> Certificate {
        let der = pem::decode(&fixture("host-a.crt"), pem::CERTIFICATE_V2_BANNER).unwrap();
        let mut cert = Certificate::decode(&der).unwrap();
        change(&mut cert.details);
        cert.raw_details = encode_details(&cert.details);
        cert
    }

    fn net(s: &str) -> Network {
        let (a, l) = s.split_once('/').unwrap();
        Network {
            addr: a.parse().unwrap(),
            prefix_len: l.parse().unwrap(),
        }
    }

    /// Nebula v1.12.0 sorts the networks it decodes, so the first network
    /// is the same on both sides whatever order a signer used.
    #[test]
    fn decode_sorts_networks_and_keeps_the_signed_bytes() {
        let unsorted = reencoded(|d| {
            d.networks = vec![net("10.100.0.9/16"), net("10.100.0.3/16")];
        });
        let cert = Certificate::decode(&unsorted.encode()).unwrap();
        assert_eq!(
            cert.details.networks,
            vec![net("10.100.0.3/16"), net("10.100.0.9/16")]
        );
        assert_eq!(cert.raw_details, unsorted.raw_details);
        let handshake =
            Certificate::recombine(&cert.encode_for_handshake(), &cert.public_key, cert.curve)
                .unwrap();
        assert_eq!(handshake.details.networks, cert.details.networks);
    }

    /// Details Nebula v1.12.0 refuses to decode.
    #[test]
    fn decode_applies_gos_validation() {
        let changes: [(fn(&mut Details), &str); 6] = [
            (|d| d.name.clear(), "name"),
            (|d| d.groups.push(String::new()), "groups may not be empty"),
            (|d| d.networks.clear(), "at least 1 network"),
            (|d| d.networks.push(d.networks[0].clone()), "duplicate"),
            (
                |d| d.networks = vec![net("10.100.0.5/33")],
                "invalid network",
            ),
            (
                |d| d.unsafe_networks = vec![net("fd99::/64")],
                "IPv6 unsafe",
            ),
        ];
        for (change, want) in changes {
            let cert = reencoded(change);
            for result in [
                Certificate::decode(&cert.encode()),
                Certificate::recombine(&cert.encode_for_handshake(), &cert.public_key, cert.curve),
            ] {
                match result {
                    Err(Error::Der(m)) => assert!(m.contains(want), "{m:?} lacks {want:?}"),
                    other => panic!("want Der({want:?}), got {other:?}"),
                }
            }
        }
    }

    /// DER as `cryptobyte` reads it: lengths in the shortest form, at most
    /// four length octets.
    #[test]
    fn lengths_must_be_minimal_der() {
        let read = |b: &[u8]| Reader::new(b).read_tlv(0x80).map(<[u8]>::len);
        assert_eq!(read(&[0x80, 0x04, b'h', b'o', b's', b't']).unwrap(), 4);
        assert!(read(&[0x80, 0x81, 0x04, b'h', b'o', b's', b't']).is_err());
        let long = [&[0x80, 0x81, 0x80][..], &[b'x'; 0x80]].concat();
        assert_eq!(read(&long).unwrap(), 0x80);
        let padded = [&[0x80, 0x82, 0x00, 0x80][..], &[b'x'; 0x80]].concat();
        assert!(read(&padded).is_err());
        assert!(read(&[0x80, 0x85, 0, 0, 0, 0, 1, b'x']).is_err());
    }

    /// `cryptobyte`'s `checkASN1Integer`.
    #[test]
    fn integers_must_be_minimal_der() {
        assert_eq!(decode_der_int(&[0x05]).unwrap(), 5);
        assert_eq!(decode_der_int(&[0x00, 0x80]).unwrap(), 0x80);
        assert_eq!(decode_der_int(&[0xff, 0x7f]).unwrap(), -129);
        assert!(decode_der_int(&[0x00, 0x05]).is_err());
        assert!(decode_der_int(&[0xff, 0x80]).is_err());
        assert!(decode_der_int(&[]).is_err());
    }

    /// Host details whose `is_ca` field has the given content bytes.
    fn details_with_is_ca(content: &[u8]) -> Vec<u8> {
        let mut d = reencoded(|_| {}).details;
        d.is_ca = true;
        let outer = encode_details(&d);
        let inner = Reader::new(&outer).read_tlv(TAG_CERT_DETAILS).unwrap();
        let at = inner
            .windows(3)
            .position(|w| w == [TAG_DETAILS_IS_CA, 1, 0xff])
            .unwrap();
        let mut is_ca = Vec::new();
        write_tlv(&mut is_ca, TAG_DETAILS_IS_CA, content);
        let inner = [&inner[..at], &is_ca, &inner[at + 3..]].concat();
        let mut out = Vec::new();
        write_tlv(&mut out, TAG_CERT_DETAILS, &inner);
        out
    }

    /// Go's `readOptionalASN1Boolean` reads the value: an explicit FALSE is
    /// a host certificate, and the content must be exactly one byte.
    #[test]
    fn is_ca_is_read_by_value() {
        assert!(!decode_details(&details_with_is_ca(&[0x00])).unwrap().is_ca);
        assert!(decode_details(&details_with_is_ca(&[0x01])).unwrap().is_ca);
        assert!(decode_details(&details_with_is_ca(&[0xff])).unwrap().is_ca);
        assert!(decode_details(&details_with_is_ca(&[])).is_err());
        assert!(decode_details(&details_with_is_ca(&[0xff, 0xff])).is_err());
    }
}
