package nebula

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

type rustCertNetwork struct {
	Addr string
	Bits int
}

type rustCertSpec struct {
	Name           string
	Networks       []rustCertNetwork
	UnsafeNetworks []rustCertNetwork
	Groups         []string
	IsCA           bool
	NotBefore      int64
	NotAfter       int64
}

type rustCertCase struct {
	Op string
	// "ca": a self-signed CA from Seed and Spec.
	Seed string
	// "sign": Spec signed under CA with Key for PublicKey. Check is the
	// certificate Rust produced, possibly damaged, to decode and verify at Now.
	CA        string
	Key       string
	PublicKey string
	Check     string
	Now       int64
	Spec      rustCertSpec
}

type rustCertDecoded struct {
	Name           string   `json:"name"`
	Networks       []string `json:"networks"`
	UnsafeNetworks []string `json:"unsafe_networks"`
	Groups         []string `json:"groups"`
	IsCA           bool     `json:"is_ca"`
	NotBefore      int64    `json:"not_before"`
	NotAfter       int64    `json:"not_after"`
	Issuer         string   `json:"issuer"`
	PublicKey      string   `json:"public_key"`
	Signature      string   `json:"signature"`
}

type rustCertResult struct {
	Cert        string           `json:"cert,omitempty"`
	Key         string           `json:"key,omitempty"`
	SignError   string           `json:"sign_error,omitempty"`
	Decoded     *rustCertDecoded `json:"decoded,omitempty"`
	DecodeError string           `json:"decode_error,omitempty"`
	VerifyError string           `json:"verify_error,omitempty"`
}

func rustCertPrefixes(networks []rustCertNetwork) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, n := range networks {
		addr, err := netip.ParseAddr(n.Addr)
		if err != nil {
			return nil, err
		}
		// Bits past the address family give an invalid prefix, as a
		// malformed request would.
		out = append(out, netip.PrefixFrom(addr, n.Bits))
	}
	return out, nil
}

func rustCertStrings(prefixes []netip.Prefix) []string {
	out := []string{}
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

func rustCertTBS(spec rustCertSpec, publicKey []byte) (*cert.TBSCertificate, error) {
	networks, err := rustCertPrefixes(spec.Networks)
	if err != nil {
		return nil, err
	}
	unsafeNetworks, err := rustCertPrefixes(spec.UnsafeNetworks)
	if err != nil {
		return nil, err
	}
	return &cert.TBSCertificate{
		Version:        cert.Version2,
		Name:           spec.Name,
		Networks:       networks,
		UnsafeNetworks: unsafeNetworks,
		Groups:         spec.Groups,
		IsCA:           spec.IsCA,
		NotBefore:      time.Unix(spec.NotBefore, 0),
		NotAfter:       time.Unix(spec.NotAfter, 0),
		PublicKey:      publicKey,
		Curve:          cert.Curve_CURVE25519,
	}, nil
}

func rustCertDecode(der []byte) (cert.Certificate, error) {
	block := pem.EncodeToMemory(&pem.Block{Type: cert.CertificateV2Banner, Bytes: der})
	c, _, err := cert.UnmarshalCertificateFromPEM(block)
	return c, err
}

func rustCertAnswer(c rustCertCase) (rustCertResult, error) {
	var r rustCertResult
	switch c.Op {
	case "ca":
		seed, err := hex.DecodeString(c.Seed)
		if err != nil {
			return r, err
		}
		key := ed25519.NewKeyFromSeed(seed)
		tbs, err := rustCertTBS(c.Spec, key.Public().(ed25519.PublicKey))
		if err != nil {
			return r, err
		}
		ca, err := tbs.Sign(nil, cert.Curve_CURVE25519, key)
		if err != nil {
			return r, err
		}
		der, err := ca.Marshal()
		if err != nil {
			return r, err
		}
		r.Cert, r.Key = hex.EncodeToString(der), hex.EncodeToString(key)
		return r, nil

	case "sign":
		caDER, err := hex.DecodeString(c.CA)
		if err != nil {
			return r, err
		}
		ca, err := rustCertDecode(caDER)
		if err != nil {
			return r, err
		}
		key, err := hex.DecodeString(c.Key)
		if err != nil {
			return r, err
		}
		publicKey, err := hex.DecodeString(c.PublicKey)
		if err != nil {
			return r, err
		}
		tbs, err := rustCertTBS(c.Spec, publicKey)
		if err != nil {
			return r, err
		}
		if signed, err := tbs.Sign(ca, cert.Curve_CURVE25519, key); err != nil {
			r.SignError = err.Error()
		} else if der, err := signed.Marshal(); err != nil {
			r.SignError = err.Error()
		} else {
			r.Cert = hex.EncodeToString(der)
		}

		if c.Check == "" {
			return r, nil
		}
		checkDER, err := hex.DecodeString(c.Check)
		if err != nil {
			return r, err
		}
		decoded, err := rustCertDecode(checkDER)
		if err != nil {
			r.DecodeError = err.Error()
			return r, nil
		}
		r.Decoded = &rustCertDecoded{
			Name:           decoded.Name(),
			Networks:       rustCertStrings(decoded.Networks()),
			UnsafeNetworks: rustCertStrings(decoded.UnsafeNetworks()),
			Groups:         append([]string{}, decoded.Groups()...),
			IsCA:           decoded.IsCA(),
			NotBefore:      decoded.NotBefore().Unix(),
			NotAfter:       decoded.NotAfter().Unix(),
			Issuer:         decoded.Issuer(),
			PublicKey:      hex.EncodeToString(decoded.PublicKey()),
			Signature:      hex.EncodeToString(decoded.Signature()),
		}
		pool := cert.NewCAPool()
		// AddCA still trusts a CA that has expired by the wall clock.
		if err := pool.AddCA(ca); err != nil && !errors.Is(err, cert.ErrExpired) {
			return r, err
		}
		if _, err := pool.VerifyCertificate(time.Unix(c.Now, 0), decoded); err != nil {
			r.VerifyError = err.Error()
		}
		return r, nil
	}
	return r, errors.New("unknown op " + c.Op)
}

// Run inside the v1.12.0 package to sign, decode and verify v2 certificates
// with the cert package Nebula itself uses.
func TestRustCertOracle(t *testing.T) {
	if os.Getenv("NEBULA_CERT_ORACLE") == "" {
		t.Skip("requires the Rust harness")
	}
	decoder := json.NewDecoder(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	for {
		var c rustCertCase
		if err := decoder.Decode(&c); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			t.Fatal(err)
		}
		r, err := rustCertAnswer(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := encoder.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
}
