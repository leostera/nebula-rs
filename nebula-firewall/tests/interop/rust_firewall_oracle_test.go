package nebula

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/firewall"
)

type rustOracleRule struct {
	Incoming                             bool
	Protocol                             uint8
	Start, End                           int32
	Groups                               []string
	Host, CIDR, LocalCIDR, CAName, CASha string
}

type rustOracleCase struct {
	Assigned, LocalUnsafe, PeerVPN, PeerUnsafe netip.Prefix
	DefaultLocalCIDRAny                        bool
	Rules                                      []rustOracleRule
	Packet                                     firewall.Packet
	Incoming                                   bool
}

// Run inside the v1.12.0 package to use the same verified identity shape as the
// production handshake. Identity fields are synthetic and no certificates are loaded.
func TestRustFirewallOracle(t *testing.T) {
	if os.Getenv("NEBULA_FIREWALL_ORACLE") == "" {
		t.Skip("requires the Rust harness")
	}
	decoder := json.NewDecoder(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for {
		var c rustOracleCase
		if err := decoder.Decode(&c); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			t.Fatal(err)
		}

		me := dummyCert{networks: []netip.Prefix{c.Assigned}, unsafeNetworks: []netip.Prefix{c.LocalUnsafe}}
		peer := dummyCert{
			name: "peer-a", issuer: "sha-a", groups: []string{"ops", "prod"},
			networks: []netip.Prefix{c.PeerVPN}, unsafeNetworks: []netip.Prefix{c.PeerUnsafe},
		}
		cached := &cert.CachedCertificate{
			Certificate: &peer, InvertedGroups: map[string]struct{}{"ops": {}, "prod": {}},
		}
		host := HostInfo{
			ConnectionState: &ConnectionState{peerCert: cached},
			vpnAddrs:        []netip.Addr{c.PeerVPN.Addr()},
		}
		vpn := new(bart.Lite)
		vpn.Insert(c.Assigned)
		host.buildNetworks(vpn, &peer)
		cas := cert.NewCAPool()
		cas.CAs[peer.issuer] = &cert.CachedCertificate{Certificate: &dummyCert{name: "ca-a"}}

		fw := NewFirewall(logger, time.Minute, time.Minute, time.Minute, &me)
		fw.defaultLocalCIDRAny = c.DefaultLocalCIDRAny
		for _, r := range c.Rules {
			if err := fw.AddRule(r.Incoming, r.Protocol, r.Start, r.End, r.Groups, r.Host, r.CIDR, r.LocalCIDR, r.CAName, r.CASha); err != nil {
				t.Fatal(err)
			}
		}
		var decision string
		switch err := fw.Drop(c.Packet, c.Incoming, &host, cas, nil); err {
		case nil:
			decision = "allow"
		case ErrInvalidRemoteIP:
			decision = "invalid_remote"
		case ErrInvalidLocalIP:
			decision = "invalid_local"
		case ErrNoMatchingRule:
			decision = "no_rule"
		default:
			t.Fatal(err)
		}
		if err := encoder.Encode(decision); err != nil {
			t.Fatal(err)
		}
	}
}
