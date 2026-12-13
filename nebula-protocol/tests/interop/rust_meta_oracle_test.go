package nebula

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"testing"
)

type rustMetaCase struct {
	// Meta is a Rust-encoded NebulaMeta for Go to decode.
	Meta string
	// Otherwise Go encodes a v2 HostQueryReply for Vpn listing Reply.
	Reply []string
	Vpn   string
}

type rustMetaResult struct {
	Error   string `json:",omitempty"`
	Type    int32
	Vpn     string
	Version int
	Addrs   []string
	Encoded string
}

// Run inside the v1.12.0 package to use the lighthouse's own address
// conversions on both sides of the protobuf.
func TestRustMetaOracle(t *testing.T) {
	if os.Getenv("NEBULA_META_ORACLE") == "" {
		t.Skip("requires the Rust harness")
	}
	decoder := json.NewDecoder(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	for {
		var c rustMetaCase
		if err := decoder.Decode(&c); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			t.Fatal(err)
		}
		var result rustMetaResult
		if c.Meta != "" {
			result = decodeRustMeta(t, c.Meta)
		} else {
			result = encodeHostQueryReply(t, c.Vpn, c.Reply)
		}
		if err := encoder.Encode(result); err != nil {
			t.Fatal(err)
		}
	}
}

func decodeRustMeta(t *testing.T, encoded string) rustMetaResult {
	data, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	n := &NebulaMeta{}
	if err := n.Unmarshal(data); err != nil {
		return rustMetaResult{Error: err.Error()}
	}
	result := rustMetaResult{Type: int32(n.Type), Addrs: []string{}}
	if n.Details != nil {
		vpn, version, err := n.Details.GetVpnAddrAndVersion()
		if err == nil {
			result.Vpn, result.Version = vpn.String(), int(version)
		}
		for _, v4 := range n.Details.V4AddrPorts {
			result.Addrs = append(result.Addrs, protoV4AddrPortToNetAddrPort(v4).String())
		}
		for _, v6 := range n.Details.V6AddrPorts {
			result.Addrs = append(result.Addrs, protoV6AddrPortToNetAddrPort(v6).String())
		}
	}
	out, err := n.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	result.Encoded = hex.EncodeToString(out)
	return result
}

// Partition addresses as SendUpdate and the lighthouse cache do: Is4 goes in
// the v4 field and everything else, including 4-in-6, in the v6 field.
func encodeHostQueryReply(t *testing.T, vpn string, reply []string) rustMetaResult {
	n := &NebulaMeta{
		Type:    NebulaMeta_HostQueryReply,
		Details: &NebulaMetaDetails{VpnAddr: netAddrToProtoAddr(netip.MustParseAddr(vpn))},
	}
	for _, s := range reply {
		ap := netip.MustParseAddrPort(s)
		if ap.Addr().Is4() {
			n.Details.V4AddrPorts = append(n.Details.V4AddrPorts, netAddrToProtoV4AddrPort(ap.Addr(), ap.Port()))
		} else {
			n.Details.V6AddrPorts = append(n.Details.V6AddrPorts, netAddrToProtoV6AddrPort(ap.Addr(), ap.Port()))
		}
	}
	out, err := n.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return rustMetaResult{Encoded: hex.EncodeToString(out)}
}
