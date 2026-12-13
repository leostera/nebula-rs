package nebula

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/slackhq/nebula/firewall"
)

type rustPacketCase struct {
	Packet   string
	Incoming bool
}

type rustPacketResult struct {
	Error                 string `json:",omitempty"`
	LocalAddr, RemoteAddr string `json:",omitempty"`
	LocalPort, RemotePort uint16
	Protocol              uint8
	Fragment              bool
}

// Run inside the v1.12.0 package so the unexported newPacket used on both the
// inside and outside paths parses each generated packet.
func TestRustPacketOracle(t *testing.T) {
	if os.Getenv("NEBULA_PACKET_ORACLE") == "" {
		t.Skip("requires the Rust harness")
	}
	decoder := json.NewDecoder(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	var fp firewall.ParsedPacket
	for {
		var c rustPacketCase
		if err := decoder.Decode(&c); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			t.Fatal(err)
		}
		data, err := hex.DecodeString(c.Packet)
		if err != nil {
			t.Fatal(err)
		}
		var result rustPacketResult
		if err := newPacket(data, c.Incoming, &fp); err != nil {
			result.Error = err.Error()
		} else {
			result = rustPacketResult{
				LocalAddr: fp.LocalAddr.String(), RemoteAddr: fp.RemoteAddr.String(),
				LocalPort: fp.LocalPort, RemotePort: fp.RemotePort,
				Protocol: fp.Protocol, Fragment: fp.Fragment,
			}
		}
		if err := encoder.Encode(result); err != nil {
			t.Fatal(err)
		}
	}
}
