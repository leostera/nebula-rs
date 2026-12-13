// Compare the released encoders independently of Rust's protobuf schema.
// release.sh builds this helper inside the pinned Nebula module.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/header"
	"io"
	"os"
)

func vectors() {
	for i := uint32(0); i < 4096; i++ {
		x := i * 2654435761
		y := uint64(x)<<32 | uint64(^x)
		b := header.Encode(make([]byte, header.Len), header.Version, header.MessageType(i%7), header.MessageSubType(i), x, y)
		p := handshake.Payload{
			Cert:           bytes.Repeat([]byte{byte(i)}, int(i%260)),
			InitiatorIndex: x, ResponderIndex: i % 3, Time: y, CertVersion: 2,
		}
		fmt.Printf("%x\n", handshake.MarshalPayload(b, p))
	}
}

// Decode Rust bytes with the released parsers. Return the semantic fields
// as well as Go's encoding so a shared encoder/decoder mistake is observable.
func compare(encoded string) map[string]any {
	b, err := hex.DecodeString(encoded)
	if err != nil {
		panic(err)
	}
	var h header.H
	if err := h.Parse(b); err != nil {
		return map[string]any{"error": err.Error()}
	}
	p, err := handshake.UnmarshalPayload(b[header.Len:])
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	out := header.Encode(make([]byte, header.Len), h.Version, h.Type, h.Subtype, h.RemoteIndex, h.MessageCounter)
	return map[string]any{
		"header":  []any{h.Version, h.Type, h.Subtype, h.RemoteIndex, h.MessageCounter},
		"details": []any{hex.EncodeToString(p.Cert), p.InitiatorIndex, p.ResponderIndex, p.Time, p.CertVersion},
		"encoded": hex.EncodeToString(handshake.MarshalPayload(out, p)),
	}
}

func main() {
	fixed := flag.Bool("vectors", false, "emit deterministic test vectors")
	flag.Parse()
	if *fixed {
		vectors()
		return
	}
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var input string
		if err := in.Decode(&input); err == io.EOF {
			return
		} else if err != nil {
			panic(err)
		}
		if err := out.Encode(compare(input)); err != nil {
			panic(err)
		}
	}
}
