package nebula

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
)

type rustReplayCase struct {
	// Counters consumed by the handshake, as newConnectionStateFromResult seeds them.
	MessageIndex uint64
	Ops          []struct {
		Counter uint64
		Update  bool
	}
}

// Run inside the v1.12.0 package to drive the receive window a
// ConnectionState uses. Each operation is a Check or an Update.
func TestRustReplayOracle(t *testing.T) {
	if os.Getenv("NEBULA_REPLAY_ORACLE") == "" {
		t.Skip("requires the Rust harness")
	}
	decoder := json.NewDecoder(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for {
		var c rustReplayCase
		if err := decoder.Decode(&c); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			t.Fatal(err)
		}
		window := NewBits(ReplayWindow)
		for i := uint64(1); i <= c.MessageIndex; i++ {
			window.Update(logger, i)
		}
		results := make([]bool, len(c.Ops))
		for i, op := range c.Ops {
			if op.Update {
				results[i] = window.Update(logger, op.Counter)
			} else {
				results[i] = window.Check(logger, op.Counter)
			}
		}
		if err := encoder.Encode(results); err != nil {
			t.Fatal(err)
		}
	}
}
