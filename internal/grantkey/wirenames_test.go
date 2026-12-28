package grantkey

import (
	"encoding/hex"
	"strings"
	"testing"
)

// TestKnownToken: a fixed, made-up token and its hash. A token is in a
// file on an agent machine, and its hash in the audit log of the broker.
//
// Old and new versions must work together, and old data must stay valid:
// never change these values. The prefix is written in parts, so that a
// search and replace over the repository cannot change it here.
func TestKnownToken(t *testing.T) {
	const start = "nk" + "g_"
	old := start + strings.Repeat("0", 42) + "1" + "3lUs3X"
	tok, err := Parse(old)
	if err != nil {
		t.Fatalf("a token of an older version is refused: %v", err)
	}
	const want = "6ebedc952c4de0f6a9a6d816b9c82917d1c13c0b68a8f37c83357a69a48c14ff"
	if h := Hash(tok); hex.EncodeToString(h[:]) != want {
		t.Errorf("hash %x, want %s", h, want)
	}
	if made := mustNew(t).Reveal(); !strings.HasPrefix(made, start) {
		t.Error("a new token has another prefix")
	}
}
