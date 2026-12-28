package pair

import (
	"encoding/hex"
	"testing"

	"github.com/code6x/nodkey/internal/config"
)

// TestKnownProofs: the proofs of a fixed code and fixed pins. Client and
// broker may have different versions, so the bytes must never change. They
// are in hex, so that a search and replace over the repository cannot
// change them with the texts in pair.go. Old and new versions must work
// together: never change these values.
func TestKnownProofs(t *testing.T) {
	c, err := Parse("01234-56789-ABCDE-FGHJK") // made up
	if err != nil {
		t.Fatal(err)
	}
	client, broker := config.Pin{1}, config.Pin{2}
	for side, p := range map[string]struct {
		got  []byte
		want string
	}{
		"client": {c.ClientProof(client, broker), "8abdf45e92ce0cbf565f7150cab1eb916c2f482ecf2dd2d4324bc60dca948002"},
		"broker": {c.BrokerProof(client, broker, "laptop"), "b9f99596dd029a05f91ac4508a08bc005599927d5a28f9ade954ca2c58225f02"},
	} {
		if got := hex.EncodeToString(p.got); got != p.want {
			t.Errorf("proof of the %s: %s, want %s", side, got, p.want)
		}
	}
	if Path != "/v1/pair" {
		t.Errorf("path %q, want /v1/pair", Path)
	}
}
