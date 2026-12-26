// Package pair holds the code and the proofs of a pairing, which gives a
// new client and the broker the pin of each other (DESIGN.md section 10,
// "Pairing a new client").
package pair

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/code6x/nodkey/internal/config"
)

// Life is how long a code is valid.
const Life = 5 * time.Minute

// codeLen is the number of characters of a code: 5 bits each, so 100 bits.
const codeLen = 20

// alphabet is Crockford's base32: no I, L, O and U.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const hidden = "[code hidden]"

// Code is the code of one pairing, in its one normal form: codeLen
// characters of alphabet. It hides itself in every format.
type Code struct{ text string }

// New makes a random code.
func New() (Code, error) {
	b := make([]byte, codeLen)
	if _, err := rand.Read(b); err != nil {
		return Code{}, errors.New("cannot make a code: the system has no randomness")
	}
	for i := range b {
		b[i] = alphabet[b[i]&31] // 256 is a multiple of 32, so each character is as likely
	}
	return Code{string(b)}, nil
}

// Parse reads a code as a person types it: small letters, spaces and "-"
// are fine, O is 0, and I and L are 1. The error never shows the text.
func Parse(s string) (Code, error) {
	if len(s) > 4*codeLen {
		return Code{}, errCode
	}
	s = strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(strings.ToUpper(strings.TrimSpace(s)))
	if len(s) != codeLen || strings.Trim(s, alphabet) != "" {
		return Code{}, errCode
	}
	return Code{s}, nil
}

var errCode = errors.New("this is not a pairing code: it has 20 letters and digits, such as the one that " +
	"nodkey broker pair NAME printed on the broker host; copy the whole code")

// Reveal returns the code for the terminal, in four groups.
func (c Code) Reveal() string {
	if len(c.text) != codeLen {
		return ""
	}
	return c.text[:5] + "-" + c.text[5:10] + "-" + c.text[10:15] + "-" + c.text[15:]
}

// String hides the code.
func (Code) String() string { return hidden }

// Format hides the code for every verb.
func (Code) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(hidden)) }

// LogValue hides the code in slog.
func (Code) LogValue() slog.Value { return slog.StringValue(hidden) }

// MarshalText hides the code in encoding/json.
func (Code) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// ClientProof is what the client sends: it knows the code, its own key has
// the pin client, and it sees a broker whose key has the pin broker.
func (c Code) ClientProof(client, broker config.Pin) []byte {
	return c.mac("nodkey pair v1 client", client, broker, "")
}

// BrokerProof is what the broker answers after the approval.
func (c Code) BrokerProof(client, broker config.Pin, name string) []byte {
	return c.mac("nodkey pair v1 broker", client, broker, name)
}

// mac is the HMAC-SHA256 with the code as the key. The label ends with a
// zero byte and the pins have a fixed length, so no two inputs look alike.
func (c Code) mac(label string, client, broker config.Pin, name string) []byte {
	m := hmac.New(sha256.New, []byte(c.text))
	m.Write([]byte(label + "\x00"))
	m.Write(client[:])
	m.Write(broker[:])
	m.Write([]byte(name))
	return m.Sum(nil)
}

// Equal compares a proof with the right one in constant time. The proof of
// an empty code is never right.
func (c Code) Equal(got, want []byte) bool {
	return c.text != "" && len(want) == sha256.Size && hmac.Equal(got, want)
}

// Path is the one path of a peer with an unknown key while a pairing is
// open.
const Path = "/v1/pair"

// MaxBody is the most bytes of a Request and of an Answer.
const MaxBody = 1 << 10

// Request is what the client sends: its proof (Code.ClientProof).
type Request struct {
	Proof []byte `json:"proof"`
}

// Answer is the name that the client got, and the proof of the broker
// (Code.BrokerProof).
type Answer struct {
	Name  string `json:"name"`
	Proof []byte `json:"proof"`
}
