package pair

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/code6x/nodkey/internal/config"
)

func newCode(t *testing.T) Code {
	t.Helper()
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCodeForms(t *testing.T) {
	c := newCode(t)
	for _, s := range []string{c.Reveal(), strings.ToLower(c.Reveal()), "  " + strings.ReplaceAll(c.Reveal(), "-", " ") + "\n",
		strings.ReplaceAll(strings.ReplaceAll(c.Reveal(), "0", "O"), "1", "l")} {
		if got, err := Parse(s); err != nil || got != c {
			t.Errorf("Parse of a form of the code: %v", err)
		}
	}
	if newCode(t) == c {
		t.Error("two codes are the same")
	}
	for _, s := range []string{"", c.Reveal()[1:], c.Reveal() + "0", strings.Repeat("U", 20), strings.Repeat("é", 10), strings.Repeat("0", 200)} {
		if _, err := Parse(s); err == nil || (s != "" && strings.Contains(err.Error(), s)) {
			t.Errorf("Parse(%d characters) = %v, want an error without the text", len(s), err)
		}
	}
}

func TestCodeHidesItself(t *testing.T) {
	c := newCode(t)
	data, err := json.Marshal(struct{ C Code }{c})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%+v %#v %x %s", c, c, c, c), string(data), c.LogValue().String()} {
		if strings.Contains(s, c.text) || strings.Contains(s, fmt.Sprintf("%x", c.text)) {
			t.Error("a format shows the code")
		}
	}
}

// TestProofs: each part of a proof counts, and the proof of one side is
// never the proof of the other.
func TestProofs(t *testing.T) {
	c := newCode(t)
	a, b := config.Pin{1}, config.Pin{2}
	want := c.ClientProof(a, b)
	if !c.Equal(c.ClientProof(a, b), want) {
		t.Error("the right proof is refused")
	}
	for name, got := range map[string][]byte{
		"another code":        newCode(t).ClientProof(a, b),
		"another client":      c.ClientProof(b, b),
		"another broker":      c.ClientProof(a, a),
		"the pins swapped":    c.ClientProof(b, a),
		"the broker's proof":  c.BrokerProof(a, b, ""),
		"a part of the proof": want[:16],
		"nothing":             nil,
	} {
		if c.Equal(got, want) {
			t.Errorf("%s counts", name)
		}
	}
	if c.Equal(c.BrokerProof(a, b, "laptop"), c.BrokerProof(a, b, "web-1")) {
		t.Error("the name does not count")
	}
	var zero Code
	if zero.Equal(zero.ClientProof(a, b), zero.ClientProof(a, b)) {
		t.Error("the proof of no code counts")
	}
}
