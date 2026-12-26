package approval

import (
	"testing"

	"github.com/code6x/nodkey/internal/config"
)

// TestScopeDigestKnown: the digest of a fixed grant, which the audit log
// holds with the approval, and with each Renew, of a scheduled or standing
// grant. After an update, the broker makes it again, and a grant with
// another digest does not open.
//
// Old data must stay valid: never change this value.
func TestScopeDigestKnown(t *testing.T) {
	cfg := &config.Broker{
		Clients: map[string]config.Client{"laptop": {Name: "laptop", Pin: config.Pin{1}}},
		Stores:  map[string]config.Store{"main": {Type: config.StoreBWS}},
		Secrets: map[string]config.Secret{"a": {Store: "main", ID: "id1"}},
		Keys:    map[string]config.Key{"web": {}},
	}
	c := &Core{keyFingerprint: func(string) string { return "SHA256:made-up" }}
	got := c.scopeDigest(cfg, "laptop", []ref{{name: "a"}, {name: "web", key: true}}, []string{"made-up host key"})
	const want = "1bf2c5a7295667a2981bca20c9b3fb2e2e5b904d60a079d42db3bc2b00551264"
	if got != want {
		t.Errorf("scope digest %s, want %s", got, want)
	}
}
