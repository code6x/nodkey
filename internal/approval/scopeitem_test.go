package approval

import (
	"encoding/json"
	"testing"

	"github.com/code6x/nodkey/internal/config"
)

// TestScopeItemOldStores: the scope of a secret of an older kind of store
// has the same bytes as in the releases before the sops and command
// stores. Otherwise an update would end every grant.
func TestScopeItemOldStores(t *testing.T) {
	cfg := &config.Broker{
		Stores:  map[string]config.Store{"main": {Type: config.StoreBWS, Program: "/usr/bin/bws", TokenFile: "/t"}},
		Secrets: map[string]config.Secret{"a": {Store: "main", ID: "id1"}},
	}
	it, ok := (&Core{}).scopeItem(cfg, ref{name: "a"})
	b, err := json.Marshal(it)
	const want = `{"Ref":"secret a","StoreType":"bws","Server":"","Vault":"","ID":"id1","Field":"","TOTP":false,` +
		`"Project":"","Environment":"","Path":"","SecretName":"","Key":""}`
	if !ok || err != nil || string(b) != want {
		t.Errorf("scope item %s (%t, %v), want %s", b, ok, err, want)
	}
}
