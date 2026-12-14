package ntfy

import "testing"

// TestAccessInMessages: as in package telegram.
func TestAccessInMessages(t *testing.T) {
	p := secretsPrompt(t)
	p.Secrets = []string{"crm-read (access laptop)", "ci/K (project ci, access laptop, ID …0000a001)",
		"ci/L (rule of secret ci-one, access laptop, ID …0000a001)"}
	if err := checkPrompt(p, false); err != nil {
		t.Errorf("secrets with blocks: %v", err)
	}
	for _, s := range []string{"crm-read (access a b)", "ci/K (project ci, access laptop)", "crm-read (access x)\nx"} {
		p.Secrets = []string{s}
		if err := checkPrompt(p, false); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
	p = secretsPrompt(t)
	p.Access = "laptop"
	if err := checkPrompt(p, false); err == nil {
		t.Error("an access line in a secrets request: no error")
	}
}
