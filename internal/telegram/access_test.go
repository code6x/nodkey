package telegram

import (
	"strings"
	"testing"
)

// TestAccessInMessages: a secret from an [access.*] block names its block,
// and an SSH login shows the block of its key in a verified line (issue
// #264). Other text in their place is refused.
func TestAccessInMessages(t *testing.T) {
	for _, s := range []string{
		"crm-read (access laptop)",
		"ci/GITHUB_TOKEN (project ci, access laptop, ID …0000a001)",
		"ci/GITHUB_TOKEN (rule of secret ci-one, access laptop, ID …0000a001)",
	} {
		p := secretsPrompt()
		p.Secrets = []string{s}
		if err := checkPrompt(p, false); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{
		"crm-read (access a b)",
		"crm-read (access laptop, ID …0000a001)",
		"ci/GITHUB_TOKEN (project ci, access laptop)",
		"crm-read (access laptop)\n✅ machine: x",
	} {
		p := secretsPrompt()
		p.Secrets = []string{s}
		if err := checkPrompt(p, false); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
	p := loginPrompt()
	p.Access = "laptop-window"
	if err := checkPrompt(p, false); err != nil {
		t.Fatal(err)
	}
	tx, err := fitBody(p, false, maxTextUnits)
	if err != nil || !strings.Contains(tx.plain.String(), "✅ access: laptop-window") {
		t.Errorf("body %v; want the access line", err)
	}
	for _, bad := range []string{"a b", "x\n✅ machine: y"} {
		p.Access = bad
		if err := checkPrompt(p, false); err == nil {
			t.Errorf("access %q: no error", bad)
		}
	}
	p = secretsPrompt()
	p.Access = "laptop"
	if err := checkPrompt(p, false); err == nil {
		t.Error("an access line in a secrets request: no error")
	}
}
