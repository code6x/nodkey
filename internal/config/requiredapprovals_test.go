package config

// Tests of required_approvals on an [access.*] block (issue #266). The
// approvers and their IDs are made up.

import (
	"strings"
	"testing"
)

// needBlocks are approverBlocks, and the team block (Bea and Ana) needs
// both.
var needBlocks = strings.Replace(approverBlocks, "approvers = [\"Bea\", 111]\n",
	"approvers = [\"Bea\", 111]\nrequired_approvals = 2\n", 1)

// TestRequiredApprovals: the key reaches the block and its rows; without
// it, a row needs one tap.
func TestRequiredApprovals(t *testing.T) {
	e := newBrokerEnv(t)
	b, err := loadBroker(e.writeAccess(t, needBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Access["server-team"].RequiredApprovals; got != 2 {
		t.Errorf("server-team required approvals %d", got)
	}
	if r, ok := b.Secrets["team-token"].Row("backup-box"); !ok || r.Need() != 2 {
		t.Errorf("backup-box row %+v; want 2 approvals", r)
	}
	if r, _ := b.Secrets["team-token"].Row("laptop"); r.RequiredApprovals != 0 || r.Need() != 1 {
		t.Errorf("a block without the key: %+v", r)
	}
	// A block without approvers may need up to every approver.
	all := "\n[access.all]\nclients = [\"laptop\"]\nrequired_approvals = 3\nask = \"always\"\n"
	if _, err := loadBroker(e.writeAccess(t, all, threeApprovers), ""); err != nil {
		t.Errorf("3 of 3 approvers: %v", err)
	}
	// required_approvals = 1 is the same as no key.
	one := strings.Replace(needBlocks, "required_approvals = 2", "required_approvals = 1", 1)
	b1, err := loadBroker(e.writeAccess(t, one, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := loadBroker(e.writeAccess(t, approverBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if !plain.SameSecret(b1, "team-token", "backup-box") || len(Diff(plain, b1)) != 0 {
		t.Errorf("required_approvals = 1 differs from no key: %v", Diff(plain, b1))
	}
}

// TestRequiredApprovalsErrors: each error names the block and the key,
// and says how to fix it.
func TestRequiredApprovalsErrors(t *testing.T) {
	block := func(approvers, n string) string {
		return "\n[access.a]\nclients = [\"laptop\"]\n" + approvers + "required_approvals = " + n + "\nask = \"always\"\n"
	}
	for _, tc := range []struct {
		name, extra, want string
		edits             []edit
	}{
		{"zero", block("", "0"), "[access.a] required_approvals: is 0; it must be at least 1", []edit{threeApprovers}},
		{"below zero", block("", "-2"), "[access.a] required_approvals: is -2; it must be at least 1", []edit{threeApprovers}},
		{"more than the block's approvers", block("approvers = [\"Ana\", \"Bea\"]\n", "3"),
			"[access.a] required_approvals: is 3, but the block's approvers are only 2, so no request could pass; " +
				"make it 2 or less", []edit{threeApprovers}},
		{"more than the broker's approvers", block("", "4"),
			"[access.a] required_approvals: is 4, but the approvers in [telegram] user_ids are only 3", []edit{threeApprovers}},
		{"one approver", block("", "2"), "[access.a] required_approvals: is 2, but the approvers in [telegram] user_ids are only 1", nil},
		{"ntfy", block("", "1"), "[access.a] required_approvals: needs [telegram]; ntfy cannot tell who tapped",
			[]edit{{telegramSectionText, ntfySectionText("")}}},
		{"not a number", block("", "\"two\""), "incompatible types", []edit{threeApprovers}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newBrokerEnv(t)
			_, err := loadBroker(e.writeAccess(t, tc.extra, tc.edits...), "")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v; want %q", err, tc.want)
			}
		})
	}
}

// TestRequiredApprovalsReload: a change of N changes the row (its grants
// end, its waiting requests are denied); config-diff marks a lower N
// with ⚠; a change on a block of a logins section needs a restart; and a
// config whose user_ids leave fewer approvers than N does not load, so a
// reload to it is refused.
func TestRequiredApprovalsReload(t *testing.T) {
	e := newBrokerEnv(t)
	old, err := loadBroker(e.writeAccess(t, approverBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	two, err := loadBroker(e.writeAccess(t, needBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := old.ReloadFixed(two); err != nil {
		t.Errorf("ReloadFixed: %v", err)
	}
	if old.SameSecret(two, "team-token", "backup-box") || two.SameSecret(old, "team-token", "backup-box") {
		t.Error("SameSecret is true for a row whose N changed")
	}
	if !old.SameSecret(two, "team-token", "laptop") {
		t.Error("SameSecret is false for the laptop row, which did not change")
	}
	up := Diff(old, two)
	if len(up) != 1 || up[0].Widens || up[0].Text !=
		`secret "team-token" client "backup-box": required approvals changed from 1 to 2 (access "server-team")` {
		t.Errorf("diff of a higher N %v", up)
	}
	down := Diff(two, old)
	if len(down) != 1 || !down[0].Widens || !strings.HasPrefix(down[0].String(), "⚠ ") ||
		!strings.Contains(down[0].Text, "from 2 to 1") {
		t.Errorf("diff of a lower N %v; want one ⚠ line", down)
	}

	// Fewer approvers than N: the new config does not load.
	all := "\n[access.all]\nclients = [\"laptop\"]\nrequired_approvals = 3\nask = \"always\"\n" +
		"[secret.s]\nstore = \"main\"\nid = \"55555555-5555-5555-5555-555555555555\"\naccess = [\"all\"]\n"
	if _, err := loadBroker(e.writeAccess(t, all, threeApprovers), ""); err != nil {
		t.Fatal(err)
	}
	fewer := edit{oneApprover, "user_ids = [111, 222]\nnames = [\"Ana\", \"Bea\"]\nnotice_chat_id = -1001111111111"}
	if _, err := loadBroker(e.writeAccess(t, all, fewer), ""); err == nil ||
		!strings.Contains(err.Error(), "[access.all] required_approvals: is 3, but the approvers in [telegram] user_ids are only 2") {
		t.Errorf("a config with fewer approvers than N: %v", err)
	}

	// A logins row: a change of N needs a restart.
	logins := "\n[access.web]\nclients = [\"laptop\"]\nask = \"always\"\n[logins.web]\nstore = \"vault\"\n" +
		"collection = \"22222222-2222-2222-2222-222222222222\"\naccess = [\"web\"]\n"
	lold, err := loadBroker(e.writeAccess(t, logins, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	lnew, err := loadBroker(e.writeAccess(t, strings.Replace(logins, "ask = \"always\"",
		"ask = \"always\"\nrequired_approvals = 2", 1), threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := lold.ReloadFixed(lnew); err == nil || !strings.Contains(err.Error(), "restart the broker") {
		t.Errorf("ReloadFixed of a logins block with a new N: %v; want a restart", err)
	}
}
