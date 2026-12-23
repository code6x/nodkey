package config

// Tests of approvers on an [access.*] block (issue #263). The approvers
// Ana, Bea and Cem and their IDs are made up.

import (
	"slices"
	"strings"
	"testing"
)

// threeApprovers is the [telegram] edit with Ana (111), Bea (222) and
// Cem (333).
var threeApprovers = edit{oneApprover,
	"user_ids = [111, 222, 333]\nnames = [\"Ana\", \"Bea\", \"Cem\"]\nnotice_chat_id = -1001111111111"}

// approverBlocks are the blocks of the example of issue #263.
const approverBlocks = `
[access.ana-laptop]
clients = ["laptop"]
approvers = ["Ana"]
ask = "always"

[access.server-team]
clients = ["backup-box"]
approvers = ["Bea", 111]
ask = "window"
window = "15m"

[secret.team-token]
store = "main"
id = "44444444-4444-4444-4444-444444444444"
access = ["ana-laptop", "server-team"]
`

// TestBlockApprovers: names and user IDs both work, and the list is in
// the order of user_ids; a block without approvers, and the old form,
// have nil: every approver.
func TestBlockApprovers(t *testing.T) {
	e := newBrokerEnv(t)
	b, err := loadBroker(e.writeAccess(t, approverBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Access["server-team"].Approvers; !slices.Equal(got, []int64{111, 222}) {
		t.Errorf("server-team approvers %v; want [111 222], in the order of user_ids", got)
	}
	r, ok := b.Secrets["team-token"].Row("laptop")
	if !ok || !slices.Equal(r.Approvers, []int64{111}) {
		t.Errorf("laptop row %+v; want approvers [111]", r)
	}
	if r, _ := b.Secrets["crm-read"].Row("laptop"); r.Approvers != nil {
		t.Errorf("a block without approvers has %v; want nil", r.Approvers)
	}
	if r, _ := b.Secrets["github-token"].Row("laptop"); r.Approvers != nil {
		t.Errorf("the old form has approvers %v; want nil", r.Approvers)
	}
}

// TestBlockApproverErrors: each error names the key, says what is wrong
// and how to fix it.
func TestBlockApproverErrors(t *testing.T) {
	block := func(list string) string {
		return "\n[access.a]\nclients = [\"laptop\"]\napprovers = " + list + "\nask = \"always\"\n"
	}
	for _, tc := range []struct {
		name, extra, want string
		edits             []edit
	}{
		{"unknown name", block(`["Dan"]`), "[access.a] approvers: item 1 is not a name from [telegram] names " +
			"or a user ID from [telegram] user_ids", []edit{threeApprovers}},
		{"unknown ID", block(`["Ana", 444]`), "[access.a] approvers: item 2 is not a name", []edit{threeApprovers}},
		{"negative ID", block(`[-111]`), "[access.a] approvers: item 1 is not a name", []edit{threeApprovers}},
		{"name of another case", block(`["ana"]`), "[access.a] approvers: item 1 is not a name", []edit{threeApprovers}},
		{"wrong type", block(`[1.5]`), "[access.a] approvers: item 1 is not a name", []edit{threeApprovers}},
		{"empty", block(`[]`), "[access.a] approvers: is empty; list the names", []edit{threeApprovers}},
		{"duplicate name", block(`["Ana", "Ana"]`), "[access.a] approvers: item 2 names approver Ana again",
			[]edit{threeApprovers}},
		{"duplicate by name and ID", block(`["Bea", 222]`), "[access.a] approvers: item 2 names approver Bea again",
			[]edit{threeApprovers}},
		{"name without names", block(`["Ana"]`), "[access.a] approvers: item 1 is not a name", nil},
		{"ntfy", block(`[123456789]`), "[access.a] approvers: needs [telegram]",
			[]edit{{telegramSectionText, ntfySectionText("")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newBrokerEnv(t)
			_, err := loadBroker(e.writeAccess(t, tc.extra, tc.edits...), "")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v; want %q", err, tc.want)
			}
		})
	}
	// One approver in user_id may be named by the ID.
	e := newBrokerEnv(t)
	if _, err := loadBroker(e.writeAccess(t, block(`[123456789]`)), ""); err != nil {
		t.Errorf("the one approver by ID: %v", err)
	}
}

// TestBlockApproversReload: a change of a block's approvers changes the
// row (SameSecret is false, so the grants end), config-diff marks it
// with ⚠ and lists each row; a new order in the file is no change.
func TestBlockApproversReload(t *testing.T) {
	e := newBrokerEnv(t)
	old, err := loadBroker(e.writeAccess(t, approverBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	same, err := loadBroker(e.writeAccess(t, strings.Replace(approverBlocks, `["Bea", 111]`, `["Ana", 222]`, 1),
		threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if !old.SameSecret(same, "team-token", "backup-box") || len(Diff(old, same)) != 0 {
		t.Errorf("the same approvers in a new order: SameSecret false or diff %v", Diff(old, same))
	}
	next, err := loadBroker(e.writeAccess(t, strings.Replace(approverBlocks, `["Bea", 111]`, `["Cem"]`, 1),
		threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := old.ReloadFixed(next); err != nil {
		t.Errorf("ReloadFixed: %v", err)
	}
	if old.SameSecret(next, "team-token", "backup-box") {
		t.Error("SameSecret is true for a row whose approvers changed")
	}
	if !old.SameSecret(next, "team-token", "laptop") {
		t.Error("SameSecret is false for the laptop row, which did not change")
	}
	var lines []string
	for _, c := range Diff(old, next) {
		lines = append(lines, c.String())
	}
	want := `⚠ secret "team-token" client "backup-box": approvers changed from "Ana" (111), "Bea" (222) to "Cem" (333) (access "server-team")`
	if len(lines) != 1 || lines[0] != want {
		t.Errorf("diff:\n%s\nwant:\n%s", strings.Join(lines, "\n"), want)
	}
	// Removing the key: every approver, also a change.
	all, err := loadBroker(e.writeAccess(t, strings.Replace(approverBlocks, "approvers = [\"Bea\", 111]\n", "", 1),
		threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if d := Diff(old, all); len(d) != 1 || !d[0].Widens || !strings.Contains(d[0].Text, `to every approver`) {
		t.Errorf("diff %v; want one ⚠ line to every approver", d)
	}
}
