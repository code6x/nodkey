package config

// Tests of request_chat_id on an [access.*] block (issue #265). The
// approvers and the chat IDs are made up.

import (
	"strings"
	"testing"
)

// chatBlocks are approverBlocks, and the team block has a request chat.
var chatBlocks = strings.Replace(approverBlocks, "approvers = [\"Bea\", 111]\n",
	"approvers = [\"Bea\", 111]\nrequest_chat_id = -1001234567890\n", 1)

// TestRequestChat: the key reaches the block and its rows; a block
// without it has 0.
func TestRequestChat(t *testing.T) {
	e := newBrokerEnv(t)
	b, err := loadBroker(e.writeAccess(t, chatBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Access["server-team"].RequestChatID; got != -1001234567890 {
		t.Errorf("server-team request chat %d", got)
	}
	if r, ok := b.Secrets["team-token"].Row("backup-box"); !ok || r.RequestChatID != -1001234567890 {
		t.Errorf("backup-box row %+v; want the request chat", r)
	}
	if r, _ := b.Secrets["team-token"].Row("laptop"); r.RequestChatID != 0 {
		t.Errorf("a block without request_chat_id has %d", r.RequestChatID)
	}
	if got := b.RequestChats(); len(got) != 1 || got["server-team"] != -1001234567890 {
		t.Errorf("RequestChats %v", got)
	}
}

// TestRequestChatErrors: each error names the block and the key, and
// says how to fix it.
func TestRequestChatErrors(t *testing.T) {
	block := func(id string) string {
		return "\n[access.a]\nclients = [\"laptop\"]\nrequest_chat_id = " + id + "\nask = \"always\"\n"
	}
	for _, tc := range []struct {
		name, extra, want string
		edits             []edit
	}{
		{"a user ID", block("123456789"), "[access.a] request_chat_id: 123456789 is not the chat ID of a supergroup; " +
			"a supergroup ID starts with -100", nil},
		{"a basic group ID", block("-123456789"), "[access.a] request_chat_id: -123456789 is not the chat ID of a supergroup", nil},
		{"zero", block("0"), "[access.a] request_chat_id: 0 is not the chat ID of a supergroup", nil},
		{"-100 alone", block("-1000000000000"), "is not the chat ID of a supergroup", nil},
		{"too large", block("-9223372036854775808"), "is not the chat ID of a supergroup", nil},
		{"ntfy", block("-1001234567890"), "[access.a] request_chat_id: needs [telegram]; ntfy cannot tell who tapped",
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
}

// TestRequestChatReload: a change of a row's request chat changes the
// row (the grants end, the waiting requests are denied), config-diff
// marks a new or changed chat with ⚠, and a change on a block of a
// logins section needs a restart.
func TestRequestChatReload(t *testing.T) {
	e := newBrokerEnv(t)
	old, err := loadBroker(e.writeAccess(t, approverBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	withChat, err := loadBroker(e.writeAccess(t, chatBlocks, threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := old.ReloadFixed(withChat); err != nil {
		t.Errorf("ReloadFixed: %v", err)
	}
	if old.SameSecret(withChat, "team-token", "backup-box") {
		t.Error("SameSecret is true for a row whose request chat is new")
	}
	if !old.SameSecret(withChat, "team-token", "laptop") {
		t.Error("SameSecret is false for the laptop row, which did not change")
	}
	d := Diff(old, withChat)
	want := `⚠ secret "team-token" client "backup-box": request chat changed from private chats to ` +
		`group chat -1001234567890 (access "server-team")`
	if len(d) != 1 || d[0].String() != want {
		t.Errorf("diff %v\nwant:\n%s", d, want)
	}
	other, err := loadBroker(e.writeAccess(t, strings.Replace(chatBlocks, "-1001234567890", "-1009876543210", 1),
		threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	if d := Diff(withChat, other); len(d) != 1 || !d[0].Widens || !strings.Contains(d[0].Text, "group chat -1009876543210") {
		t.Errorf("diff of another chat %v; want one ⚠ line", d)
	}
	if withChat.SameSecret(other, "team-token", "backup-box") {
		t.Error("SameSecret is true for a row whose request chat changed")
	}
	// Back to private chats: a change, without ⚠.
	if d := Diff(withChat, old); len(d) != 1 || d[0].Widens || !strings.Contains(d[0].Text, "to private chats") {
		t.Errorf("diff back to private chats %v", d)
	}
	// A new row with a request chat gets its own ⚠ line.
	noTeam, err := loadBroker(e.writeAccess(t, strings.Replace(chatBlocks, `access = ["ana-laptop", "server-team"]`,
		`access = ["ana-laptop"]`, 1), threeApprovers), "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range Diff(noTeam, withChat) {
		if c.Widens && strings.Contains(c.Text, "requests go to the group chat -1001234567890") {
			found = true
		}
	}
	if !found {
		t.Errorf("diff of a new row with a chat %v", Diff(noTeam, withChat))
	}

	// A logins row: a change of its request chat needs a restart.
	logins := "\n[access.web]\nclients = [\"laptop\"]\nask = \"always\"\n[logins.web]\nstore = \"vault\"\n" +
		"collection = \"22222222-2222-2222-2222-222222222222\"\naccess = [\"web\"]\n"
	lold, err := loadBroker(e.writeAccess(t, logins), "")
	if err != nil {
		t.Fatal(err)
	}
	lnew, err := loadBroker(e.writeAccess(t, strings.Replace(logins, "ask = \"always\"",
		"ask = \"always\"\nrequest_chat_id = -1001234567890", 1)), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := lold.ReloadFixed(lnew); err == nil || !strings.Contains(err.Error(), "restart the broker") {
		t.Errorf("ReloadFixed of a logins block with a new request chat: %v; want a restart", err)
	}
}
