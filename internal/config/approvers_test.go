package config

// Tests of more than one approver: [telegram] user_ids and names (issue
// #249). All IDs are made up.

import (
	"slices"
	"strings"
	"testing"
)

const oneApprover = "user_id = 123456789"

// TestLoadBrokerApprovers: user_ids is the list of approvers, in the
// order of the file; user_id is still the short form of one.
func TestLoadBrokerApprovers(t *testing.T) {
	e := newBrokerEnv(t)
	b, err := LoadBroker(e.write(t, edit{oneApprover,
		"user_ids = [123456789, 223456789]\nnotice_chat_id = -1001234567890\nnames = [\"Ana\", \"Bea Ö\"]"}))
	if err != nil {
		t.Fatal(err)
	}
	tg := b.Telegram
	if !slices.Equal(tg.Approvers(), []int64{123456789, 223456789}) || tg.UserID != 123456789 ||
		tg.NoticeChatID != -1001234567890 {
		t.Errorf("approvers %v, user_id %d, notice chat %d", tg.Approvers(), tg.UserID, tg.NoticeChatID)
	}
	if tg.ApproverName(223456789) != "Bea Ö" || tg.ApproverName(123456789) != "Ana" || tg.ApproverName(5) != "5" {
		t.Errorf("names %q and %q", tg.ApproverName(223456789), tg.ApproverName(123456789))
	}

	// One approver: as before, with no list, and the notice chat is the
	// approver's chat.
	b, err = LoadBroker(e.write(t))
	if err != nil {
		t.Fatal(err)
	}
	if b.Telegram.List != nil || !slices.Equal(b.Telegram.Approvers(), []int64{123456789}) ||
		b.Telegram.NoticeChatID != 123456789 {
		t.Errorf("one approver: %+v", b.Telegram)
	}
	// A list of one needs no notice_chat_id.
	b, err = LoadBroker(e.write(t, edit{oneApprover, "user_ids = [123456789]"}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(b.Telegram.Approvers(), []int64{123456789}) || b.Telegram.NoticeChatID != 123456789 {
		t.Errorf("a list of one: %+v", b.Telegram)
	}
}

// TestLoadBrokerApproverErrors: each error names the key, says the reason
// first, and how to fix it.
func TestLoadBrokerApproverErrors(t *testing.T) {
	notice := "\nnotice_chat_id = -1001234567890"
	eleven := "user_ids = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]"
	for _, tc := range []struct{ name, set, want string }{
		{"both keys", oneApprover + "\nuser_ids = [223456789]",
			"[telegram] user_ids: is set, and so is user_id; set only one of them"},
		{"empty list", "user_ids = []", "[telegram] user_ids: is empty; list the Telegram user ID of each approver"},
		{"duplicate", "user_ids = [123456789, 223456789, 123456789]" + notice,
			"[telegram] user_ids: user ID 123456789 is listed twice; remove one"},
		{"zero", "user_ids = [123456789, 0]" + notice, "[telegram] user_ids: item 2 must be more than 0"},
		{"negative", "user_ids = [-5]", "[telegram] user_ids: item 1 must be more than 0"},
		{"more than 10", eleven + notice, "[telegram] user_ids: has 11 user IDs; at most 10 are allowed"},
		{"two without notice_chat_id", "user_ids = [123456789, 223456789]",
			"[telegram] notice_chat_id: is missing; with two or more approvers in user_ids, set it"},
		{"not a list", `user_ids = "123456789"`, "incompatible types"},
		{"too few names", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Ana\"]",
			"[telegram] names: has 1 names, and user_ids has 2 user IDs; give one name for each user ID"},
		{"names with user_id", oneApprover + "\nnames = [\"Ana\"]", "[telegram] names: needs user_ids"},
		{"name you", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Ana\", \"You\"]",
			"[telegram] names: item 2 (the name of user ID 223456789) must be"},
		{"name with markup", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Ana\", \"<b>Bea</b>\"]",
			"[telegram] names: item 2 (the name of user ID 223456789) must be"},
		{"empty name", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"\", \"Bea\"]",
			"[telegram] names: item 1 (the name of user ID 123456789) must be"},
		{"name too long", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Ana\", \"" +
			strings.Repeat("a", 17) + "\"]", "[telegram] names: item 2 (the name of user ID 223456789) must be"},
		{"name of digits", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Ana\", \"123456789\"]",
			"[telegram] names: item 2 (the name of user ID 223456789) must be"},
		{"name you with a dot", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Ana\", \"you.\"]",
			"[telegram] names: item 2 (the name of user ID 223456789) must be"},
		{"name with a space at the end", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Ana\", \"you \"]",
			"[telegram] names: item 2 (the name of user ID 223456789) must be"},
		{"name outside the BMP", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Ana\", \"\U0001D400b\"]",
			"[telegram] names: item 2 (the name of user ID 223456789) must be"},
		{"same name twice", "user_ids = [123456789, 223456789]" + notice + "\nnames = [\"Bea\", \"bea\"]",
			"[telegram] names: items 1 and 2 are the same name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newBrokerEnv(t)
			b, err := LoadBroker(e.write(t, edit{oneApprover, tc.set}))
			if b != nil || err == nil {
				t.Fatalf("LoadBroker took it: %+v", b)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q, want %q", err, tc.want)
			}
		})
	}
}

// TestDiffApprovers: config-diff marks an added approver with ⚠ (it
// widens access); a removed approver and a new name do not widen. One
// approver keeps its line.
func TestDiffApprovers(t *testing.T) {
	two := edit{oneApprover, "user_ids = [123456789, 223456789]\nnotice_chat_id = -1001234567890"}
	for _, tc := range []struct {
		c      diffCase
		widens bool
	}{
		{diffCase{name: "added", old: []edit{{oneApprover, oneApprover + "\nnotice_chat_id = -1001234567890"}},
			new:  []edit{{oneApprover, "user_ids = [123456789, 223456789]"}},
			want: "[telegram] user_ids: approver 223456789 added; this person can approve every request"}, true},
		{diffCase{name: "added to two", old: []edit{two},
			new:  []edit{{"223456789]", "223456789, 323456789]"}},
			want: "[telegram] user_ids: approver 323456789 added"}, true},
		{diffCase{name: "removed", old: []edit{two},
			new: []edit{{"[123456789, 223456789]", "[223456789]"}}, want: "[telegram] user_ids: approver 123456789 removed"}, false},
		{diffCase{name: "named", old: []edit{two},
			new:  []edit{{"notice_chat_id", "names = [\"Ana\", \"Bea\"]\nnotice_chat_id"}},
			want: `[telegram] names: approver 223456789 is shown as "Bea", not "223456789"`}, false},
		{diffCase{name: "new order", old: []edit{two},
			new: []edit{{"[123456789, 223456789]", "[223456789, 123456789]"}}, want: "[telegram] user_ids: the same approvers in a new order"}, false},
		{diffCase{name: "same one, other key", new: []edit{{oneApprover, "user_ids = [123456789]"}},
			want: "[telegram] user_ids: the same approver, written as user_id or user_ids"}, false},
		{diffCase{name: "one changed", new: []edit{{oneApprover, "user_ids = [223456789]"}},
			want: "[telegram] user_ids: the approver changed from 123456789 to 223456789"}, true},
	} {
		t.Run(tc.c.name, func(t *testing.T) {
			changes := tc.c.run(t)
			got, ok := findChange(changes, tc.c.want)
			if !ok {
				t.Fatalf("no line %q in:\n%s", tc.c.want, diffText(changes))
			}
			if got.Widens != tc.widens || strings.HasPrefix(got.String(), "⚠ ") != tc.widens {
				t.Errorf("line %q: widens %v, want %v", got.String(), got.Widens, tc.widens)
			}
		})
	}
	// The same list in the same order is no change.
	if changes := (diffCase{name: "same", old: []edit{two}}).run(t); len(changes) != 0 {
		t.Errorf("changes %s, want none", diffText(changes))
	}
}
