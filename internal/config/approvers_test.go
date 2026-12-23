package config

// Tests of more than one approver: [telegram] user_ids and names (issue
// #249). All IDs are made up.

import (
	"fmt"
	"html"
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

// TestDiffApprovers: config-diff marks an added approver (it widens
// access), a removed one and another first one with ⚠, each with the name
// and the user ID; a new name does not widen. One approver keeps its
// line. The pullgate recipe knows these lines (contrib/pullgate/lib.sh).
func TestDiffApprovers(t *testing.T) {
	two := edit{oneApprover, "user_ids = [123456789, 223456789]\nnotice_chat_id = -1001234567890"}
	named := edit{oneApprover, "user_ids = [123456789, 223456789]\nnames = [\"Ana\", \"Bea\"]\nnotice_chat_id = -1001234567890"}
	oneNamed := edit{oneApprover, "user_ids = [123456789]\nnames = [\"Ana\"]\nnotice_chat_id = -1001234567890"}
	const ids, names = "[123456789, 223456789]", `["Ana", "Bea"]`
	for _, tc := range []struct {
		c      diffCase
		widens bool
	}{
		{diffCase{name: "added", old: []edit{{oneApprover, oneApprover + "\nnotice_chat_id = -1001234567890"}},
			new:  []edit{{oneApprover, "user_ids = [123456789, 223456789]"}},
			want: "[telegram] user_ids: new approver 223456789; this person can approve every request"}, true},
		{diffCase{name: "added to two", old: []edit{two},
			new:  []edit{{"223456789]", "223456789, 323456789]"}},
			want: "[telegram] user_ids: new approver 323456789"}, true},
		{diffCase{name: "removed", old: []edit{two},
			new: []edit{{"[123456789, 223456789]", "[223456789]"}}, want: "[telegram] user_ids: approver 123456789 removed"}, true},
		{diffCase{name: "the first removed", old: []edit{named},
			new: []edit{{ids, "[223456789]"}, {names, `["Bea"]`}},
			want: `[telegram] user_ids: the first approver is now "Bea" (223456789), not "Ana" (123456789); ` +
				"only the first can end all grants with one tap"}, true},
		{diffCase{name: "added with a name", old: []edit{named},
			new:  []edit{{ids, "[123456789, 223456789, 323456789]"}, {names, `["Ana", "Bea", "Eva"]`}},
			want: `[telegram] user_ids: new approver "Eva" (323456789); this person can approve every request`}, true},
		{diffCase{name: "removed with a name", old: []edit{named},
			new:  []edit{{ids, "[123456789]"}, {names, `["Ana"]`}},
			want: `[telegram] user_ids: approver "Bea" (223456789) removed`}, true},
		{diffCase{name: "one changed with a name", old: []edit{oneNamed},
			new: []edit{{"[123456789]", "[223456789]"}, {`["Ana"]`, `["Bea"]`}},
			want: `[telegram] user_ids: the approver changed from "Ana" (123456789) to "Bea" (223456789); ` +
				"this person can approve every request"}, true},
		{diffCase{name: "renamed", old: []edit{named}, new: []edit{{names, `["Ana", "Eva"]`}},
			want: `[telegram] names: approver 223456789 is shown as "Eva", not "Bea"`}, false},
		{diffCase{name: "no names any more", old: []edit{named}, new: []edit{{"names = " + names + "\n", ""}},
			want: `[telegram] names: approver 223456789 has no name now (was "Bea")`}, true},
		{diffCase{name: "the name of a person who left", old: []edit{named},
			new:  []edit{{ids, "[123456789, 323456789]"}, {names, `["Ana", "bea"]`}},
			want: `[telegram] names: "bea" is now approver 323456789, not 223456789`}, true},
		{diffCase{name: "an invisible letter", old: []edit{named},
			new:  []edit{{ids, "[123456789, 223456789, 323456789]"}, {names, "[\"Ana\", \"Bea\", \"Bea\u3164a\"]"}},
			want: "[telegram] names: the name of approver 323456789 has spaces or letters that do not show"}, true},
		{diffCase{name: "two spaces", old: []edit{named}, new: []edit{{names, `["Ana", "Bea  B"]`}},
			want: "[telegram] names: the name of approver 223456789 has spaces or letters that do not show"}, true},
		{diffCase{name: "an old name with two spaces, next to the same one with one",
			old:  []edit{named, {names, `["Ana", "Bea  B"]`}},
			new:  []edit{{ids, "[123456789, 223456789, 323456789]"}, {`"Bea  B"]`, `"Bea  B", "Bea B"]`}},
			want: "[telegram] names: the name of approver 223456789 has spaces or letters that do not show"}, true},
		{diffCase{name: "the name of a person who left, with two spaces", old: []edit{named, {names, `["Ana", "Bea  B"]`}},
			new:  []edit{{ids, "[123456789, 323456789]"}, {`"Bea  B"`, `"Bea B"`}},
			want: `[telegram] names: "Bea B" is now approver 323456789, not 223456789`}, true},
		{diffCase{name: "the notices still go to a person who left", old: []edit{named, {"-1001234567890", "223456789"}},
			new:  []edit{{ids, "[123456789]"}, {names, `["Ana"]`}},
			want: `[telegram] notice_chat_id: the notices still go to "Bea" (223456789), who is no approver now`}, true},
		{diffCase{name: "the name of the only approver", old: []edit{oneNamed}, new: []edit{{"[123456789]", "[223456789]"}},
			want: `[telegram] names: "Ana" is now approver 223456789, not 123456789`}, true},
		{diffCase{name: "named", old: []edit{two},
			new:  []edit{{"notice_chat_id", "names = [\"Ana\", \"Bea\"]\nnotice_chat_id"}},
			want: `[telegram] names: approver 223456789 gets the name "Bea"`}, true},
		{diffCase{name: "another first one", old: []edit{two},
			new:  []edit{{ids, "[223456789, 123456789]"}},
			want: "[telegram] user_ids: the first approver is now 223456789, not 123456789"}, true},
		{diffCase{name: "new order", old: []edit{two, {"223456789]", "223456789, 323456789]"}},
			new:  []edit{{"223456789, 323456789]", "323456789, 223456789]"}},
			want: "[telegram] user_ids: the same approvers in another order; the first one stays"}, false},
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
	// A new person cannot approve what a block keeps for others: the line
	// names the blocks, at most 3.
	block := func(name, client string) string {
		return "\n[access." + name + "]\nclients = [\"" + client + "\"]\nask = \"always\"\napprovers = [\"Ana\"]\n"
	}
	clients := ""
	for i := range byte(4) {
		clients += fmt.Sprintf("[client.c%d]\npin = %q\n\n", i+1, Pin{i + 50})
	}
	uses := func(list string) string {
		return "\n[secret.blocks]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\naccess = [" + list + "]\n\n"
	}
	add := []edit{{ids, "[123456789, 223456789, 323456789]"}, {names, `["Ana", "Bea", "Eva"]`}}
	addAlso := append(slices.Clone(add), edit{`approvers = ["Ana"]`, `approvers = ["Ana", "Eva"]`})
	for _, tc := range []struct {
		name, blocks string
		new          []edit
		want         string
	}{
		{"one block", block("one", "laptop") + uses(`"one"`), add, `every request, but not of access "one"`},
		{"many blocks", block("a", "laptop") + block("b", "c1") + block("c", "c2") + block("d", "c3") + block("e", "c4") +
			uses(`"a", "b", "c", "d", "e"`), add, `every request, but not of access "a", "b", "c" and 2 more`},
		// A block that no section lists keeps nobody out.
		{"a block that is not used", block("one", "laptop"), add, "this person can approve every request"},
		// The same commit lets the new person approve the block.
		{"the block changes too", block("one", "laptop") + uses(`"one"`), addAlso, "this person can approve every request"},
	} {
		changes := (diffCase{name: tc.name, old: []edit{named, {"[client.laptop]", tc.blocks + clients + "[client.laptop]"}}, new: tc.new}).run(t)
		got, ok := findChange(changes, `[telegram] user_ids: new approver "Eva" (323456789)`)
		if !ok || !strings.HasSuffix(got.Text, tc.want) {
			t.Errorf("%s: changes:\n%s\nwant a line that ends with %q", tc.name, diffText(changes), tc.want)
		}
	}
	// The same list in the same order is no change.
	if changes := (diffCase{name: "same", old: []edit{two}}).run(t); len(changes) != 0 {
		t.Errorf("changes %s, want none", diffText(changes))
	}
}

// TestButNotOf: the line of a new approver fits in the head of a pullgate
// question, however long the names of the blocks are, and always has the
// right number of blocks.
func TestButNotOf(t *testing.T) {
	const line = `[telegram] user_ids: new approver "Bea-Beatrice-Be" (2234567890); this person can approve every request`
	long := func(c string) string { return strings.Repeat(c, MaxNameLen) }
	for _, tc := range []struct {
		blocks []string
		want   string
	}{
		{nil, ""},
		{[]string{"a"}, `, but not of access "a"`},
		{[]string{"a", "b", "c"}, `, but not of access "a", "b", "c"`},
		{[]string{"a", "b", "c", "d"}, `, but not of access "a", "b", "c" and 1 more`},
		{[]string{"ana-laptop-home", "ana-phone-home", "ana-server-home"}, `, but not of access "ana-laptop-home", "ana-phone-home" and 1 more`},
		{[]string{"a", long("b"), long("c")}, `, but not of access "a" and 2 more`},
		{[]string{long("a")}, ", but not of 1 access block"},
		{[]string{long("a"), long("b")}, ", but not of 2 access blocks"},
	} {
		b := &Broker{Access: map[string]Access{}}
		var used []Access
		for _, name := range tc.blocks {
			b.Access[name] = Access{Name: name, Approvers: []int64{1}}
			used = append(used, b.Access[name])
		}
		b.Secrets = map[string]Secret{"s": {Access: used}}
		got := butNotOf(b, 2, line)
		if got != tc.want {
			t.Errorf("%q: %q, want %q", tc.blocks, got, tc.want)
		}
		if n := len(html.EscapeString(line + got)); n > 205 {
			t.Errorf("%q: %d characters, too many for the question", tc.blocks, n)
		}
	}
}
