package config

import (
	"strings"
	"testing"
	"unicode"

	"github.com/code6x/nodkey/internal/claim"
)

// A [logins.*] section with a block, an item rule with the same block, and
// a second section.
const (
	loginsBlocks = "[access.web]\nclients = [\"laptop\"]\nask = \"always\"\n\n[logins.web]\nstore = \"vault\"\ncollection = \"" +
		testCol + "\"\naccess = [\"web\"]\n\n"
	loginsItemBlock = "[[logins.web.items]]\nid = \"" + testItem + "\"\naccess = [\"web\"]\n\n"
	loginsSecond    = "[logins.other]\nstore = \"vault\"\ncollection = \"" + testCol2 + "\"\naccess = [\"web\"]\n\n"
)

// TestDiffNewSections: the lines of a new section say what decides about
// the access: a person reads them before the change is applied. want are
// parts of marked lines.
func TestDiffNewSections(t *testing.T) {
	entry := "[secret.ci-one]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\n" +
		"clients = [\"laptop\"]\nask = \"always\"\n\n"
	never := "[secret.ci-one]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\n" +
		"clients = [\"laptop\"]\nask = \"never\"\nnotify = false\n\n"
	block := func(name, rest string) string {
		return "[access." + name + "]\nclients = [\"laptop\"]\n" + rest + "\n\n"
	}
	blockSecret := "[secret.ci-one]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\naccess = [\"a\"]\n\n" //nolint:gosec // G101: a config section, not a secret.
	add := func(text string) edit { return edit{"[key.deploy]", text + "[key.deploy]"} }
	itemRule := "[[logins.web.items]]\nid = \"" + testItem2 + "\"\nclients = [\"backup-box\"]\nask = \"always\"\n"
	for _, c := range []struct {
		diffCase
		wants []string
	}{
		{diffCase{name: "the pin of a client", new: []edit{{"[client.laptop]", "[client.new-box]\npin = \"" + Pin{9}.String() + "\"\n\n[client.laptop]"}}},
			[]string{`client "new-box": new client, pin ` + Pin{9}.String()}},
		{diffCase{name: "the file of a key", old: []edit{{"[key.deploy]", "[key.prod]"}}, new: []edit{{"[key.prod]", "[key.ci]"}}},
			[]string{`SSH key "ci": new key, file "`, `/ssh-deploy", hosts "web-1" "web-2", ask = `}},
		{diffCase{name: "the host key of a host, and its old name", hosts: func(e *brokerEnv) []string {
			return append(e.hostLines("web-1", "web-2"), knownHostsLine("staging", e.hosts["db-1"]))
		}, new: []edit{{`hosts = ["db-1"]`, `hosts = ["web-1"]`}}},
			[]string{`known_hosts: new host "staging", host key SHA256:`, `, the host key of "db-1" before`}},
		{diffCase{name: "the limits of standing grants", new: []edit{{"[client.laptop]", "[standing]\nmax_days = 366\n\n[client.laptop]"}}},
			[]string{`standing grants are allowed, max_days 366, max_window `, `, warn_days 7, summary "Mon 09:00"`}},
		{diffCase{name: "the warning and the summary of standing grants", new: []edit{{"[client.laptop]", "[standing]\nwarn_days = 1\nsummary = \"sun 23:30\"\n\n[client.laptop]"}}},
			[]string{`, warn_days 1, summary "Sun 23:30"`}},
		{diffCase{name: "a never rule", new: []edit{add(never)}}, []string{`ask = "never", with notify false, max_per_day no limit, hours any time`}},
		{diffCase{name: "the approvers of a row", old: []edit{threeApprovers}, new: []edit{add(block("a", "approvers = [\"Bea\"]\nask = \"always\"") + blockSecret)}},
			[]string{`client "laptop" may now ask for it (access "a"), ask = "always", by "Bea" (222), 1 tap`}},
		{diffCase{name: "the approvers of a never row", old: []edit{threeApprovers}, new: []edit{add(block("a", "approvers = [\"Bea\"]\nask = \"never\"") + blockSecret)}},
			[]string{`(access "a"), ask = "never", by "Bea" (222), 1 tap`}},
		{diffCase{name: "every approver of a row", old: []edit{threeApprovers}, new: []edit{add(block("a", "required_approvals = 2\nask = \"always\"") + blockSecret)}},
			[]string{`, by every approver, 2 taps`}},
		// The rule of an entry wins over the rule of its project, so
		// without the entry the project's rule applies.
		{diffCase{name: "an entry of a project removed", old: []edit{add(entry), addProject(projectTOML)}, new: []edit{{entry, ""}}},
			[]string{`secret "ci-one": removed; when its item is in a [project.*], the project's rule, or the rule of its one other entry, applies to it now`}},
		{diffCase{name: "an entry of a project gets another store", old: []edit{add(entry), addProject(projectTOML)}, new: []edit{{"[secret.ci-one]\nstore = \"main\"", "[secret.ci-one]\nstore = \"vault\""}}},
			[]string{`secret "ci-one": when the old item is in a [project.*], the project's rule applies to it now`}},
		{diffCase{name: "the host key of another host", hosts: func(e *brokerEnv) []string {
			return append(e.hostLines("web-1"), knownHostsLine("web-2", e.hosts["db-1"]))
		}, new: []edit{{`hosts = ["db-1"]`, `hosts = ["web-1"]`}}},
			[]string{`known_hosts: host "web-2" has a new host key SHA256:`, `, the host key of "db-1" before`}},
		{diffCase{name: "one of two entries removed", old: []edit{add(entry + strings.Replace(entry, "ci-one", "ci-two", 1)), addProject(projectTOML)},
			new: []edit{{entry, ""}}}, []string{`secret "ci-one": removed; when its item`}},
		{diffCase{name: "a client of a never rule", old: []edit{add(never)}, new: []edit{{never, strings.Replace(never, "laptop", "backup-box", 1)}}},
			[]string{`secret "ci-one": client "backup-box" may now ask for it, with NO tap`}},
		{diffCase{name: "an entry of a project gets another item", old: []edit{add(entry), addProject(projectTOML)}, new: []edit{{"0000aaaabbbb", "0000aaaacccc"}}},
			[]string{`secret "ci-one": when the old item is in a [project.*], the project's rule applies to it now`}},
		{diffCase{name: "the clients of an item rule", new: []edit{addLoginsEdit(loginsTOML)}},
			[]string{`has its own rule: ask = "always", for client "backup-box"`}},
		{diffCase{name: "the clients after an item rule", old: []edit{addLoginsEdit(loginsTOML)}, new: []edit{{itemRule, ""}}},
			[]string{`its own rule is removed; the collection's rule applies now: `, `, for client "laptop"`}},
		// An item's own rule also denies the item in another collection.
		{diffCase{name: "an item rule with the rows of its collection removed", old: []edit{addLoginsEdit(loginsBlocks + loginsItemBlock + "[key.deploy]")},
			new: []edit{{loginsItemBlock, ""}}}, []string{`its own rule is removed; the rule of its collection, also of another [logins.*], applies now`}},
		{diffCase{name: "one of two collections removed", old: []edit{addLoginsEdit(loginsBlocks + loginsSecond + "[key.deploy]")},
			new: []edit{{loginsSecond, ""}}}, []string{`logins "other": removed; an item that is also in the collection of another [logins.*]`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			changes := c.run(t)
			for _, want := range c.wants {
				if got, ok := findChange(changes, want); !ok || !got.Widens {
					t.Errorf("no marked change with %q; the diff:\n%s", want, diffText(changes))
				}
			}
		})
	}
	// Without a project, or with a new name for the same entry, the item
	// falls back to nothing: a plain line.
	for _, c := range []diffCase{
		{name: "no project", old: []edit{add(entry)}, new: []edit{{entry, ""}}},
		{name: "another name", old: []edit{add(entry), addProject(projectTOML)}, new: []edit{{"[secret.ci-one]", "[secret.ci-two]"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			changes := c.run(t)
			if got, ok := findChange(changes, `secret "ci-one": removed`); !ok || got.Widens || strings.Contains(got.Text, "project") {
				t.Errorf("the diff:\n%s", diffText(changes))
			}
		})
	}
}

// TestDiffLoginsConflict: an item that two [logins.*] sections have is
// denied. A line about a changed collection or store says what happens to
// such an item (issue #311), and says nothing of it with one section. The
// broker's side of it is in TestLoginChangedSection.
func TestDiffLoginsConflict(t *testing.T) {
	const (
		col3       = "33333333-3333-4333-8333-333333333333"
		collection = `; an item of the old one that another [logins.*] has too can get the rule of that one now, ` +
			`unless this section still has it or a rule for it; an item of the new one that another has too is denied`
		store = `; an item that another [logins.*] has too is denied`
	)
	vault := func(name string) Store { return Store{Name: name, Type: StoreBW} }
	section := func(name, store, col string) Logins {
		return Logins{Name: name, Store: store, Collection: col, Clients: []string{"laptop"}, Rule: Rule{Ask: AskAlways}}
	}
	cfg := func(ls ...Logins) *Broker {
		b := reloadBase()
		b.Stores = map[string]Store{"vault": vault("vault"), "vault2": vault("vault2")}
		b.Logins = make(map[string]Logins)
		for _, l := range ls {
			b.Logins[l.Name] = l
		}
		return b
	}
	old, other := section("web", "vault", testCol), section("other", "vault", testCol2)
	for _, c := range []struct {
		name  string
		next  Logins
		lines []string // the lines with a second section, by their end
	}{
		{"another collection", section("web", "vault", col3), []string{collection}},
		{"another store", section("web", "vault2", testCol), []string{store}},
		{"both", section("web", "vault2", col3), []string{"", collection}},
	} {
		for _, second := range []bool{true, false} {
			a, b := cfg(old), cfg(c.next)
			if second {
				a, b = cfg(old, other), cfg(c.next, other)
			}
			changes := Diff(a, b)
			if len(changes) != len(c.lines) {
				t.Fatalf("%s: the diff:\n%s", c.name, diffText(changes))
			}
			for i, end := range c.lines {
				got := changes[i]
				if !got.Widens || !strings.HasPrefix(got.Text, `logins "web": now other logins: `) {
					t.Errorf("%s: %s", c.name, got)
				}
				if has := strings.Contains(got.Text, "another"); has != (second && end != "") || second && !strings.HasSuffix(got.Text, end) {
					t.Errorf("%s, a second section: %t: %s", c.name, second, got)
				}
			}
		}
	}
}

// TestDiffLoginsItemRuleRemoved: an item with a rule in one section can be
// in the collection of another one only. Without the rule, that one opens
// it, so the line does not name only the rule of its own section.
func TestDiffLoginsItemRuleRemoved(t *testing.T) {
	const end = `; when only another [logins.*] has the item in its collection, the rule of that one applies`
	rule := Rule{Ask: AskAlways}
	cfg := func(item, second bool) *Broker {
		b := reloadBase()
		b.Stores = map[string]Store{"vault": {Name: "vault", Type: StoreBW}}
		web := Logins{Name: "web", Store: "vault", Collection: testCol, Clients: []string{"laptop"}, Rule: rule}
		if item {
			web.Items = map[string]LoginItemRule{testItem: {ID: testItem, Clients: []string{"laptop"}, Rule: rule}}
		}
		b.Logins = map[string]Logins{"web": web}
		if second {
			b.Logins["other"] = Logins{Name: "other", Store: "vault", Collection: testCol2, Clients: []string{"laptop"}, Rule: rule}
		}
		return b
	}
	for _, second := range []bool{true, false} {
		changes := Diff(cfg(true, second), cfg(false, second))
		if len(changes) != 1 || !changes[0].Widens || strings.HasSuffix(changes[0].Text, end) != second ||
			!strings.Contains(changes[0].Text, "its own rule is removed; the collection's rule applies now: ") {
			t.Errorf("a second section: %t; the diff:\n%s", second, diffText(changes))
		}
	}
}

// TestDiffPathsDiffer: two paths that differ never give the same line, also
// after claim.Line, which every line passes. The owner decides on this
// text which program runs, and which file is read.
func TestDiffPathsDiffer(t *testing.T) {
	paths := []string{"/a/get key", "/a/get  key", "/a/get   key", "/a/get\u00a0key", "/a/get\u200bkey", "/a/getkey",
		"/a/get key\ufe0f", `/a/get\x20key`, `/a/get \x20key`, "/a/g\u0435t key", "/a/get key "}
	set := func(f func(*Broker, string)) func(string) *Broker {
		return func(p string) *Broker {
			b := reloadBase()
			f(b, p)
			return b
		}
	}
	store := func(st Store, f func(*Store, string)) func(string) *Broker {
		return set(func(b *Broker, p string) {
			f(&st, p)
			b.Stores["x"] = st
		})
	}
	sops := Store{Name: "x", Type: StoreSOPS, Program: "/p", File: "/f", AgeKeyFile: "/k"}
	command := Store{Name: "x", Type: StoreCommand, Program: "/p", Args: []string{IDArg}, TokenFile: "/t", TokenEnv: "T"}
	ascii := func(s string) string { // what is left when only ASCII is sure to be read
		return strings.Map(func(r rune) rune {
			if r > unicode.MaxASCII {
				return '?'
			}
			return r
		}, s)
	}
	line := func(old, next *Broker) string {
		changes := Diff(old, next)
		if len(changes) == 0 || !changes[0].Widens {
			t.Fatalf("the diff:\n%s", diffText(changes))
		}
		return ascii(claim.Line(changes[0].Text, 2000))
	}
	for name, c := range map[string]struct {
		with  func(string) *Broker
		isNew bool // the lines of a new section show the path too
	}{
		"sops program":          {store(sops, func(s *Store, p string) { s.Program = p }), true},
		"sops file":             {store(sops, func(s *Store, p string) { s.File = p }), true},
		"sops age_key_file":     {store(sops, func(s *Store, p string) { s.AgeKeyFile = p }), true},
		"command program":       {store(command, func(s *Store, p string) { s.Program = p }), true},
		"command token_file":    {store(command, func(s *Store, p string) { s.TokenFile = p }), true},
		"bws program":           {store(Store{Name: "x", Type: StoreBWS}, func(s *Store, p string) { s.Program = p }), false},
		"bw password_file":      {store(Store{Name: "x", Type: StoreBW}, func(s *Store, p string) { s.PasswordFile = p }), false},
		"tls_key":               {set(func(b *Broker, p string) { b.TLSKey = p }), false},
		"audit_log":             {set(func(b *Broker, p string) { b.AuditLog = p }), false},
		"known_hosts":           {set(func(b *Broker, p string) { b.KnownHostsFile = p }), false},
		"[telegram] token_file": {set(func(b *Broker, p string) { b.Telegram.TokenFile = p }), false},
		"[ntfy] token_file":     {set(func(b *Broker, p string) { b.Ntfy = &Ntfy{TokenFile: p} }), false},
		"SSH key file": {set(func(b *Broker, p string) {
			b.Keys["x"] = Key{Name: "x", File: p, Clients: []string{"laptop"}, Rule: Rule{Ask: AskAlways}}
		}), true},
	} {
		seen := make(map[string]string)
		for _, p := range paths {
			if c.isNew {
				got := line(reloadBase(), c.with(p))
				if other, ok := seen[got]; ok {
					t.Errorf("%s: a new section with %q or %q: the same line %s", name, p, other, got)
				}
				seen[got] = p
			}
			for _, n := range paths {
				if p == n {
					continue
				}
				got := line(c.with(p), c.with(n))
				_, rest, _ := strings.Cut(got, " changed from ")
				if a, b, ok := strings.Cut(rest, " to "); !ok || a == b {
					t.Errorf("%s: %q to %q: %s", name, p, n, got)
				}
			}
		}
	}
}

// TestDiffFieldsDiffer: two fields of a 1Password item that differ never
// give the same line, also after claim.Line, which every line passes
// (issue #311).
func TestDiffFieldsDiffer(t *testing.T) {
	fields := []string{"api key", "api  key", "api   key", " api key", "  api key", "api key ", "api key  ",
		"api\u00a0key", "api\u200bkey", "api key\ufe0f", "api\u3164key", `api\x20key`, `api \x20key`, `api\u00a0key`,
		"caf\u00e9", "cafe\u0301", "a\u0440i key", "a\u0301\u0301\u0301\u0301\u0301\u0301", "a\u0301\u0301\u0301\u0301\u0301\u0301\u0301",
		`x" ("y`, "\ufffd", "password"}
	cfg := func(f string) *Broker {
		if !validField(f) {
			t.Fatalf("%q is no valid field", f)
		}
		b := reloadBase()
		b.Stores = map[string]Store{"op": {Name: "op", Type: StoreOnePassword}}
		b.Secrets = map[string]Secret{"token": {Name: "token", Store: "op", ID: "abcdefghijklmnopqrstuvwxyz", Field: f,
			Clients: []string{"laptop"}, Rule: Rule{Ask: AskAlways}}}
		return b
	}
	none := cfg("x")
	none.Secrets = nil
	line := func(old, next *Broker) string {
		changes := Diff(old, next)
		if len(changes) == 0 || !changes[0].Widens {
			t.Fatalf("the diff:\n%s", diffText(changes))
		}
		return claim.Line(changes[0].Text, 2000)
	}
	ascii := func(s string) string { // what is left when only ASCII is sure to be read
		return strings.Map(func(r rune) rune {
			if r > unicode.MaxASCII {
				return '?'
			}
			return r
		}, s)
	}
	seen := make(map[string]string)
	for _, f := range fields {
		got := ascii(line(none, cfg(f)))
		if other, ok := seen[got]; ok {
			t.Errorf("a new secret with the field %q or %q: the same line %s", f, other, got)
		}
		seen[got] = f
		for _, g := range fields {
			if f == g {
				continue
			}
			text := ascii(line(cfg(f), cfg(g)))
			a, rest, ok := strings.Cut(strings.TrimPrefix(text, `secret "token": now another item: field changed from `), " to ")
			if b, _, ok2 := strings.Cut(rest, ", item "); !ok || !ok2 || a == b {
				t.Errorf("the field %q to %q: %s", f, g, text)
			}
		}
	}
	for f, want := range map[string]string{
		"api key":                  `"api key"`,
		"api  key":                 `"api \x20key"`,
		"api\u00a0key":             `"api\u00a0key"`,
		"\u043a\u043b\u044e\u0447": "\"\u043a\u043b\u044e\u0447\" (" + `"\u043a\u043b\u044e\u0447")`,
	} {
		if got := fieldText(f); got != want {
			t.Errorf("fieldText(%q) = %s, want %s", f, got, want)
		}
	}
}
