package config

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// accessBase is added to the valid config by the tests of [access.*]
// blocks (issue #264): a client desktop, the blocks of the two-machine
// example, and the secret crm-read that both machines ask for.
const accessBase = `
[client.desktop]
pin = "{{pin desktop}}"

[access.laptop]
clients = ["laptop"]
ask = "always"

[access.desktop-nightly]
clients = ["desktop"]
ask = "never"
hours = "03:00-03:20"
max_per_day = 1

[secret.crm-read]
store = "vault"
id = "11111111-1111-1111-1111-111111111111"
access = ["laptop", "desktop-nightly"]
`

// writeAccess writes the valid config with accessBase and extra at the
// end, after the edits.
func (e *brokerEnv) writeAccess(t *testing.T, extra string, edits ...edit) string {
	t.Helper()
	path := e.write(t, edits...)
	data, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file.
	if err != nil {
		t.Fatal(err)
	}
	text := string(data) + strings.ReplaceAll(accessBase+extra, "{{pin desktop}}", testPin("desktop").String())
	return writeFile(t, e.dir, "broker.toml", text, 0o644)
}

// TestAccessTwoMachines is the example of issue #264: both clients ask
// for crm-read, and each gets its own rule from its own block.
func TestAccessTwoMachines(t *testing.T) {
	e := newBrokerEnv(t)
	b, err := loadBroker(e.writeAccess(t, ""), "")
	if err != nil {
		t.Fatal(err)
	}
	s := b.Secrets["crm-read"]
	laptop, ok1 := s.Row("laptop")
	desktop, ok2 := s.Row("desktop")
	if !ok1 || laptop.Access != "laptop" || laptop.Rule.Ask != AskAlways {
		t.Errorf("laptop row %+v, %v; want the block laptop with ask = always", laptop, ok1)
	}
	if !ok2 || desktop.Access != "desktop-nightly" || desktop.Rule.Ask != AskNever || desktop.Rule.MaxPerDay != 1 ||
		!slices.Equal(desktop.Clients, []string{"desktop"}) {
		t.Errorf("desktop row %+v, %v; want the block desktop-nightly with ask = never", desktop, ok2)
	}
	if _, ok := s.Row("backup-box"); ok {
		t.Error("backup-box has a row; it is in no block of the secret")
	}
	// A section with blocks is not in the warnings; the old form is.
	w := strings.Join(b.Warnings(), "\n")
	if strings.Contains(w, "[secret.crm-read]") || !strings.Contains(w, "[secret.github-token]: clients and the rule "+
		"keys on the section are deprecated") || !strings.Contains(w, "sealtap broker config-migrate") {
		t.Errorf("warnings:\n%s", w)
	}
}

// TestAccessErrors checks each error of the [access.*] blocks; each names
// the section and the key.
func TestAccessErrors(t *testing.T) {
	never2 := "\n[access.desktop-never2]\nclients = [\"desktop\"]\nask = \"never\"\n"
	laptopNever := "\n[access.laptop-never]\nclients = [\"laptop\"]\nask = \"never\"\n"
	logins := "\n[logins.web]\nstore = \"vault\"\ncollection = \"22222222-2222-2222-2222-222222222222\"\n"
	project := "\n[project.ci]\nstore = \"main\"\nproject = \"33333333-3333-3333-3333-333333333333\"\n"
	tests := []struct {
		name, extra string
		edits       []edit
		want        string
	}{
		{name: "unknown block", extra: "\n[secret.x]\nstore = \"main\"\nid = \"44444444-4444-4444-4444-444444444444\"\naccess = [\"nope\"]\n",
			want: "[secret.x] access: item 1 is not an [access.*] section"},
		{name: "unknown client", extra: "\n[access.a]\nclients = [\"nope\"]\nask = \"always\"\n",
			want: "[access.a] clients: item 1 is not a [client.*] section"},
		{name: "empty clients", extra: "\n[access.a]\nclients = []\nask = \"always\"\n",
			want: "[access.a] clients: is missing or empty"},
		{name: "no clients", extra: "\n[access.a]\nask = \"always\"\n",
			want: "[access.a] clients: is missing or empty"},
		{name: "duplicate clients", extra: "\n[access.a]\nclients = [\"laptop\", \"laptop\"]\nask = \"always\"\n",
			want: "[access.a] clients: item 2 is listed twice"},
		{name: "block listed twice", extra: "\n[secret.x]\nstore = \"main\"\nid = \"44444444-4444-4444-4444-444444444444\"\naccess = [\"laptop\", \"laptop\"]\n",
			want: "[secret.x] access: item 2 is listed twice"},
		{name: "empty access", extra: "\n[secret.x]\nstore = \"main\"\nid = \"44444444-4444-4444-4444-444444444444\"\naccess = []\n",
			want: "[secret.x] access: is empty"},
		{name: "client in two blocks of a section",
			extra: "\n[access.both]\nclients = [\"laptop\", \"backup-box\"]\nask = \"always\"\n" +
				"[secret.x]\nstore = \"main\"\nid = \"44444444-4444-4444-4444-444444444444\"\naccess = [\"laptop\", \"both\"]\n",
			want: "[secret.x] access: item 2: client laptop is also in [access.laptop]"},
		{name: "client in two blocks of a logins item",
			extra: "\n[access.both]\nclients = [\"laptop\", \"backup-box\"]\nask = \"always\"\n" + logins +
				"access = [\"laptop\"]\n[[logins.web.items]]\nid = \"55555555-5555-5555-5555-555555555555\"\naccess = [\"both\", \"laptop\"]\n",
			want: "[[logins.web.items]] number 1 access: item 2: client laptop is also in [access.both]"},
		{name: "old form and access", extra: "\n[secret.x]\nstore = \"main\"\nid = \"44444444-4444-4444-4444-444444444444\"\nclients = [\"laptop\"]\naccess = [\"laptop\"]\n",
			want: "[secret.x] clients: a section has either access or clients and the rule keys, never both"},
		{name: "a rule key and access", extra: "\n[secret.x]\nstore = \"main\"\nid = \"44444444-4444-4444-4444-444444444444\"\nask = \"always\"\naccess = [\"laptop\"]\n",
			want: "[secret.x] ask: a section with access takes its rule from the blocks"},
		{name: "neither form", extra: "\n[secret.x]\nstore = \"main\"\nid = \"44444444-4444-4444-4444-444444444444\"\n",
			want: "[secret.x] clients: is missing or empty"},
		{name: "never block with two clients", extra: "\n[access.a]\nclients = [\"laptop\", \"desktop\"]\nask = \"never\"\n",
			want: `[access.a] clients: ask = "never" needs exactly one client`},
		{name: "two never blocks in one section", extra: laptopNever +
			"\n[secret.x]\nstore = \"main\"\nid = \"44444444-4444-4444-4444-444444444444\"\naccess = [\"desktop-nightly\", \"laptop-never\"]\n",
			want: `[secret.x] access: two blocks with ask = "never"`},
		{name: "second never row for an item in another section", extra: never2 +
			"\n[secret.x]\nstore = \"main\"\nid = \"11111111-1111-1111-1111-111111111111\"\naccess = [\"desktop-never2\"]\n",
			want: `[secret.x] access: [secret.crm-read] also has ask = "never" for this item ID`},
		{name: "never row and a never secret of the old form", extra: "\n[secret.x]\nstore = \"main\"\nid = \"00000000-0000-0000-0000-00000000000b\"\naccess = [\"desktop-nightly\"]\n",
			want: `[secret.x] access: [secret.backup-token] also has ask = "never" for this item ID`},
		{name: "never block in a project", extra: project + "access = [\"desktop-nightly\"]\n",
			want: `[project.ci] access: [access.desktop-nightly] has ask = "never", which is not allowed for a project`},
		{name: "never block in a logins section", extra: logins + "access = [\"desktop-nightly\"]\n",
			want: `[logins.web] access: [access.desktop-nightly] has ask = "never", which is not allowed for website logins`},
		{name: "never block in a logins item", extra: logins + "access = [\"laptop\"]\n[[logins.web.items]]\n" +
			"id = \"55555555-5555-5555-5555-555555555555\"\naccess = [\"desktop-nightly\"]\n",
			want: `[[logins.web.items]] number 1 access: [access.desktop-nightly] has ask = "never"`},
		{name: "two never rows for a key", extra: laptopNever +
			"\n[key.k2]\nfile = \"${CREDENTIALS_DIRECTORY}/ssh-k2\"\nhosts = [\"web-1\"]\naccess = [\"desktop-nightly\", \"laptop-never\"]\n",
			want: `[key.k2] access: two blocks with ask = "never"; a key may have one "never" rule`},
		{name: "never row for a key without hosts", extra: "\n[key.k2]\nfile = \"${CREDENTIALS_DIRECTORY}/ssh-k2\"\naccess = [\"desktop-nightly\"]\n",
			want: `[key.k2] hosts: is missing; [access.desktop-nightly] has ask = "never", which needs a list of hosts`},
		{name: "totp with a window block", extra: "\n[access.w]\nclients = [\"backup-box\"]\nask = \"window\"\nwindow = \"5m\"\n" +
			"[secret.code]\nstore = \"vault\"\nid = \"66666666-6666-6666-6666-666666666666\"\ntotp = true\naccess = [\"laptop\", \"w\"]\n",
			want: `[secret.code] access: [access.w] has ask = "window"; a secret with totp = true takes only blocks with ask = "always"`},
		{name: "totp with a standing block", extra: "\n[access.s]\nclients = [\"backup-box\"]\nask = \"always\"\nstanding = true\n" +
			"[secret.code]\nstore = \"vault\"\nid = \"66666666-6666-6666-6666-666666666666\"\ntotp = true\naccess = [\"s\"]\n",
			edits: []edit{{"[client.laptop]", "[standing]\n\n[client.laptop]"}},
			want:  `[secret.code] access: [access.s] has standing = true`},
		{name: "preapprove with never", extra: "\n[access.a]\nclients = [\"laptop\"]\nask = \"never\"\npreapprove = true\n",
			want: `[access.a] preapprove: is not allowed with ask = "never"`},
		{name: "standing with never", extra: "\n[access.a]\nclients = [\"laptop\"]\nask = \"never\"\nstanding = true\n",
			want: `[access.a] standing: is not allowed with ask = "never"`},
		{name: "window out of range", extra: "\n[access.a]\nclients = [\"laptop\"]\nask = \"window\"\nwindow = \"9h\"\n",
			want: "[access.a] window: must be at least 1m and at most 8h"},
		{name: "bad block name", extra: "\n[access.\"a b\"]\nclients = [\"laptop\"]\nask = \"always\"\n",
			want: "[access.*]: the name of a section"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newBrokerEnv(t)
			writeFile(t, e.creds, "ssh-k2", "made-up test content\n", 0o600)
			_, err := loadBroker(e.writeAccess(t, tt.extra, tt.edits...), "")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %v; want %q", err, tt.want)
			}
		})
	}
}

// TestAccessUnusedBlockWarns: a block that no section lists is a
// warning, not an error.
func TestAccessUnusedBlockWarns(t *testing.T) {
	e := newBrokerEnv(t)
	b, err := loadBroker(e.writeAccess(t, "\n[access.spare]\nclients = [\"laptop\"]\nask = \"always\"\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(b.Warnings(), "\n"); !strings.Contains(w, "[access.spare]: no section lists this block") {
		t.Errorf("warnings:\n%s", w)
	}
}

// TestAccessWhatWins: a logins item's access replaces the section's, and
// a [secret.*] entry's rows replace a project's rows for that ID.
func TestAccessWhatWins(t *testing.T) {
	e := newBrokerEnv(t)
	extra := `
[access.laptop-window]
clients = ["laptop"]
ask = "window"
window = "10m"

[access.backup-always]
clients = ["backup-box"]
ask = "always"

[logins.web]
store = "vault"
collection = "22222222-2222-2222-2222-222222222222"
access = ["laptop-window"]

[[logins.web.items]]
id = "55555555-5555-5555-5555-555555555555"
access = ["backup-always"]

[project.ci]
store = "main"
project = "33333333-3333-3333-3333-333333333333"
access = ["laptop-window"]

[secret.ci-one]
store = "main"
id = "77777777-7777-7777-7777-777777777777"
access = ["backup-always"]
`
	b, err := loadBroker(e.writeAccess(t, extra), "")
	if err != nil {
		t.Fatal(err)
	}
	l := b.Logins["web"]
	if _, ok := l.RowFor("55555555-5555-5555-5555-555555555555", "laptop"); ok {
		t.Error("the laptop has a row for the item; the item's access replaces the section's")
	}
	if r, ok := l.RowFor("55555555-5555-5555-5555-555555555555", "backup-box"); !ok || r.Access != "backup-always" {
		t.Errorf("backup-box row of the item %+v, %v; want the block backup-always", r, ok)
	}
	if r, ok := l.RowFor("88888888-8888-8888-8888-888888888888", "laptop"); !ok || r.Access != "laptop-window" {
		t.Errorf("laptop row of another item %+v, %v; want the section's block", r, ok)
	}
	if _, ok := l.RowFor("not-a-uuid", "laptop"); ok {
		t.Error("an ID that is not a UUID has a row")
	}
	pr, ok := b.RuleFor("ci", "77777777-7777-7777-7777-777777777777")
	if !ok || pr.Entry != "ci-one" {
		t.Fatalf("RuleFor %+v, %v; want the entry ci-one", pr, ok)
	}
	if _, ok := pr.Row("laptop"); ok {
		t.Error("the laptop has a row for the entry's ID; the entry's rows replace the project's")
	}
	if r, ok := pr.Row("backup-box"); !ok || r.Access != "backup-always" {
		t.Errorf("backup-box row %+v, %v; want the entry's block", r, ok)
	}
	pr, _ = b.RuleFor("ci", "99999999-9999-9999-9999-999999999999")
	if r, ok := pr.Row("laptop"); !ok || r.Access != "laptop-window" {
		t.Errorf("laptop row of another project secret %+v, %v; want the project's block", r, ok)
	}
}

// TestAccessTable: the table has one row per (client, section), and one
// per (client, logins item) with its own rule.
func TestAccessTable(t *testing.T) {
	e := newBrokerEnv(t)
	b, err := loadBroker(e.writeAccess(t, ""), "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range b.Table() {
		got = append(got, r.Section+" "+r.Client+" "+r.Access+" "+string(r.Rule.Ask))
	}
	want := []string{
		"[secret.backup-token] backup-box  never",
		"[secret.crm-read] desktop desktop-nightly never",
		"[secret.crm-read] laptop laptop always",
		"[secret.db-password] backup-box  always",
		"[secret.db-password] laptop  always",
		"[secret.github-token] laptop  window",
		"[key.backup] backup-box  never",
		"[key.deploy] laptop  window",
	}
	if !slices.Equal(got, want) {
		t.Errorf("table:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestAccessReload: a reload may change [access.*]; a change of a block
// that a [logins.*] section lists needs a restart. A grant's row must
// stay with the same block and rule (SameSecret, SameKey).
func TestAccessReload(t *testing.T) {
	e := newBrokerEnv(t)
	logins := "\n[access.web]\nclients = [\"laptop\"]\nask = \"always\"\n[logins.web]\nstore = \"vault\"\n" +
		"collection = \"22222222-2222-2222-2222-222222222222\"\naccess = [\"web\"]\n"
	old, err := loadBroker(e.writeAccess(t, logins), "")
	if err != nil {
		t.Fatal(err)
	}
	load := func(extra string, edits ...edit) *Broker {
		t.Helper()
		b, err := loadBroker(e.writeAccess(t, extra, edits...), "")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// A new client: a reload may add it, and the rows of crm-read stay.
	next := load(logins + "\n[client.extra]\npin = \"" + testPin("extra").String() + "\"\n")
	if err := old.ReloadFixed(next); err != nil {
		t.Errorf("ReloadFixed: %v", err)
	}
	if !old.SameSecret(next, "crm-read", "laptop") || !old.SameSecret(next, "crm-read", "desktop") {
		t.Error("SameSecret is false for an unchanged row")
	}
	// A change of the block laptop: the laptop's row of crm-read changed.
	changed := strings.Replace(accessBase, "[access.laptop]\nclients = [\"laptop\"]\nask = \"always\"",
		"[access.laptop]\nclients = [\"laptop\"]\nask = \"window\"\nwindow = \"5m\"", 1)
	b := mustLoadText(t, e, changed+logins)
	if err := old.ReloadFixed(b); err != nil {
		t.Errorf("ReloadFixed of a block change: %v", err)
	}
	if old.SameSecret(b, "crm-read", "laptop") {
		t.Error("SameSecret is true for a row whose rule changed")
	}
	if !old.SameSecret(b, "crm-read", "desktop") {
		t.Error("SameSecret is false for the desktop, whose row did not change")
	}
	// A change of the block of [logins.web] needs a restart.
	b = load(strings.Replace(logins, "ask = \"always\"", "ask = \"window\"\nwindow = \"5m\"", 1))
	if err := old.ReloadFixed(b); err == nil || !strings.Contains(err.Error(), "[logins.*]: is changed") ||
		!strings.Contains(err.Error(), "restart the broker") {
		t.Errorf("ReloadFixed of a logins block: %v; want a restart", err)
	}
}

// mustLoadText loads the valid config with text in place of accessBase.
func mustLoadText(t *testing.T, e *brokerEnv, text string) *Broker {
	t.Helper()
	path := e.write(t)
	data, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file.
	if err != nil {
		t.Fatal(err)
	}
	text = strings.ReplaceAll(text, "{{pin desktop}}", testPin("desktop").String())
	b, err := loadBroker(writeFile(t, e.dir, "broker.toml", string(data)+text, 0o644), "")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
