package config

import (
	"slices"
	"strings"
	"testing"
)

// oldFormExtra adds sections of each kind in the old form to the valid
// config, so that Migrate has a logins section with an item and a project.
const oldFormExtra = `
[logins.web]
store = "vault"
collection = "22222222-2222-2222-2222-222222222222"
clients = ["laptop", "backup-box"]
ask = "window"
window = "10m"
preapprove = true

[[logins.web.items]]
id = "55555555-5555-5555-5555-555555555555"
clients = ["laptop"]
ask = "always"

[project.ci]
store = "main"
project = "33333333-3333-3333-3333-333333333333"
clients = ["laptop"]
ask = "window"
window = "15m"
`

// rowText is a row of the table without its block name.
func rowText(t []TableRow) []string {
	var out []string
	for _, r := range t {
		c := slices.Sorted(slices.Values(r.Clients))
		out = append(out, r.Section+" "+r.Client+" "+strings.Join(c, ",")+" "+ruleText(r.Rule)+neverText(r.Rule))
	}
	return out
}

// TestMigrate: the output of Migrate loads, has no section in the old
// form, and gives the same (client, section, rule) rows as its input.
// Block names are not compared. config-diff lists no change that widens.
func TestMigrate(t *testing.T) {
	e := newBrokerEnv(t)
	path := e.writeAccess(t, oldFormExtra)
	old, err := loadBroker(path, "")
	if err != nil {
		t.Fatal(err)
	}
	out, err := Migrate(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.HasPrefix(text, MigrateHeader) || strings.Contains(text, "made-up test content") {
		t.Fatalf("output:\n%s", text)
	}
	next, err := loadBroker(writeFile(t, e.dir, "migrated.toml", text, 0o644), "")
	if err != nil {
		t.Fatalf("the output does not load: %v\n%s", err, text)
	}
	if got, want := rowText(next.Table()), rowText(old.Table()); !slices.Equal(got, want) {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, w := range next.Warnings() {
		t.Errorf("warning in the output: %s", w)
	}
	for _, s := range next.Secrets {
		if len(s.Access) == 0 {
			t.Errorf("[secret.%s] is still in the old form", s.Name)
		}
	}
	// db-password and logins item: the same clients and rule share a block.
	if got := next.Secrets["github-token"].Access[0].Name; got != "laptop-window" {
		t.Errorf("block of github-token %q, want laptop-window", got)
	}
	if a, b := next.Keys["deploy"].Access[0].Name, next.Secrets["github-token"].Access[0].Name; a != b {
		t.Errorf("deploy and github-token have the same clients and rule, but blocks %q and %q", a, b)
	}
	// The existing blocks stay, by name.
	if r, _ := next.Secrets["crm-read"].Row("desktop"); r.Access != "desktop-nightly" {
		t.Errorf("crm-read desktop row %+v; want the block desktop-nightly", r)
	}
	for _, c := range Diff(old, next) {
		if c.Widens {
			t.Errorf("config-diff of the migrated config: %s", c)
		}
	}
	// Migrate changes no file.
	again, err := loadBroker(path, "")
	if err != nil || again.Sum != old.Sum {
		t.Errorf("the config changed: %v", err)
	}
}

// TestMigrateRefusesBadConfig: a config that does not load gives an
// error and no output.
func TestMigrateRefusesBadConfig(t *testing.T) {
	e := newBrokerEnv(t)
	out, err := Migrate(e.write(t, edit{`ask = "always"`, `ask = "sometimes"`}))
	if err == nil || out != nil {
		t.Fatalf("output %q, error %v; want an error", out, err)
	}
}

// TestDiffAccessRows: config-diff compares the rows. One change of a
// block lists each row that it changes; a row that goes to "never" has
// its own NO tap line; notify turned off is marked.
func TestDiffAccessRows(t *testing.T) {
	e := newBrokerEnv(t)
	twoSecrets := "\n[secret.crm-write]\nstore = \"vault\"\nid = \"12121212-1212-1212-1212-121212121212\"\naccess = [\"laptop\"]\n" //nolint:gosec // G101: a made-up item ID, not a credential.
	old := mustLoadText(t, e, accessBase+twoSecrets)
	diff := func(text string) string {
		t.Helper()
		var lines []string
		for _, c := range Diff(old, mustLoadText(t, e, text+twoSecrets)) {
			lines = append(lines, c.String())
		}
		return strings.Join(lines, "\n")
	}
	looser := strings.Replace(accessBase, "[access.laptop]\nclients = [\"laptop\"]\nask = \"always\"",
		"[access.laptop]\nclients = [\"laptop\"]\nask = \"window\"\nwindow = \"5m\"", 1)
	got := diff(looser)
	for _, want := range []string{
		`⚠ secret "crm-read" client "laptop": ask changed from "always" to "window"`,
		`⚠ secret "crm-write" client "laptop": ask changed from "always" to "window"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("diff:\n%s\nwant a line %q", got, want)
		}
	}
	never := strings.Replace(accessBase, "[access.laptop]\nclients = [\"laptop\"]\nask = \"always\"",
		"[access.laptop]\nclients = [\"laptop\"]\nask = \"never\"", 1)
	never = strings.Replace(never, `access = ["laptop", "desktop-nightly"]`, `access = ["laptop"]`, 1)
	got = diff(never)
	for _, want := range []string{
		`⚠ secret "crm-read": client "laptop" gets it with NO tap (access "laptop")`,
		`⚠ secret "crm-write": client "laptop" gets it with NO tap (access "laptop")`,
		`  secret "crm-read": client "desktop" may no longer ask for it (was access "desktop-nightly")`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("diff:\n%s\nwant a line %q", got, want)
		}
	}
	quiet := strings.Replace(accessBase, "max_per_day = 1", "max_per_day = 1\nnotify = false", 1)
	if got = diff(quiet); !strings.Contains(got, `⚠ secret "crm-read" client "desktop": notify changed from true to false`) {
		t.Errorf("diff:\n%s\nwant notify turned off marked", got)
	}
	added := strings.Replace(accessBase, `clients = ["laptop"]`, `clients = ["laptop", "backup-box"]`, 1)
	if got = diff(added); !strings.Contains(got, `⚠ secret "crm-read": client "backup-box" may now ask for it (access "laptop")`) ||
		!strings.Contains(got, `⚠ secret "crm-write": client "backup-box" may now ask for it (access "laptop")`) {
		t.Errorf("diff:\n%s\nwant a new row for each secret of the block", got)
	}
	if got = diff(accessBase); got != "" {
		t.Errorf("diff of the same config:\n%s", got)
	}
}
