package config

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const strongLine = "strong = \"Can change access for the whole account\"\n"

// Edits that mark sections of the valid config as strong.
var (
	strongDB = edit{"backup-box\"]\nask = \"always\"\n", "backup-box\"]\nask = \"always\"\n" + strongLine}
)

func dbAlias(rest string) edit {
	return edit{"[key.deploy]", "[secret.db-alias]\nstore = \"vault\"\nid = \"00000000-0000-0000-0000-00000000000a\"\n" +
		"clients = [\"laptop\"]\n" + rest + "\n[key.deploy]"}
}

func TestStrongConfig(t *testing.T) {
	const text = "Can change access for the whole account"
	block := func(rest string) string { return "[access.risky]\nclients = [\"laptop\"]\n" + rest + "\n" }
	secret := func(rest string) string {
		return "[secret.ci-one]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\n" + rest + "\n"
	}
	add := func(text string) edit { return edit{"[key.deploy]", text + "[key.deploy]"} }
	for _, c := range []struct {
		name  string
		edits []edit
		// row is a client and a name whose rule must have text.
		client, secret string
		text           string
	}{
		{"a section", []edit{strongDB}, "backup-box", "db-password", text},
		{"a block", []edit{add(block("ask = \"always\"\nstrong = \"From the block\"") + secret("access = [\"risky\"]"))}, "laptop", "ci-one", "From the block"},
		{"a section with a block", []edit{add(block("ask = \"always\"\nstrong = \"From the block\"") + secret("access = [\"risky\"]\n"+strongLine))}, "laptop", "ci-one", text},
		{"another section for the same item", []edit{strongDB, dbAlias("ask = \"always\"\n")}, "laptop", "db-alias", text},
		{"another section with its own text", []edit{strongDB, dbAlias("ask = \"always\"\nstrong = \"Its own\"\n")}, "laptop", "db-alias", "Its own"},
		{"the first section of a strong alias", []edit{dbAlias("ask = \"always\"\n" + strongLine)}, "backup-box", "db-password", text},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := loadBroker(newBrokerEnv(t).write(t, c.edits...), "")
			if err != nil {
				t.Fatal(err)
			}
			row, ok := b.Secrets[c.secret].Row(c.client)
			if !ok || row.Rule.Strong != c.text || row.Rule.Ask != AskAlways {
				t.Errorf("the row of %s for %s: %+v, %v; want strong %q", c.secret, c.client, row, ok, c.text)
			}
		})
	}
}

// TestStrongConfigRefuses: a config that gives a strong key without two
// taps for each request does not load, and the error says what to change.
func TestStrongConfigRefuses(t *testing.T) {
	always := func(rest string) edit {
		return edit{"backup-box\"]\nask = \"always\"\n", "backup-box\"]\nask = \"always\"\n" + strongLine + rest}
	}
	for _, c := range []struct {
		name  string
		edits []edit
		want  string
	}{
		{"window", []edit{{"window = \"15m\"\n\n[secret.db", "window = \"15m\"\n" + strongLine + "\n[secret.db"}}, `a strong key needs ask = "always", and here ask is "window"`},
		{"never", []edit{{"ask = \"never\"\n", "ask = \"never\"\n" + strongLine}}, `here ask is "never"`},
		{"preapprove", []edit{always("preapprove = true\n")}, "remove preapprove = true, or remove strong"},
		{"standing", []edit{always("standing = true\n"), {"[client.laptop]", "[standing]\n\n[client.laptop]"}}, "remove standing = true, or remove strong"},
		{"empty", []edit{{strongDB.old, strings.Replace(strongDB.new, strongLine, "strong = \"\"\n", 1)}}, "must be a text of 1 to 100 characters"},
		{"two lines", []edit{{strongDB.old, strings.Replace(strongDB.new, strongLine, "strong = \"one\\ntwo\"\n", 1)}}, "must be a text of 1 to 100 characters"},
		{"too long", []edit{{strongDB.old, strings.Replace(strongDB.new, strongLine, "strong = \""+strings.Repeat("a", 101)+"\"\n", 1)}}, "must be a text of 1 to 100 characters"},
		{"an alias with a window", []edit{strongDB, dbAlias("ask = \"window\"\nwindow = \"5m\"\n")}, "[secret.db-password] is marked as strong, and this rule gives the same secret"},
		{"an alias that may be pre-approved", []edit{strongDB, dbAlias("ask = \"always\"\npreapprove = true\n")}, "remove preapprove = true"},
		{"another block of the section that asks with a window", []edit{{"[key.deploy]",
			"[access.risky]\nclients = [\"laptop\"]\nask = \"always\"\n" + strongLine + "[access.easy]\nclients = [\"backup-box\"]\nask = \"window\"\nwindow = \"5m\"\n" +
				"[secret.ci-one]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\naccess = [\"risky\", \"easy\"]\n\n[key.deploy]"}},
			"[secret.ci-one] (access easy): [access.risky] is marked as strong"},
		{"a login item", []edit{addLoginsEdit(strings.Replace(loginsTOML, "[[logins.web.items]]\nid = \""+testItem+"\"",
			"[[logins.web.items]]\nid = \""+testItem+"\"\n"+strongLine, 1))}, `here ask is "window"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadBroker(newBrokerEnv(t).write(t, c.edits...), "")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want %q in it", err, c.want)
			}
		})
	}
	t.Run("ntfy", func(t *testing.T) {
		b := &Broker{Ntfy: &Ntfy{}, Keys: map[string]Key{"deploy": {Name: "deploy", Clients: []string{"laptop"}, Rule: Rule{Ask: AskAlways, Strong: "x"}}}}
		if err := b.spreadStrong(); err == nil || !strings.Contains(err.Error(), "use [telegram], or remove strong") {
			t.Errorf("error %v", err)
		}
	})
}

// TestStrongProject: a strong project marks each of its secrets, also the
// ones with an entry of their own.
func TestStrongProject(t *testing.T) {
	project := "[project.ci]\nstore = \"main\"\nproject = \"" + testProject + "\"\nclients = [\"laptop\"]\nask = \"always\"\n" + strongLine + "\n"
	b, err := loadBroker(newBrokerEnv(t).write(t, addProject(project)), "")
	if err != nil {
		t.Fatal(err)
	}
	const id = "00000000-0000-4000-8000-0000aaaabbbb"
	r, ok := b.RuleFor("ci", id)
	if !ok {
		t.Fatal("no rule")
	}
	if row, ok := r.Row("laptop"); !ok || row.Rule.Strong == "" {
		t.Errorf("row %+v, %v; want strong", row, ok)
	}
	// github-token has a window of 15 min of its own.
	r, ok = b.RuleFor("ci", b.Secrets["github-token"].ID)
	if !ok {
		t.Fatal("no rule for the entry")
	}
	if row, ok := r.Row("laptop"); !ok || row.Rule.Strong == "" || row.Rule.Ask != AskAlways || row.Rule.Window != 0 {
		t.Errorf("row of the entry %+v, %v; want strong and always", row, ok)
	}
}

// TestStrongLogins: a login that a strong [secret.*] section names is
// strong in each [logins.*] section too, also with no item rule.
func TestStrongLogins(t *testing.T) {
	entry := func(id string) string {
		return "[secret.console]\nstore = \"vault\"\nid = \"" + id + "\"\nclients = [\"laptop\"]\nask = \"always\"\n" + strongLine + "\n"
	}
	b, err := loadBroker(newBrokerEnv(t).write(t, addLoginsEdit(entry(testItem)+loginsNoItems)), "")
	if err != nil {
		t.Fatal(err)
	}
	l := b.Logins["web"]
	if row, ok := l.RowFor(testItem, "laptop"); !ok || row.Rule.Strong == "" || row.Rule.Ask != AskAlways || row.Rule.Preapprove {
		t.Errorf("row %+v, %v; want strong, always, no pre-approval", row, ok)
	}
	if row, ok := l.RowFor(testItem2, "laptop"); !ok || row.Rule.Strong != "" || row.Rule.Ask != AskWindow {
		t.Errorf("row of another login %+v, %v; want the rule of the section", row, ok)
	}
	// The item rule of testItem gives a window: the config must say which.
	if _, err := loadBroker(newBrokerEnv(t).write(t, addLoginsEdit(entry(testItem)+loginsTOML)), ""); err == nil ||
		!strings.Contains(err.Error(), "[secret.console] is marked as strong") {
		t.Errorf("error %v", err)
	}
}

// TestStrongLoginsListed: an item that the config lists below a strong
// [logins.*] section is strong for a [secret.*] section with its ID too.
func TestStrongLoginsListed(t *testing.T) {
	load := func(ask string) (*Broker, error) {
		return loadBroker(newBrokerEnv(t).write(t, addLoginsEdit("[secret.console]\nstore = \"vault\"\nid = \""+testItem+
			"\"\nclients = [\"laptop\"]\n"+ask+"\n[logins.web]\nstore = \"vault\"\ncollection = \""+testCol+
			"\"\nclients = [\"laptop\"]\nask = \"always\"\n"+strongLine+
			"\n[[logins.web.items]]\nid = \""+testItem+"\"\nclients = [\"laptop\"]\nask = \"always\"\n\n[key.deploy]")), "")
	}
	b, err := load(`ask = "always"`)
	if err != nil {
		t.Fatal(err)
	}
	if b.Secrets["console"].Rule.Strong == "" || b.Logins["web"].Items[strings.ToLower(testItem)].Rule.Strong == "" {
		t.Errorf("secret %+v, item %+v; want both strong", b.Secrets["console"].Rule, b.Logins["web"].Items[strings.ToLower(testItem)].Rule)
	}
	if _, err := load("ask = \"window\"\nwindow = \"15m\""); err == nil ||
		!strings.Contains(err.Error(), "[logins.web] item "+strings.ToLower(testItem)+" is marked as strong") {
		t.Errorf("error %v", err)
	}
}

// TestStrongReload: a strong secret of a store that holds no logins does
// not change the [logins.*] sections, so a reload can bring it. A project
// that becomes strong changes its secrets, also those with an entry.
func TestStrongReload(t *testing.T) {
	e := newBrokerEnv(t)
	load := func(edits ...edit) *Broker {
		t.Helper()
		b, err := loadBroker(e.write(t, edits...), "")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	bws := "[secret.ci-one]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\nclients = [\"laptop\"]\nask = \"always\"\n"
	was := load(addLoginsEdit(bws + "\n" + loginsNoItems))
	next := load(addLoginsEdit(bws + strongLine + "\n" + loginsNoItems))
	if err := was.ReloadFixed(next); err != nil {
		t.Errorf("reload: %v", err)
	}
	bw := "[secret.console]\nstore = \"vault\"\nid = \"" + testItem + "\"\nclients = [\"laptop\"]\nask = \"always\"\n"
	was, next = load(addLoginsEdit(bw+"\n"+loginsNoItems)), load(addLoginsEdit(bw+strongLine+"\n"+loginsNoItems))
	if err := was.ReloadFixed(next); err == nil || !strings.Contains(err.Error(), "by the key strong") {
		t.Errorf("reload with a strong section of the vault: %v; want an error that names the key strong", err)
	}
	project := "[project.ci]\nstore = \"main\"\nproject = \"" + testProject + "\"\nclients = [\"laptop\"]\nask = \"always\"\n"
	was, next = load(addProject(project+"\n")), load(addProject(project+strongLine+"\n"))
	id := was.Secrets["github-token"].ID
	if was.SameProjectSecret(next, "ci", id, "laptop") || !next.SameProjectSecret(next, "ci", id, "laptop") {
		t.Error("a project that becomes strong does not change its secret with an entry")
	}
}

// TestStrongDiff: config-diff shows that the warning came, changed or
// went. Less of it is marked: it takes a control away.
func TestStrongDiff(t *testing.T) {
	other := edit{strongDB.old, strings.Replace(strongDB.new, "whole account", "whole company", 1)}
	for _, c := range []struct {
		name     string
		old, new []edit
		wants    []string
		marked   bool
	}{
		{"added", nil, []edit{strongDB}, []string{`secret "db-password"`, "whole account"}, false},
		{"changed", []edit{strongDB}, []edit{{"whole account", "whole company"}}, []string{`secret "db-password"`, "whole account", "whole company"}, true},
		{"removed", []edit{other}, []edit{{strings.Replace(strongLine, "whole account", "whole company", 1), ""}}, []string{`secret "db-password"`, "whole company"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			changes := diffCase{old: c.old, new: c.new}.run(t)
			found := false
			for _, ch := range changes {
				has := strings.Contains(ch.Text, "strong")
				for _, w := range c.wants {
					has = has && strings.Contains(ch.Text, w)
				}
				if has {
					found = true
					if ch.Widens != c.marked {
						t.Errorf("%q: marked %v, want %v", ch.Text, ch.Widens, c.marked)
					}
				}
			}
			if !found {
				t.Errorf("no line with %q in %+v", c.wants, changes)
			}
		})
	}
	// A new section says it.
	add := edit{"[key.deploy]", "[secret.ci-one]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\nclients = [\"laptop\"]\nask = \"always\"\n" + strongLine + "\n[key.deploy]"}
	if changes := (diffCase{new: []edit{add}}).run(t); !hasLine(changes, `"ci-one"`, "strong") {
		t.Errorf("a new strong secret: %+v", changes)
	}
}

// TestStrongDiffLogins: a [secret.*] section makes a login strong; when it
// goes, or loses strong, the line of the logins says so.
func TestStrongDiffLogins(t *testing.T) {
	item := "\n[[logins.web.items]]\nid = \"" + testItem + "\"\nclients = [\"laptop\"]\nask = \"always\"\n"
	console := "[secret.console]\nstore = \"vault\"\nid = \"" + testItem + "\"\nclients = [\"laptop\"]\nask = \"always\"\n"
	strong, plain := addLoginsEdit(console+strongLine+"\n"+loginsNoItems), addLoginsEdit(console+"\n"+loginsNoItems)
	listed := addLoginsEdit(console + strongLine + "\n" + strings.Replace(loginsNoItems, "\n[key.deploy]", item+"\n[key.deploy]", 1))
	if changes := (diffCase{old: []edit{listed}, new: []edit{{item, ""}}}).run(t); !hasLine(changes, "its own rule is removed", "strong = ") {
		t.Errorf("the item is still strong, but no line says so: %+v", changes)
	}
	for name, c := range map[string]struct {
		old, new []edit
		want     string
		widens   bool
	}{
		"no strong":                 {[]edit{strong}, []edit{{strongLine, ""}}, "is NO LONGER a strong key", true},
		"no section":                {[]edit{strong}, []edit{{console + strongLine, ""}}, "is NO LONGER a strong key", true},
		"added":                     {[]edit{plain}, []edit{{console, console + strongLine}}, "is now a strong key", false},
		"no strong and no own rule": {[]edit{listed}, []edit{{strongLine, ""}, {item, ""}}, "is NO LONGER a strong key", true},
	} {
		changes := diffCase{old: c.old, new: c.new}.run(t)
		i := slices.IndexFunc(changes, func(ch Change) bool {
			return strings.Contains(ch.Text, `logins "web": login `) && strings.Contains(ch.Text, c.want)
		})
		if i < 0 || changes[i].Widens != c.widens {
			t.Errorf("%s: no line with %q and widens %v in %+v", name, c.want, c.widens, changes)
		}
	}
}

// TestStrongProjectBlocks: a secret with an entry has the warning of the
// block of the project that its client is in.
func TestStrongProjectBlocks(t *testing.T) {
	blocks := ""
	for name, client := range map[string]string{"one": "laptop", "two": "backup-box"} {
		blocks += "[access." + name + "]\nclients = [\"" + client + "\"]\nask = \"always\"\nstrong = \"Warning " + name + "\"\n\n"
	}
	b, err := loadBroker(newBrokerEnv(t).write(t, addProject(blocks+"[project.ci]\nstore = \"main\"\nproject = \""+testProject+
		"\"\naccess = [\"one\", \"two\"]\n")), "")
	if err != nil {
		t.Fatal(err)
	}
	s := b.Secrets["github-token"]
	s.Clients = []string{"laptop", "backup-box"}
	b.Secrets["github-token"] = s
	r, ok := b.RuleFor("ci", b.Secrets["github-token"].ID)
	if !ok || r.Entry == "" {
		t.Fatalf("rule %+v, %v", r, ok)
	}
	for client, want := range map[string]string{"laptop": "Warning one", "backup-box": "Warning two"} {
		if row, ok := r.Row(client); !ok || row.Rule.Strong != want {
			t.Errorf("%s: row %+v, %v; want %q", client, row, ok, want)
		}
	}
}

func hasLine(changes []Change, wants ...string) bool {
	for _, ch := range changes {
		ok := true
		for _, w := range wants {
			ok = ok && strings.Contains(ch.Text, w)
		}
		if ok {
			return true
		}
	}
	return false
}

// TestStrongOldConfig: a config with no strong loads as before.
func TestStrongOldConfig(t *testing.T) {
	path := newBrokerEnv(t).write(t, dbAlias("ask = \"window\"\nwindow = \"5m\"\n"))
	if data, err := os.ReadFile(path); err != nil || strings.Contains(string(data), "strong") { //nolint:gosec // G304: the test's own file.
		t.Fatal("the test config has strong", err)
	}
	b, err := loadBroker(path, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range b.Table() {
		if r.Rule.Strong != "" {
			t.Errorf("%+v is strong", r)
		}
	}
}

// TestStrongMigrate: config-migrate moves strong into the block, so a
// later change of the block counts. A strong next to access stays.
func TestStrongMigrate(t *testing.T) {
	e := newBrokerEnv(t)
	both := edit{"[key.deploy]", "[access.a]\nclients = [\"laptop\"]\nask = \"always\"\n\n[secret.ci-one]\nstore = \"main\"\n" +
		"id = \"00000000-0000-4000-8000-0000aaaabbbb\"\naccess = [\"a\"]\nstrong = \"Of the section\"\n\n[key.deploy]"}
	path := e.write(t, strongDB, both)
	old, err := loadBroker(path, "")
	if err != nil {
		t.Fatal(err)
	}
	out, err := Migrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), "whole account"); n != 1 {
		t.Errorf("the text of db-password is there %d times, want 1:\n%s", n, out)
	}
	next, err := loadBroker(writeFile(t, e.dir, "broker.toml", string(out), 0o644), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"db-password", "ci-one"} {
		o, _ := old.Secrets[name].Row("laptop")
		n, ok := next.Secrets[name].Row("laptop")
		if !ok || n.Rule.Strong == "" || n.Rule.Strong != o.Rule.Strong {
			t.Errorf("%s: strong %q, want %q", name, n.Rule.Strong, o.Rule.Strong)
		}
	}
}
