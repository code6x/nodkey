package config

import (
	"strings"
	"testing"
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
			[]string{`standing grants are allowed, max_days 366, max_window `}},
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
