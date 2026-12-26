package nodkey

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/code6x/nodkey/internal/config"
)

// The section that the edits of these tests replace.
const pgTelegramSection = "[telegram]\ntoken_file = \"${CREDENTIALS_DIRECTORY}/telegram-token\"\nuser_id = 123456789\n"

// pgTwoApprovers and pgAnaOnly are a config with two approvers and a
// block that only Ana approves.
var (
	pgTwoApprovers = [2]string{"user_id = 123456789", "user_ids = [111, 222]\nnames = [\"Ana\", \"Bea\"]\nnotice_chat_id = -100123"}
	pgAnaOnly      = [2]string{"clients = [\"laptop\"]\nask = \"always\"",
		"access = [\"a\"]\n\n[access.a]\nclients = [\"laptop\"]\nask = \"always\"\napprovers = [\"Ana\"]"}
)

func pgNtfy(server, token string) [2]string {
	return [2]string{pgTelegramSection, "[ntfy]\nserver = \"" + server + "\"\nrequest_topic = \"requests\"\n" +
		"answer_topic = \"answers\"\ntoken_file = \"${CREDENTIALS_DIRECTORY}/" + token + "\"\n"}
}

// refused fails the test unless check.sh and apply.sh both refuse the
// config, and nothing changed on the host. The last applied commit is the
// live config.
func (e *pgEnv) refused(t *testing.T, cfg, knownHosts string) {
	t.Helper()
	before, calls := e.liveSum(t), e.calls(t)
	live, err := os.ReadFile(filepath.Join(e.etc, "broker.toml"))
	if err != nil {
		t.Fatal(err)
	}
	old := e.pgTree(t, "refused-old", string(live))
	tree := e.pgTree(t, "refused", cfg)
	pgWrite(t, filepath.Join(tree, "known_hosts"), knownHosts)
	for _, script := range []string{"check.sh", "apply.sh"} {
		if code, out := e.run(t, script, tree, old); code == 0 {
			t.Errorf("%s took the commit:\n%.2000s", script, out)
		}
	}
	if e.liveSum(t) != before || e.calls(t) != calls {
		t.Errorf("the live config changed, or the broker was reloaded: calls %q", e.calls(t))
	}
}

// TestPullgateGateRefuses: a commit that changes the gate is refused by
// check.sh and by apply.sh, also when its line in config-diff is hidden,
// cut, or not marked.
func TestPullgateGateRefuses(t *testing.T) {
	long := strings.Repeat("a", 65<<10)
	store := "token_file = \"${CREDENTIALS_DIRECTORY}/bws-token\""
	for _, c := range []struct {
		name  string
		edits [][2]string // on top of the live config
	}{
		{"ntfy", [][2]string{pgNtfy("https://ntfy.example.com", "bws-token")}},
		{"ntfy, a very long path", [][2]string{pgNtfy("https://ntfy.example.com/"+long, "bws-token")}},
		{"ntfy, many slashes", [][2]string{pgNtfy("https://ntfy.example.com"+strings.Repeat("/", 65<<10), "bws-token")}},
		{"ntfy, a line break", [][2]string{pgNtfy(`https://ntfy.example.com/\n  secret \"a\": removed`, "bws-token")}},
		{"a very long listen path", [][2]string{{"/broker-tls-key", "/" + long}}},
		{"a very long audit_log", [][2]string{{"/audit.jsonl", "/" + long}}},
		{"a line break in tls_key", [][2]string{{"/broker-tls-key", `/x\n  secret \"a\": removed`}}},
		{"a very long token file", [][2]string{{"/telegram-token", "/" + long}}},
		{"a very long store program", [][2]string{{"/usr/local/bin/bws", "/" + long}}},
		{"a very long store file", [][2]string{{store, "token_file = \"/" + long + "\""}}},
		{"a new store", [][2]string{{"[secret.github-token]", "[store.other]\ntype = \"bws\"\nprogram = \"/usr/local/bin/bws\"\n" +
			store + "\n\n[secret.github-token]"}}},
		{"swapped names", [][2]string{{`names = ["Ana", "Bea"]`, `names = ["Bea", "Ana"]`}}},
		{"another name", [][2]string{{`names = ["Ana", "Bea"]`, `names = ["Ana", "Eva"]`}}},
		{"a removed approver", [][2]string{{"[111, 222]\nnames = [\"Ana\", \"Bea\"]", "[111]\nnames = [\"Ana\"]"}}},
		{"another order of the approvers", [][2]string{{"[111, 222]\nnames = [\"Ana\", \"Bea\"]", "[222, 111]\nnames = [\"Bea\", \"Ana\"]"}}},
		{"another notice chat", [][2]string{{"-100123", "-100124"}}},
		{"a timeout and another notice chat", [][2]string{{"notice_chat_id = -100123", "notice_chat_id = -100124\ntimeout = \"60s\""}}},
		{"a timeout and another name", [][2]string{{`names = ["Ana", "Bea"]`, "names = [\"Ana\", \"Eva\"]\ntimeout = \"600s\""}}},
		{"a timeout and a new approver", [][2]string{{"[111, 222]\nnames = [\"Ana\", \"Bea\"]", "[111, 222, 333]\nnames = [\"Ana\", \"Bea\", \"Eva\"]\ntimeout = \"600s\""}}},
		{"a timeout and another token", [][2]string{{"/telegram-token\"", "/bws-token\"\ntimeout = \"600s\""}}},
		{"a timeout that is too long", [][2]string{{"notice_chat_id = -100123", "notice_chat_id = -100123\ntimeout = \"601s\""}}},
		{"an ssh_timeout that is too long", [][2]string{{"notice_chat_id = -100123", "notice_chat_id = -100123\nssh_timeout = \"111s\""}}},
		{"a store removed and made again", [][2]string{{"[store.main]", "[store.other]"}, {`store = "main"`, `store = "other"`}}},
		{"known_hosts with an escape", [][2]string{{`known_hosts = "/`, `known_hosts = "\u002f`}}},
		{"audit_log with an escape", [][2]string{{`audit_log = "/`, `audit_log = "\u002f`}}},
		{"an unknown section", [][2]string{{"[client.laptop]", "[gate]\nopen = true\n\n[client.laptop]"}}},
		{"a second section of the same name", [][2]string{{"[client.laptop]", "[telegram]\nuser_id = 333\n\n[client.laptop]"}}},
		{"from ntfy: a timeout and another server", [][2]string{{"https://ntfy.example.com\"", "https://ntfy2.example.com\"\ntimeout = \"600s\""}}},
		{"from ntfy: a timeout and another request topic", [][2]string{{"\"requests\"", "\"requests2\"\ntimeout = \"600s\""}}},
		{"from ntfy: a timeout and another answer topic", [][2]string{{"\"answers\"", "\"answers2\"\ntimeout = \"600s\""}}},
		{"from ntfy: a timeout and another token", [][2]string{{"/telegram-token\"", "/bws-token\"\ntimeout = \"600s\""}}},
		{"from ntfy: a timeout and telegram", [][2]string{{"[ntfy]\nserver = \"https://ntfy.example.com\"\nrequest_topic = \"requests\"\n" +
			"answer_topic = \"answers\"\n", "[telegram]\nuser_id = 123456789\ntimeout = \"600s\"\n"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			live := [][2]string{pgTwoApprovers, pgAnaOnly}
			if strings.HasPrefix(c.name, "ntfy") {
				live = nil // the edit replaces [telegram]
			}
			if strings.HasPrefix(c.name, "from ntfy") {
				live = [][2]string{pgNtfy("https://ntfy.example.com", "telegram-token")}
			}
			pgWrite(t, filepath.Join(e.etc, "broker.toml"), e.pgConfig(t, live...))
			e.refused(t, e.pgConfig(t, append(live, c.edits...)...), "")
		})
	}
}

// TestPullgateGateLines runs nkp_host_parts on each kind of line, with a
// fake config-diff: only a line that it knows passes.
func TestPullgateGateLines(t *testing.T) {
	const deny, allow = false, true
	bin := pgTestDir(t)
	pgScript(t, filepath.Join(bin, "nodkey"), "printf '%s\\n' \"$FAKE_DIFF\"\nexit \"$FAKE_CODE\"\n")
	lib, err := filepath.Abs("contrib/pullgate/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		line string
		pass bool
	}{
		{`⚠ client "build-1": new client`, allow},
		{`  client "build-1": removed`, allow},
		{`⚠ secret "a": new secret in store "main", item …3f9a1c2e, ask = "always"`, allow},
		{`⚠ secret "a" client "desktop": notify changed from true to false`, allow},
		{`  secret "a" client "laptop": now through access "laptop" (was the old form)`, allow},
		{`⚠ logins "web" item …3f9a1c2e client "laptop": window changed from 5m to 10m`, allow},
		{`⚠ logins "web" item "short": has its own rule now, in place of the collection's: ask = "always"`, allow},
		{`⚠ project "ci": client "laptop" may now ask for its secrets`, allow},
		{`⚠ SSH key "deploy": new host "web-2"`, allow},
		{`⚠ known_hosts: new host "web-9"`, allow},
		{`⚠ known_hosts: new host "web-9", host key SHA256:abc`, allow},
		{`⚠ known_hosts: host "web-9" has a new host key SHA256:abc`, allow},
		{`  known_hosts: host "web-9" removed`, allow},
		{`  known_hosts: host "web-9": host key SHA256:abc removed`, allow},
		{`  store "old": removed`, allow},
		{`⚠ [telegram] timeout: changed from 2m to 10m`, allow},
		{`  [telegram] ssh_timeout: changed from 1m30s to 15s`, allow},
		{`⚠ [ntfy] ssh_timeout: changed from 1m30s to 1m50s`, allow},
		{`  [ntfy] timeout: changed from 2m to 1m0.5s`, allow},
		{`⚠ [updates] check: changed from true to false`, allow},
		{`⚠ [preapprove] max_uses: changed from 5 to 10`, allow},
		{`⚠ [standing]: new: standing grants are allowed`, allow},
		{`⚠ [standing]: new: standing grants are allowed, max_days 90, max_window 2h, max_uses 10, max_grants 5, warn_days 7, summary "Mon 09:00"`, allow},
		{`⚠ secret "a": now another item: field changed from "api key" to "api \x20key", item …3f9a1c2e, field "api \x20key"`, allow},
		{`⚠ secret "a": new secret in store "main", item …3f9a1c2e, field "ключ" ("\u043a\u043b\u044e\u0447"), ask = "always"`, allow},
		{`⚠ logins "web": now other logins: collection changed from …3f9a1c2e to …7c6d5e4f; an item of the old one that another [logins.*] has too can get the rule of that one now, unless this section still has it or a rule for it; an item of the new one that another has too is denied`, allow},
		{`⚠ logins "web": now other logins: store changed from "vault" to "vault2", collection …3f9a1c2e; an item that another [logins.*] has too is denied`, allow},
		{`  [standing] warn_days: changed from 3 to 7`, allow},

		{`⚠ [hidden: too long]`, deny},
		{`  [hidden: too long]`, deny},
		{`⚠ secret "a": now another item: path changed from "/" to "/…`, deny},
		{`⚠ a change that config-diff does not know; read the two configs`, deny},
		{`⚠ listen: changed from "a" to "b"`, deny},
		{`⚠ known_hosts: changed from "/a" to "/b"`, deny},
		{`⚠ the approval channel: changed from [telegram] to [ntfy] (server "https://ntfy.example.com")`, deny},
		{`  [telegram] names: approver 111 is shown as "Bea", not "Ana"`, deny},
		{`⚠ [telegram] user_ids: approver 333 added; this person can approve every request`, deny},
		{`⚠ [telegram] user_ids: new approver 333; this person can approve every request`, deny},
		{`⚠ [telegram] token_file: changed from "/a" to "/b"`, deny},
		{`⚠ [ntfy] server: changed from "https://a.example.com" to "https://b.example.com"`, deny},
		{`⚠ [telegram] timeout: new`, deny},
		{`⚠ [telegram] timeout: changed from 2m to 5m and more`, deny},
		{`⚠ [telegram] other_timeout: changed from 2m to 5m`, deny},
		{`⚠ [other] timeout: changed from 2m to 5m`, deny},
		{`⚠ timeout: changed from 2m to 5m`, deny},
		{`⚠ store "main": new store of type "bws"`, deny},
		{`⚠ store "main": program changed from "/a" to "/b"`, deny},
		{`  store "main": something new`, deny},
		{`⚠ [new_section] key: changed from 1 to 2`, deny},
		{`⚠ [standing] new_key: changed from 1 to 2`, deny},
		{`secret "a": removed`, deny},
		{`x secret "a": removed`, deny},
		{``, deny},
	} {
		for _, before := range []string{"", "⚠ client \"build-1\": new client\n"} {
			if c.line == "" && before != "" {
				continue // the shell drops an empty line at the end
			}
			code, out := runShell(t, `. "$1"; nkp_host_parts a b`, lib, []string{"PATH=" + bin + ":/usr/bin:/bin",
				"FAKE_CODE=1", "FAKE_DIFF=" + before + c.line})
			if (code == 0) != c.pass {
				t.Errorf("%q after %q: exit %d, want pass %t:\n%s", c.line, before, code, c.pass, out)
			}
		}
	}
	// A compare that failed, and a grep that does.
	pgScript(t, filepath.Join(bin, "grep"), "exit 2\n")
	for _, env := range [][]string{{"FAKE_CODE=2", "FAKE_DIFF=x"}, {"FAKE_CODE=1", `FAKE_DIFF=⚠ client "a": new client`}} {
		if code, _ := runShell(t, `. "$1"; nkp_host_parts a b`, lib, append(env, "PATH="+bin+":/usr/bin:/bin")); code == 0 {
			t.Errorf("%q: passed", env)
		}
	}
}

// TestPullgateGateNormal: normal changes, with the config shapes of
// docs/setup.md, still pass both scripts.
func TestPullgateGateNormal(t *testing.T) {
	const hostKey = "web-9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
	before := "[secret.github-token]"
	add := func(text string) [2]string { return [2]string{before, text + "\n" + before} }
	for _, c := range []struct {
		name       string
		live       [][2]string
		edits      [][2]string
		knownHosts string
	}{
		{name: "a new client", edits: [][2]string{add("[client.build-1]\npin = \"" + config.Pin{2}.String() + "\"\n")}},
		{name: "a new secret", edits: [][2]string{pgReloadSafe}},
		{name: "never ask", edits: [][2]string{{`ask = "always"`, "ask = \"never\"\nnotify = true\nmax_per_day = 3\nhours = \"02:00-04:00\""}}},
		{name: "a new SSH key and its host", edits: [][2]string{add("[key.deploy]\nfile = \"${CREDENTIALS_DIRECTORY}/ssh-deploy\"\n" +
			"clients = [\"laptop\"]\nhosts = [\"web-9\"]\nask = \"window\"\nwindow = \"15m\"\n")}, knownHosts: hostKey},
		{name: "access blocks", edits: [][2]string{{"clients = [\"laptop\"]\nask = \"always\"",
			"access = [\"a\", \"b\"]\n\n[access.a]\nclients = [\"laptop\"]\nask = \"always\"\n\n" +
				"[access.b]\nclients = [\"desktop\"]\nask = \"never\"\nhours = \"03:00-03:20\"\nmax_per_day = 1"},
			add("[client.desktop]\npin = \"" + config.Pin{2}.String() + "\"\n")}},
		{name: "other approvers of a block", live: [][2]string{pgTwoApprovers, pgAnaOnly},
			edits: [][2]string{{`approvers = ["Ana"]`, "approvers = [\"Ana\", \"Bea\"]\nrequired_approvals = 2"}}},
		{name: "limits", edits: [][2]string{{"[client.laptop]", "[updates]\ncheck = false\n\n[preapprove]\nmax_uses = 5\n\n" +
			"[standing]\nmax_days = 30\n\n[client.laptop]"}}},
		{name: "wait times", edits: [][2]string{pgTimeouts}},
		{name: "wait times of ntfy", live: [][2]string{pgNtfy("https://ntfy.example.com", "bws-token")},
			edits: [][2]string{{"answer_topic = \"answers\"", "answer_topic = \"answers\"\ntimeout = \"10m\"\nssh_timeout = \"110s\""}}},
		{name: "a project", edits: [][2]string{add("[project.ci]\nstore = \"main\"\n" +
			"project = \"00000000-0000-4000-8000-0000aaaabbbb\"\nclients = [\"laptop\"]\nask = \"always\"\n")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			live := e.pgConfig(t, c.live...)
			pgWrite(t, filepath.Join(e.etc, "broker.toml"), live)
			cfg := e.pgConfig(t, append(c.live, c.edits...)...)
			// Not the first apply: that one keeps a copy until health.sh passes.
			old := e.pgTree(t, "old", live)
			// Both ways: a rollback takes the change back.
			for _, step := range []struct{ cfg, kh string }{{cfg, c.knownHosts}, {live, ""}} {
				tree := e.pgTree(t, "normal", step.cfg)
				pgWrite(t, filepath.Join(tree, "known_hosts"), step.kh)
				for _, script := range []string{"check.sh", "apply.sh"} {
					if code, out := e.run(t, script, tree, old); code != 0 {
						t.Fatalf("%s: exit %d:\n%s", script, code, out)
					}
				}
				got, err := os.ReadFile(filepath.Join(e.etc, "broker.toml"))
				if err != nil || string(got) != step.cfg {
					t.Fatalf("the live config is not the new one (%v)", err)
				}
			}
		})
	}
}

// TestPullgateRemovedToolStoreRollback: a rollback brings back a sops and
// a command store too. config-diff says more about these two, and shows
// also the longest one in full: a rollback refuses a line that is cut.
func TestPullgateRemovedToolStoreRollback(t *testing.T) {
	for name, keys := range map[string]string{
		"sops": "program = \"/usr/local/bin/sops\"\nfile = \"/etc/nodkey/s.enc.yaml\"\n" +
			"age_key_file = \"${CREDENTIALS_DIRECTORY}/sops-age-key\"\n",
		"command": "program = \"/usr/local/bin/tool\"\nargs = [\"show\", \"a \\\"b\\\"\", \"{id}\"]\n" +
			"token_file = \"${CREDENTIALS_DIRECTORY}/tool-token\"\ntoken_env = \"TOOL_TOKEN\"\n",
		"command, long": "program = \"/" + strings.Repeat("p", 497) + "\"\nargs = [\"{id}\", \"" + strings.Repeat("a", 250) + "\", \"" +
			strings.Repeat("b", 250) + "\"]\ntoken_file = \"/" + strings.Repeat("t", 497) + "\"\ntoken_env = \"TOOL_TOKEN\"\n",
		"sops, two spaces": "program = \"/usr/local/bin/sops  \u0441\"\nfile = \"/etc/nodkey/s  1.enc.yaml\"\n" +
			"age_key_file = \"${CREDENTIALS_DIRECTORY}/sops-age-key\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			typ, _, _ := strings.Cut(name, ",")
			with := [2]string{"[secret.github-token]", "[store.spare]\ntype = \"" + typ + "\"\n" + keys + "\n[secret.github-token]"}
			e := newPGEnv(t)
			pgWrite(t, filepath.Join(e.etc, "broker.toml"), e.pgConfig(t, with))
			old := e.pgTree(t, "old", e.pgConfig(t, with))
			if code, out := e.run(t, "apply.sh", e.pgTree(t, "new", e.pgConfig(t)), old); code != 0 {
				t.Fatalf("the commit that removes the store: exit %d:\n%s", code, out)
			}
			back := e.pgTree(t, "back", e.pgConfig(t, with))
			if code, out := e.run(t, "check.sh", back, ""); code == 0 {
				t.Errorf("a new commit may add the store:\n%s", out)
			}
			e.extra, e.rollback = []string{"PULLGATE_OLD_SHA=" + pgCommit}, true
			if code, out := e.run(t, "apply.sh", back, ""); code != 0 {
				t.Errorf("the rollback: exit %d:\n%s", code, out)
			}
		})
	}
}

// TestPullgateRemovedStoreRollback: a rollback brings a store back that
// the failed commit removed, but only when it takes back this very commit,
// over the very files that it installed, to the very files that were live
// before it. Any other new store stays refused, also in a rollback.
func TestPullgateRemovedStoreRollback(t *testing.T) {
	const (
		commit  = pgCommit // PULLGATE_SHA of each apply (run)
		file    = "token_file = \"${CREDENTIALS_DIRECTORY}/bws-token\"\n"
		program = "program = \"/usr/local/bin/bws\"\n"
		hostKey = "web-9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
	)
	store := "[store.spare]\ntype = \"bws\"\n" + program + file + "\n"
	spare := [2]string{"[secret.github-token]", store + "[secret.github-token]"}
	other := [2]string{"[secret.github-token]", strings.Replace(store, "bin/bws", "bin/other", 1) + "[secret.github-token]"}
	live := func(e *pgEnv) string { return filepath.Join(e.etc, "broker.toml") }
	note := func(e *pgEnv) string { return filepath.Join(e.etc, "pullgate-files-go-back") }
	for _, c := range []struct {
		name string
		// before and after change the host before and after the apply of
		// the commit that removes the store.
		before, after func(t *testing.T, e *pgEnv)
		back          [2]string // the store in the config of the rollback
		failed        string    // PULLGATE_OLD_SHA, the commit that failed
		hosts         string    // the known_hosts of the rollback
		normal        bool      // not a rollback, but a new commit
		ok            bool
	}{
		{name: "the rollback", back: spare, failed: commit, ok: true},
		{name: "a new commit", back: spare, failed: commit, normal: true},
		{name: "another store than before", back: other, failed: commit},
		{name: "another known_hosts than before", back: spare, failed: commit, hosts: hostKey},
		{name: "another commit failed", back: spare, failed: strings.Repeat("2", 40)},
		{name: "no failed commit", back: spare},
		{name: "root changed the config before the apply", back: spare, failed: commit, before: func(t *testing.T, e *pgEnv) {
			t.Helper()
			pgWrite(t, live(e), e.pgConfig(t, spare)+"# by hand\n")
		}},
		{name: "root changed the config after the apply", back: spare, failed: commit, after: func(t *testing.T, e *pgEnv) {
			t.Helper()
			pgWrite(t, live(e), e.pgConfig(t)+"# by hand\n")
		}},
		{name: "root changed known_hosts after the apply", back: spare, failed: commit, after: func(t *testing.T, e *pgEnv) {
			t.Helper()
			pgWrite(t, filepath.Join(e.etc, "known_hosts"), hostKey)
		}},
		{name: "no note", back: spare, failed: commit, after: func(t *testing.T, e *pgEnv) {
			t.Helper()
			if err := os.Remove(note(e)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a second rollback", back: spare, failed: commit, after: func(t *testing.T, e *pgEnv) {
			t.Helper()
			e.rollback = true
			if code, out := e.run(t, "apply.sh", e.pgTree(t, "back", e.pgConfig(t, spare)), ""); code != 0 {
				t.Fatalf("the first rollback: exit %d:\n%s", code, out)
			}
			// Then root removes the store by hand.
			pgWrite(t, live(e), e.pgConfig(t))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			pgWrite(t, live(e), e.pgConfig(t, spare))
			if c.before != nil {
				c.before(t, e)
			}
			old := e.pgTree(t, "old", e.pgConfig(t, spare))
			if code, out := e.run(t, "apply.sh", e.pgTree(t, "new", e.pgConfig(t)), old); code != 0 {
				t.Fatalf("the commit that removes the store: exit %d:\n%s", code, out)
			}
			e.extra = []string{"PULLGATE_OLD_SHA=" + c.failed}
			if c.after != nil {
				c.after(t, e)
			}
			tree := e.pgTree(t, "back", e.pgConfig(t, c.back))
			pgWrite(t, filepath.Join(tree, "known_hosts"), c.hosts)
			scripts := []string{"apply.sh"}
			if c.normal {
				scripts = []string{"check.sh", "apply.sh"} // a rollback runs no check
			}
			before := e.liveSum(t)
			e.rollback = !c.normal
			for _, script := range scripts {
				code, out := e.run(t, script, tree, old)
				if (code == 0) != c.ok || (e.liveSum(t) != before) != c.ok {
					t.Errorf("%s: exit %d, want it to work: %t:\n%s", script, code, c.ok, out)
				}
				if !c.ok && !strings.Contains(out, `store "spare": new store`) {
					t.Errorf("%s: the refusal does not name the store:\n%s", script, out)
				}
			}
			if c.ok {
				if code, out := e.run(t, "health.sh", old, ""); code != 0 {
					t.Errorf("health.sh: exit %d:\n%s", code, out)
				}
			}
		})
	}

	// An apply that fails puts the old files back itself, and leaves no
	// note.
	e := newPGEnv(t)
	pgWrite(t, live(e), e.pgConfig(t, spare))
	pgWrite(t, filepath.Join(e.fake, "restart-fails"), "1\n")
	code, out := e.run(t, "apply.sh", e.pgTree(t, "new", e.pgConfig(t)), e.pgTree(t, "old", e.pgConfig(t, spare)))
	if data, err := os.ReadFile(note(e)); code == 0 || err != nil || len(data) != 0 {
		t.Errorf("a failed apply: exit %d, note %q (%v):\n%s", code, data, err, out)
	}

	// Root installs the very files of the commit by hand while its apply
	// runs. The apply installs nothing, so the rollback has nothing to take
	// back, and the change by hand stays.
	e = newPGEnv(t)
	pgWrite(t, live(e), e.pgConfig(t, spare))
	next, last := e.pgTree(t, "new", e.pgConfig(t)), e.pgTree(t, "old", e.pgConfig(t, spare))
	fake := filepath.Join(e.bin, "systemctl")
	if err := os.Rename(fake, fake+".real"); err != nil {
		t.Fatal(err)
	}
	pgScript(t, fake, "[ \"$1\" != is-active ] || cat '"+next+"/broker.toml' >'"+live(e)+"'\nexec '"+fake+".real' \"$@\"\n")
	if code, out := e.run(t, "apply.sh", next, last); code == 0 || !strings.Contains(out, "changed while this apply ran") {
		t.Fatalf("a change during the apply: exit %d:\n%s", code, out)
	}
	e.rollback, e.extra = true, []string{"PULLGATE_OLD_SHA=" + commit}
	before := e.liveSum(t)
	if code, out := e.run(t, "apply.sh", last, next); code == 0 || e.liveSum(t) != before {
		t.Errorf("a rollback of an apply that installed nothing brought the store back: exit %d:\n%s", code, out)
	}
}

// runShell runs a line of /bin/sh with $1 = arg and only the environment
// env, and returns the exit code and the output.
func runShell(t *testing.T, line, arg string, env []string) (int, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", line, "sh", arg) //nolint:gosec // G204: a line of the test.
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}
