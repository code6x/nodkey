package sealtap

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The tests of the pullgate recipe on a host that had nodkey, the name of
// sealtap up to 0.15.x (docs/setup.md section 13, "From nodkey to sealtap"):
// a host that is not moved is refused before anything changes, and a moved
// host works with the old paths and the old key names. The container test,
// with the real recipe of nodkey, is contrib/pullgate/test/move.sh.

// movedHost makes root, the root folder of a host as "sealtap setup move"
// leaves it, and with a phase, the state of the move.
func movedHost(t *testing.T, root, phase string) {
	t.Helper()
	for link, target := range map[string]string{
		"usr/local/bin/nodkey": "sealtap", "etc/nodkey": "sealtap", "var/lib/nodkey": "sealtap",
		"etc/systemd/system/nodkey.service": "/dev/null",
	} {
		p := filepath.Join(root, link)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	if phase != "" {
		movePhase(t, root, phase)
	}
}

func movePhase(t *testing.T, root, phase string) {
	t.Helper()
	pgWrite(t, filepath.Join(root, "var/lib/sealtap-move/state.json"), "{\n \"format\": 1,\n \"kind\": \"broker\",\n \"phase\": \""+phase+"\",\n \"step\": \"unit\"\n}\n")
}

// notMoved are the hosts that no script of the recipe may touch.
var notMoved = []struct {
	name string
	make func(t *testing.T, root string)
	want string
}{
	{"only the program", func(t *testing.T, root string) { pgWrite(t, filepath.Join(root, "usr/local/bin/nodkey"), "") },
		"this host has nodkey, the old name of sealtap (/usr/local/bin/nodkey), and is not moved to sealtap"},
	{"a broker of nodkey", func(t *testing.T, root string) {
		for _, p := range []string{"usr/local/bin/nodkey", "etc/nodkey/broker.toml", "var/lib/nodkey/audit.jsonl", "etc/systemd/system/nodkey.service"} {
			pgWrite(t, filepath.Join(root, p), "")
		}
	}, "(/usr/local/bin/nodkey, /etc/nodkey, /var/lib/nodkey, /etc/systemd/system/nodkey.service)"},
	{"a move in the middle, as the check user sees it", func(t *testing.T, root string) {
		movedHost(t, root, "")
		p := filepath.Join(root, "usr/local/bin/nodkey")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		pgWrite(t, p, "")
	}, "was moved from nodkey to sealtap, but not to the end, or /usr/local/bin/nodkey of nodkey is there again. Fix: as root, run sealtap setup move --check"},
	{"nodkey is there again, and the state of the move was removed", func(t *testing.T, root string) {
		movedHost(t, root, "")
		pgWrite(t, filepath.Join(root, "etc/systemd/user/nodkey-ssh-agent.service"), "")
	}, "or /etc/systemd/user/nodkey-ssh-agent.service of nodkey is there again. Fix: as root, run sealtap setup move --check"},
	{"a link to another folder", func(t *testing.T, root string) {
		movedHost(t, root, "")
		p := filepath.Join(root, "etc/nodkey")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/srv/nodkey", p); err != nil {
			t.Fatal(err)
		}
	}, "(/etc/nodkey)"},
	{"a move in the middle", func(t *testing.T, root string) { movedHost(t, root, "move") },
		"stopped in the middle. Fix: as root, run sealtap setup move to go on, or sealtap setup move --back to undo it"},
	{"a way back in the middle", func(t *testing.T, root string) { movedHost(t, root, "back") },
		"stopped in the middle. Fix: as root, run sealtap setup move --back to finish it, or sealtap setup move to go to sealtap again"},
	{"a state that nobody knows", func(t *testing.T, root string) { movedHost(t, root, "other") },
		"cannot read in "},
	{"nodkey is there again", func(t *testing.T, root string) {
		movedHost(t, root, "moved")
		pgWrite(t, filepath.Join(root, "etc/systemd/user/nodkey-ssh-agent.service"), "")
	}, "was moved from nodkey to sealtap, and /etc/systemd/user/nodkey-ssh-agent.service of nodkey is there again. Fix: as root, run sealtap setup move --check"},
}

// TestPullgateNotMoved: on a host that still has nodkey, or where a move
// stopped in the middle, each check and apply of both instances fails with
// the fix, and changes nothing.
func TestPullgateNotMoved(t *testing.T) {
	for _, c := range notMoved {
		t.Run(c.name, func(t *testing.T) {
			pg := newPGEnv(t)
			c.make(t, filepath.Join(pg.dir, "root"))
			before := pg.liveSum(t)
			tree := pg.pgTree(t, "good", pg.pgConfig(t, pgReloadSafe))
			for _, script := range []string{"check.sh", "apply.sh"} {
				if code, out := pg.run(t, script, tree, ""); code != 1 || !strings.Contains(out, c.want) || !strings.Contains(out, "Fix: as root") ||
					!strings.Contains(out, "docs/setup.md section 13") {
					t.Errorf("%s: exit %d, want 1 and %q; output:\n%s", script, code, c.want, out)
				}
			}
			if pg.liveSum(t) != before || pg.calls(t) != "" {
				t.Errorf("the live config changed, or the broker was reloaded: calls %q", pg.calls(t))
			}
			e := newHostEnv(t)
			c.make(t, filepath.Join(e.dir, "root"))
			good := e.tree(t, hostYML(hostOld))
			if code, out := e.check(t, good, ""); code != 1 || !strings.Contains(out, c.want) {
				t.Errorf("host-check.sh: exit %d, want 1 and %q; output:\n%s", code, c.want, out)
			}
			if code, out := e.run(t, "host-apply.sh", hostRun{tree: good}); code != 1 || !strings.Contains(out, c.want) || !strings.Contains(out, "Nothing was changed") || e.calls(t) != "" {
				t.Errorf("host-apply.sh: exit %d, want 1 and %q; output:\n%s\ncalls:\n%s", code, c.want, out, e.calls(t))
			}
			// setup.sh: never a new host, also with no sealtap on it.
			h := newNewHost(t)
			c.make(t, filepath.Join(h.dir, "root"))
			for _, role := range []string{"host", "broker"} {
				if code, out := h.setup(t, role); code != 1 || !strings.Contains(out, "PROBLEM: ") || !strings.Contains(out, c.want) ||
					!strings.Contains(out, "This run changed nothing") || !strings.Contains(out, "pullgate wrote no config and enabled no unit") {
					t.Errorf("setup.sh %s: exit %d, want 1 and %q; output:\n%s", role, code, c.want, out)
				}
			}
			if h.installed() || h.calls(t) != "" || h.markText(t) != "" {
				t.Errorf("setup.sh installed something; calls:\n%s", h.calls(t))
			}
		})
	}
}

// moveKnownHosts makes the live config name known_hosts by its old path,
// as a moved host has it, and returns the edit for a commit.
func (e *pgEnv) moveKnownHosts(t *testing.T, target string) [2]string {
	t.Helper()
	old := filepath.Join(e.dir, "etc-nodkey")
	if target != "" {
		if err := os.Symlink(target, old); err != nil {
			t.Fatal(err)
		}
	}
	edit := [2]string{`known_hosts = "` + e.etc + `/known_hosts"`, `known_hosts = "` + old + `/known_hosts"`}
	pgWrite(t, filepath.Join(e.etc, "broker.toml"), e.pgConfig(t, edit))
	e.runFake(t, "status", "started")
	return edit
}

// TestPullgateMovedKnownHosts: known_hosts by its old path, through the link
// of the move, passes the check, the apply and the setup, and the apply
// installs the file where the broker reads it. Without the link, or with
// another one, it is refused.
func TestPullgateMovedKnownHosts(t *testing.T) {
	e := newPGEnv(t)
	movedHost(t, filepath.Join(e.dir, "root"), "moved")
	edit := e.moveKnownHosts(t, "etc")
	tree := e.pgTree(t, "good", e.pgConfig(t, edit, pgReloadSafe))
	pgWrite(t, filepath.Join(tree, "known_hosts"), "# a new line\n")
	if code, out := e.run(t, "check.sh", tree, ""); code != 0 {
		t.Errorf("check.sh: exit %d:\n%s", code, out)
	}
	if code, out := e.run(t, "apply.sh", tree, ""); code != 0 || e.calls(t) != "reload" {
		t.Errorf("apply.sh: exit %d, calls %q:\n%s", code, e.calls(t), out)
	}
	if got := string(readFile(t, filepath.Join(e.dir, "etc-nodkey", "known_hosts"))); got != "# a new line\n" {
		t.Errorf("the broker reads known_hosts %q", got)
	}
	if code, out := e.run(t, "health.sh", tree, ""); code != 0 {
		t.Errorf("health.sh: exit %d:\n%s", code, out)
	}
	// Back to the new path is a change of the gate: a step for root.
	if code, out := e.run(t, "check.sh", e.pgTree(t, "new-path", e.pgConfig(t)), ""); code != 1 || !strings.Contains(out, "Refused") {
		t.Errorf("another path: exit %d:\n%s", code, out)
	}

	for name, target := range map[string]string{"no link": "", "another link": "var"} {
		t.Run(name, func(t *testing.T) {
			e := newPGEnv(t)
			edit := e.moveKnownHosts(t, target)
			before := e.liveSum(t)
			tree := e.pgTree(t, "good", e.pgConfig(t, edit, pgReloadSafe))
			for _, script := range []string{"check.sh", "apply.sh"} {
				if code, out := e.run(t, script, tree, ""); code != 1 || !strings.Contains(out, "needs known_hosts = \""+e.etc+"/known_hosts\"") || !strings.Contains(out, "Fix: change it") {
					t.Errorf("%s: exit %d:\n%s", script, code, out)
				}
			}
			if e.liveSum(t) != before || e.calls(t) != "" {
				t.Errorf("the live config changed, or the broker was reloaded: calls %q", e.calls(t))
			}
		})
	}
}

// oldYML gives a host.yml the names of nodkey.
func oldYML(yml string) string {
	return strings.ReplaceAll(strings.ReplaceAll(yml, "sealtap_", "nodkey_"), "/etc/sealtap/", "/etc/nodkey/")
}

// TestPullgateHostOldNames: a host.yml with the key names of nodkey passes
// and works as one with the names of today, and a change of only the names
// is no change.
func TestPullgateHostOldNames(t *testing.T) {
	e := newHostEnv(t)
	movedHost(t, filepath.Join(e.dir, "root"), "moved")
	yml := hostYML(hostOld, "sealtap_restart: false\nsealtap_ssh_keys:\n  - name: deploy\n")
	old, now := e.tree(t, oldYML(yml)), e.tree(t, yml)
	for _, c := range []struct{ name, tree, old string }{
		{"the first commit", old, ""}, {"the same", old, old}, {"to the new names", now, old}, {"back to the old names", old, now},
	} {
		if code, out := e.check(t, c.tree, c.old); code != 0 || !strings.Contains(out, "(sealtap_version "+hostOld+")") {
			t.Errorf("%s: host-check.sh: exit %d, output:\n%s", c.name, code, out)
		}
		code, out := e.run(t, "host-summary.sh", hostRun{tree: c.tree, old: c.old})
		if code != 0 || strings.Contains(out, "host.yml still has key names of nodkey") != (c.tree == old) ||
			c.old != "" && !strings.Contains(out, "host.yml: no key changed.") {
			t.Errorf("%s: host-summary.sh: exit %d, output:\n%s", c.name, code, out)
		}
	}
	// The first commit after the move: only the version, with the old names.
	pgWrite(t, filepath.Join(e.fake, "version"), hostNew+"\n")
	next := e.tree(t, strings.Replace(oldYML(yml), hostOld, hostNew, 1))
	if code, out := e.check(t, next, old); code != 0 {
		t.Errorf("a new version: exit %d, output:\n%s", code, out)
	}
	if code, out := e.run(t, "host-summary.sh", hostRun{tree: next, old: old}); code != 0 || !strings.Contains(out, "  sealtap_version: "+hostOld+" → "+hostNew+"\n") ||
		!strings.Contains(out, "sealtap_restart is false") {
		t.Errorf("a new version: exit %d, output:\n%s", code, out)
	}
	if code, out := e.check(t, old, old); code != 1 || !strings.Contains(out, "nodkey_version "+hostOld+" is older than the installed sealtap "+hostNew) {
		t.Errorf("the version before the move: exit %d, output:\n%s", code, out)
	}
	pgWrite(t, filepath.Join(e.fake, "version"), hostOld+"\n")
	// A later version, and another key under its other name: still refused.
	more := e.tree(t, strings.Replace(yml, hostOld, hostNew, 1)+"sealtap_memory_max: 2G\n")
	if code, out := e.check(t, more, old); code != 1 || !strings.Contains(out, "sealtap_version changes, and so does sealtap_memory_max") {
		t.Errorf("a new version with another key: exit %d, output:\n%s", code, out)
	}
	both := e.tree(t, yml+"nodkey_restart: true\n")
	if code, out := e.check(t, both, old); code != 1 || !strings.Contains(out, "it has both sealtap_restart and nodkey_restart") {
		t.Errorf("both names: exit %d, output:\n%s", code, out)
	}
	if code, out := e.run(t, "host-apply.sh", hostRun{tree: old}); code != 0 || !strings.Contains(e.calls(t), "ansible-playbook ") {
		t.Errorf("host-apply.sh: exit %d, output:\n%s", code, out)
	}
}

// TestPullgateHostOldRecord: while an instance still has the recipe of
// nodkey, the host instance changes nothing: that instance would stay on
// scripts that look for nodkey.service. A record with no config is of an
// instance that is gone.
func TestPullgateHostOldRecord(t *testing.T) {
	e := newHostEnv(t)
	pgWrite(t, filepath.Join(e.pgetc, "nodkey-broker.recipe"), "url = \"https://github.com/code6x/nodkey/releases/download/v0.15.1/nodkey_0.15.1_pullgate.tar.gz\"\n"+
		"repo = \"code6x/nodkey\"\nversion = \"0.15.1\"\nfile = \"nodkey_0.15.1_pullgate.tar.gz\"\n")
	tree := e.tree(t, hostYML(hostOld))
	if code, out := e.run(t, "host-apply.sh", hostRun{tree: tree}); code != 0 {
		t.Errorf("a record with no config: exit %d, output:\n%s", code, out)
	}
	calls := e.calls(t)
	pgWrite(t, filepath.Join(e.pgetc, "nodkey-broker.toml"), "")
	if code, out := e.run(t, "host-apply.sh", hostRun{tree: tree}); code != 1 || e.calls(t) != calls ||
		!strings.Contains(out, "the pullgate instance nodkey-broker still has the recipe of nodkey") || !strings.Contains(out, "Fix: as root") {
		t.Errorf("an instance with the recipe of nodkey: exit %d, output:\n%s\ncalls:\n%s", code, out, e.calls(t))
	}
}

// TestPullgateHealthOldNames: health.sh --binary reads the restart setting
// also by its old name.
func TestPullgateHealthOldNames(t *testing.T) {
	e := newPGEnv(t)
	// The "broker" is this test: not the installed sealtap.
	pgWrite(t, filepath.Join(e.fake, "pid"), strconv.Itoa(os.Getpid())+"\n")
	e.runFake(t, "status", "started")
	e.args = []string{"--binary"}
	e.extra = []string{"NKH_ROOT_UID=" + strconv.Itoa(os.Getuid()), "NKH_SEALTAP=" + filepath.Join(e.bin, "sealtap")}
	for yml, want := range map[string]int{"nodkey_restart: false\n": 0, "nodkey_restart: true\n": 1, "nodkey_restart: \"false\"\n": 1} {
		tree := filepath.Join(e.dir, "trees", "host")
		pgWrite(t, filepath.Join(tree, "host.yml"), "nodkey_version: \"0.16.0\"\n"+yml)
		if code, out := e.run(t, "health.sh", tree, ""); code != want || want == 0 && !strings.Contains(out, "sealtap_restart is false: restart it as root") {
			t.Errorf("%q: exit %d, want %d; output:\n%s", yml, code, want, out)
		}
	}
}

// moveBlock is the script in the block of docs/setup.md section 13, "A broker
// host with pullgate", with the paths below dir. The whole block, with a
// real pullgate and a real move, is contrib/pullgate/test/move.sh.
func moveBlock(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile("docs/setup.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok1 := strings.Cut(string(b), "\ncat >/root/sealtap-switch.new <<'EOF'\n")
	script, after, ok2 := strings.Cut(rest, "\nEOF\n")
	if !ok1 || !ok2 {
		t.Fatal("docs/setup.md has no block that writes /root/sealtap-switch.new")
	}
	// What starts the script comes after its end, and it is one function: so
	// a paste that was cut starts nothing, also when the whole block follows.
	if strings.Contains(script, "systemd-run") || !strings.HasSuffix(script, "\n}\nmain") ||
		!strings.HasPrefix(after, "mv -f /root/sealtap-switch.new /root/sealtap-switch.sh\nsh -n /root/sealtap-switch.sh &&\n  systemd-run ") {
		t.Error("the block must start the script only after its last line and after sh -n")
	}
	cut := script[:strings.Index(script, "== 2.")]
	if err := exec.CommandContext(t.Context(), "sh", "-n", "-c", cut+"\ncat >/root/sealtap-switch.new <<'EOF'\n"+script).Run(); err == nil { //nolint:gosec // the script of docs/setup.md
		t.Error("sh -n takes a script of a paste that was cut and a whole one after it")
	}
	for _, p := range []string{"/etc/pullgate/", "/etc/nodkey", "/root/", "/var/lib/", "/usr/local/lib/pullgate/", "/opt/"} {
		if !strings.Contains(script, p) {
			t.Fatalf("the block does not name %s: change this test with it", p)
		}
		script = strings.ReplaceAll(script, p, dir+p)
	}
	return script
}

// TestMoveBlock runs the script of the block with a fake pullgate and a fake
// sealtap: which commands run, in which order, and what it says last. Before
// the move began, each failure leaves nodkey and pullgate as they are.
func TestMoveBlock(t *testing.T) {
	const (
		fetch     = "pullgate recipe fetch https://github.com/code6x/sealtap/releases/download/v0.16.0/sealtap_0.16.0_pullgate.tar.gz"
		getRole   = "host-get-recipe.sh 0.16.0"
		install   = "install.sh --version 0.16.0"
		move      = "sealtap setup move"
		bootstrap = "pullgate bootstrap --add --recipe https://github.com/code6x/sealtap/releases/download/v0.16.0/sealtap_0.16.0_pullgate.tar.gz --replace-config" +
			" --instance nodkey-broker --recipe-instance sealtap-broker --repo ssh://git@github.com/owner/config.git" +
			" --instance nodkey-host --recipe-instance sealtap-host --repo ssh://git@github.com/owner/host-data.git --known-hosts /etc/pullgate/nodkey-host.known_hosts"
	)
	both := func(what string) []string {
		return []string{"pullgate status nodkey-broker --" + what, "pullgate status nodkey-host --" + what}
	}
	join := func(l ...[]string) []string {
		var all []string
		for _, x := range l {
			all = append(all, x...)
		}
		return all
	}
	get := []string{"pullgate doctor", fetch, getRole, install}
	rest := join([]string{bootstrap}, both("resume"), []string{"sealtap doctor broker", "pullgate doctor"})
	file := func(path, text string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) { pgWrite(t, filepath.Join(dir, path), text) }
	}
	// begun is a host where an earlier paste stopped in the move, with this
	// phase, and with sealtap VERSION.
	begun := func(phase, version string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			movePhase(t, dir, phase)
			file("have", version)(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-broker/paused", "")(t, dir)
		}
	}
	// done is a host where the block came to its end.
	done := func(version string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			movePhase(t, dir, "moved")
			file("have", version)(t, dir)
			for _, n := range []string{"nodkey-broker", "nodkey-host"} {
				file("etc/pullgate/"+n+".recipe", "url = \"https://example.com\"\nrepo = \"code6x/sealtap\"\n")(t, dir)
			}
		}
	}
	for _, c := range []struct {
		name string
		host func(t *testing.T, dir string)
		fail string // this command fails
		want string // the start of the last line
		run  []string
	}{
		{"all is well", nil, "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"the program is there already", file("have", "0.16.0"), "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"an older program is there", file("have", "0.9.0"), "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"a newer program is there", file("have", "0.16.1"), "", "STOPPED: this host has sealtap 0.16.1, and the block does not put the older 0.16.0 in its place. Nothing was changed.", get[:1]},
		{"another version of nodkey", file("nodkey", "0.15.0"), "", "STOPPED: this host does not have nodkey 0.15.1. Nothing was changed.", nil},
		{"an instance that is not there", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "etc/pullgate/nodkey-host.toml")); err != nil {
				t.Fatal(err)
			}
		}, "", "STOPPED: there is no DIR/etc/pullgate/nodkey-host.toml. Nothing was changed.", nil},
		{"a config with no repo", file("etc/pullgate/nodkey-host.toml", "[other]\nurl = \"https://example.com\"\n[repo]\nbranch = \"main\"\n[more]\nurl = \"https://example.com\"\n"), "",
			"STOPPED: cannot read url in [repo] of DIR/etc/pullgate/nodkey-host.toml. Nothing was changed.", nil},
		{"a paused instance", file("var/lib/pullgate/nodkey-host/paused", ""), "", "STOPPED: nodkey-host is paused. Nothing was changed.", nil},
		{"a broken instance", file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {\n    \"sha\": \"\"\n  }\n}\n"), "", "STOPPED: nodkey-host is broken, or an apply runs or was cut off. Nothing was changed.", nil},
		{"an apply that was cut off", file("var/lib/pullgate/nodkey-broker/state.json", "{\n  \"last_tip\": \"\",\n  \"in_progress\": {}\n}\n"), "", "STOPPED: nodkey-broker is broken, or an apply runs or was cut off. Nothing was changed.", nil},
		{"a problem of pullgate", nil, "pullgate doctor", "STOPPED: pullgate has a problem. Nothing was changed.", get[:1]},
		{"a recipe that fails its check", nil, fetch, "STOPPED: sealtap 0.16.0 is not installed; nodkey runs as before.", get[:2]},
		{"a role that fails its check", nil, getRole, "STOPPED: sealtap 0.16.0 is not installed; nodkey runs as before.", get[:3]},
		{"a program that fails its check", nil, install, "STOPPED: sealtap 0.16.0 is not installed; nodkey runs as before.", get},
		{"an apply that breaks in the last moment", file("breaks", ""), "", "STOPPED: nodkey-broker is broken, or an apply runs or was cut off, and pullgate is paused; nodkey runs as before.", join(get, both("pause"))},
		{"a pause that fails", nil, both("pause")[1], "STOPPED: cannot pause all instances; nodkey runs as before.", join(get, both("pause"))},
		{"a move that is refused", nil, move, "STOPPED: the move did not begin; nodkey runs as before, and pullgate too.", join(get, both("pause"), []string{move}, both("resume"))},
		{"a move that is refused, and a resume that fails", file("no-resume", ""), move, "STOPPED: the move did not begin; nodkey runs as before, but an instance is still paused.", join(get, both("pause"), []string{move}, both("resume")[:1])},
		{"a move that stops in the middle", file("begin", ""), move, "STOPPED: the move is not done, and pullgate is paused.", join(get, both("pause"), []string{move})},
		{"a recipe that does not fit", nil, bootstrap, "STOPPED: sealtap runs, but pullgate is paused. Fix what it says above, then paste the block again.", join(get, both("pause"), []string{move, bootstrap})},
		{"a resume that fails", nil, both("resume")[0], "STOPPED: sealtap runs, with the new recipe, but an instance is still paused.", join(get, both("pause"), []string{move, bootstrap}, both("resume")[:1])},
		// A problem that a doctor names can be from before the move.
		{"a problem of the broker at the end", nil, "sealtap doctor broker", "DONE: this host runs sealtap 0.16.0, and pullgate has its recipe. sealtap doctor broker names a problem above.", join(get, both("pause"), []string{move}, rest)},
		// The next paste: it needs no download when the program is there, and
		// never says that nodkey runs.
		{"it goes on when the machine stopped before the move began", func(t *testing.T, dir string) {
			file("root/sealtap-switch.paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-broker/paused", "")(t, dir)
		}, "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"it does not go on, and says that pullgate is still paused", func(t *testing.T, dir string) {
			file("root/sealtap-switch.paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
		}, "pullgate doctor", "STOPPED: pullgate has a problem. This paste changed nothing, but pullgate is still paused.", get[:1]},
		{"it goes on in the move", begun("move", "0.16.0"), "", "DONE: this host runs sealtap 0.16.0", join(both("pause"), []string{move}, rest)},
		{"it goes on after the move", begun("moved", "0.16.0"), "", "DONE: this host runs sealtap 0.16.0", join(both("pause"), []string{move}, rest)},
		{"it goes on with a newer version", begun("move", "0.15.99"), "", "DONE: this host runs sealtap 0.16.0", join(get[1:], both("pause"), []string{move}, rest)},
		{"it goes on, and the download fails", begun("move", "0.15.99"), fetch, "STOPPED: sealtap 0.16.0 is not installed; the move began, so maybe no broker runs: go on with sealtap setup move", get[1:2]},
		{"it goes on, and the pause fails", begun("other", "0.16.0"), both("pause")[0], "STOPPED: cannot pause all instances; the move began, so maybe no broker runs", both("pause")[:1]},
		{"it goes on in the way back", begun("back", "0.16.0"), move, "STOPPED: the move is not done, and pullgate is paused.", join(both("pause"), []string{move})},
		{"it goes on, and an instance is broken", func(t *testing.T, dir string) {
			begun("move", "0.16.0")(t, dir)
			file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {}\n}\n")(t, dir)
		}, "", "STOPPED: nodkey-host is broken, or an apply runs or was cut off. This paste changed nothing, but the move began, so maybe no broker runs: go on with sealtap setup move, or undo it with sealtap setup move --back." +
			" See why with pullgate status nodkey-host. Check the host. Then run pullgate status NAME --resume && pullgate status NAME --pause, and paste the block again.", nil},
		{"only one instance has the new recipe", func(t *testing.T, dir string) {
			done("0.16.0")(t, dir)
			if err := os.Remove(filepath.Join(dir, "etc/pullgate/nodkey-host.recipe")); err != nil {
				t.Fatal(err)
			}
		}, "", "DONE: this host runs sealtap 0.16.0", join(both("pause"), []string{move}, rest)},
		// pullgate bootstrap wrote the configs, and failed after that.
		{"it goes on when the block left both instances paused", func(t *testing.T, dir string) {
			done("0.16.0")(t, dir)
			file("root/sealtap-switch.paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-broker/paused", "")(t, dir)
		}, "", "DONE: this host runs sealtap 0.16.0", join(both("pause"), []string{move}, rest)},
		{"the host is moved, and the state of the move was removed", func(t *testing.T, dir string) {
			done("0.16.0")(t, dir)
			if err := os.RemoveAll(filepath.Join(dir, "var/lib/sealtap-move")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("sealtap", filepath.Join(dir, "etc/nodkey")); err != nil {
				t.Fatal(err)
			}
		}, "", "DONE: this host was moved before. Nothing was changed.", nil},
		{"the host is moved", done("0.16.0"), "", "DONE: this host was moved before. Nothing was changed.", nil},
		{"the host is moved, and has a newer version", done("0.17.0"), "", "DONE: this host was moved before. Nothing was changed.", nil},
		{"the host is moved, and an instance is paused", func(t *testing.T, dir string) {
			done("0.17.0")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
		}, "", "STOPPED: this host is moved, with the new recipe, but nodkey-host is paused. Nothing was changed.", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			// fake NAME: a program that writes its call, and fails when it is
			// $FAIL. more is what it does before that.
			fake := func(more string) string {
				return "#!/bin/sh\ncall=\"${0##*/} $*\"\necho \"$call\" >>\"$DIR/calls\"\n" + more + "[ \"$call\" != \"$FAIL\" ]\n"
			}
			recipe := "$DIR/usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0"
			role := "$DIR/opt/sealtap-ansible-0.16.0/roles/sealtap/files"
			for path, text := range map[string]string{
				"bin/pullgate": fake("[ \"$1\" != recipe ] || [ \"$call\" = \"$FAIL\" ] || { mkdir -p \"" + recipe + "\" && cp \"$DIR/get\" \"" + recipe + "/host-get-recipe.sh\"; }\n[ ! -e \"$DIR/breaks\" ] || [ \"$3\" != --pause ] || printf '{\\n  \"broken\": {}\\n}\\n' >\"$DIR/var/lib/pullgate/$2/state.json\"\n[ ! -e \"$DIR/no-resume\" ] || [ \"$3\" != --resume ] || exit 1\n"),
				"bin/nodkey":   "#!/bin/sh\nv=0.15.1\n[ ! -e \"$DIR/nodkey\" ] || v=$(cat \"$DIR/nodkey\")\necho \"nodkey $v\"\n",
				"bin/sealtap":  "#!/bin/sh\nif [ \"$1\" = version ]; then [ -e \"$DIR/have\" ] && echo \"sealtap $(cat \"$DIR/have\")\"; exit; fi\n" + strings.TrimPrefix(fake("if [ \"$call\" = \""+move+"\" ] && { [ \"$call\" != \"$FAIL\" ] || [ -e \"$DIR/begin\" ]; }; then mkdir -p \"$DIR/var/lib/sealtap-move\" && : >\"$DIR/var/lib/sealtap-move/state.json\"; fi\n"), "#!/bin/sh\n"),
				"get":          fake("[ \"$call\" = \"$FAIL\" ] || { mkdir -p \"" + role + "\" && cp \"$DIR/install\" \"" + role + "/install.sh\"; }\n"),
				"install":      fake(""),
			} {
				pgWrite(t, filepath.Join(dir, path), text)
				if err := os.Chmod(filepath.Join(dir, path), 0o700); err != nil { //nolint:gosec // a fake program of the test
					t.Fatal(err)
				}
			}
			for name, repo := range map[string]string{"nodkey-broker": "config", "nodkey-host": "host-data"} {
				// pullgate wants the host keys again for a repo that is not
				// on github.com.
				hosts := ""
				if name == "nodkey-host" {
					hosts = "known_hosts = \"/etc/pullgate/nodkey-host.known_hosts\"\n"
				}
				pgWrite(t, filepath.Join(dir, "etc/pullgate", name+".toml"),
					"[other]\nurl = \"https://example.com\"\n\n[repo]\n# url = \"no\"\nurl = \"ssh://git@github.com/owner/"+repo+".git\"\nbranch = \"main\"\n"+hosts+"\n[more]\nurl = \"https://example.com\"\n")
			}
			pgWrite(t, filepath.Join(dir, "root/.profile"), "")
			for _, name := range []string{"nodkey-broker", "nodkey-host"} {
				pgWrite(t, filepath.Join(dir, "var/lib/pullgate", name, "state.json"), "{\n  \"last_tip\": \"\"\n}\n")
			}
			if c.host != nil {
				c.host(t, dir)
			}
			pgWrite(t, filepath.Join(dir, "calls"), "")
			cmd := exec.CommandContext(t.Context(), "sh", "-c", moveBlock(t, dir)) //nolint:gosec // the script of docs/setup.md
			cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "DIR=" + dir, "FAIL=" + c.fail}
			out, err := cmd.CombinedOutput()
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			last := lines[len(lines)-1]
			if want := strings.ReplaceAll(c.want, "DIR", dir); !strings.HasPrefix(last, want) || (err == nil) != strings.HasPrefix(want, "DONE") {
				t.Errorf("the last line is %q (%v), want %q", last, err, want)
			}
			// The mark that the block paused the instances goes with the
			// pause, and when a person must resume them: a later paste must
			// not resume an instance that the owner paused.
			_, err = os.Stat(filepath.Join(dir, "root/sealtap-switch.paused"))
			byHand := strings.Contains(last, "Then run pullgate status NAME --resume for each instance") ||
				strings.Contains(last, "but an instance is still paused. Run pullgate status NAME --resume")
			if err == nil && (strings.HasPrefix(last, "DONE") || byHand || strings.HasSuffix(last, "and pullgate too. Fix what it says above.")) {
				t.Errorf("/root/sealtap-switch.paused is still there after %q", last)
			}
			if _, err := os.Stat(filepath.Join(dir, "var/lib/sealtap-move")); err == nil && byHand {
				t.Errorf("the move began, but the block says to resume pullgate: %q", last)
			}
			if n := strings.Count("\n"+string(out), "\nDONE") + strings.Count("\n"+string(out), "\nSTOPPED"); n != 1 {
				t.Errorf("%d lines say how it ended, want 1; output:\n%s", n, out)
			}
			b, err := os.ReadFile(filepath.Join(dir, "calls")) //nolint:gosec // a file of the test
			if err != nil {
				t.Fatal(err)
			}
			if got, want := strings.TrimSpace(string(b)), strings.Join(c.run, "\n"); got != want {
				t.Errorf("it ran:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
