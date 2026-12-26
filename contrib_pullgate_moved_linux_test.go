package sealtap

import (
	"os"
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
