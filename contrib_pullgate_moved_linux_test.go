package sealtap

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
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
	pgWrite(t, filepath.Join(root, "var/lib/sealtap-move/state.json"), "{\n \"format\": 1,\n \"kind\": \"broker\",\n \"phase\": \""+phase+"\",\n \"step\": \"unit\",\n \"from\": \"0.15.1\",\n \"active\": true\n}\n")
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

// moveHostScript puts the real move-host.sh into the root folder dir of a fake
// host, in a recipe folder with a record as pullgate writes it, next to a
// fake host-get-recipe.sh. It returns the path of the script.
func moveHostScript(t *testing.T, dir string) string {
	t.Helper()
	script, err := os.ReadFile("contrib/pullgate/move-host.sh")
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(dir, "usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0")
	files := map[string]string{
		"move-host.sh": string(script),
		// The role that it gets has a fake install.sh.
		"host-get-recipe.sh": fakeCall("[ \"$call\" = \"$FAIL\" ] || { f=${NKH_OPT:-$DIR/opt}/sealtap-ansible-0.16.0/roles/sealtap/files; mkdir -p \"$f\" && cp \"$DIR/install\" \"$f/install.sh\"; }\n"),
		"sub/lib.sh":         "# a file of the recipe\n",
	}
	sums := map[string]string{}
	for name, text := range files {
		pgWrite(t, filepath.Join(folder, name), text)
		sums[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
		if strings.Contains(name, "/") {
			continue
		}
		if err := os.Chmod(filepath.Join(folder, name), 0o700); err != nil { //nolint:gosec // a script of the test
			t.Fatal(err)
		}
	}
	record, err := json.Marshal(map[string]any{"url": moveHostURL, "sha256": strings.Repeat("0", 64), "files": sums})
	if err != nil {
		t.Fatal(err)
	}
	pgWrite(t, filepath.Join(folder, ".pullgate-recipe.json"), string(record))
	return filepath.Join(folder, "move-host.sh")
}

const moveHostURL = "https://github.com/code6x/sealtap/releases/download/v0.16.0/sealtap_0.16.0_pullgate.tar.gz"

// fakeCall is a program that writes its call to $DIR/calls, and fails when
// the call is $FAIL. more is what it does before that.
func fakeCall(more string) string {
	return "#!/bin/sh\ncall=\"${0##*/} $*\"\necho \"$call\" >>\"$DIR/calls\"\n" + more + "[ \"$call\" != \"$FAIL\" ]\n"
}

// moveHost makes a fake broker host with nodkey and two instances in dir,
// with a fake pullgate, sealtap, nodkey and systemd. It returns the script.
func moveHost(t *testing.T, dir string) string {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("move-host.sh takes no fake host from root: run this test as another user")
	}
	for path, text := range map[string]string{
		"bin/pullgate": fakeCall("[ ! -e \"$DIR/slow\" ] || [ \"$1\" != doctor ] || sleep 1\n[ ! -e \"$DIR/breaks\" ] || [ \"$3\" != --pause ] || printf '{\\n  \"broken\": {}\\n}\\n' >\"$DIR/var/lib/pullgate/$2/state.json\"\n[ ! -e \"$DIR/no-resume\" ] || [ \"$3\" != --resume ] || exit 1\n"),
		"bin/nodkey": "#!/bin/sh\nif [ \"$1\" != version ]; then " + strings.TrimPrefix(fakeCall(""), "#!/bin/sh\n") + "exit\nfi\n" +
			"v=0.15.1\n[ ! -e \"$DIR/nodkey\" ] || v=$(cat \"$DIR/nodkey\")\necho \"nodkey $v\"\n",
		"bin/sealtap": "#!/bin/sh\n[ -e \"$DIR/have\" ] || exit 127\nexec \"$DIR/program\" \"$@\"\n",
		// The new broker starts only when the old one ran.
		"program": "#!/bin/sh\nif [ \"$1\" = version ]; then echo \"sealtap $(cat \"$DIR/have\")\"; exit; fi\n" +
			"if [ \"$*\" = 'setup move --check' ] && [ -e \"$DIR/says\" ]; then echo 'sealtap setup move --check' >>\"$DIR/calls\"; cat \"$DIR/says\"; exit 1; fi\n" +
			strings.Replace(strings.TrimPrefix(fakeCall("[ ! -e \"$DIR/breaks-late\" ] || printf '{\\n  \"broken\": {}\\n}\\n' >\"$DIR/var/lib/pullgate/nodkey-host/state.json\"\n"+
				"on=''; if grep -qs '\"active\": true' \"$DIR/var/lib/sealtap-move/state.json\" || { [ \"$call\" = \"sealtap setup move\" ] && grep -qx nodkey \"$DIR/broker\"; }; then on=yes; fi\n"+
				"if [ \"$call\" = \"sealtap setup move\" ] && { [ \"$call\" != \"$FAIL\" ] || [ -e \"$DIR/begin\" ]; }; then mkdir -p \"$DIR/var/lib/sealtap-move\" && : >\"$DIR/var/lib/sealtap-move/state.json\"; [ \"$call\" = \"$FAIL\" ] || echo \"${on:+sealtap}\" >\"$DIR/broker\"; fi\n"+
				"if [ \"$call\" = \"sealtap setup move --back\" ]; then\n"+
				"if [ \"$call\" != \"$FAIL\" ]; then [ ! -e \"$DIR/var/lib/sealtap-move/state.json\" ] || echo \"${on:+nodkey}\" >\"$DIR/broker\"; rm -r \"$DIR/var/lib/sealtap-move\"\n"+
				"elif [ -e \"$DIR/begin\" ]; then echo '  \"phase\": \"back\"' >\"$DIR/var/lib/sealtap-move/state.json\"; rm -f \"$DIR/broker\"; fi\nfi\n"),
				"#!/bin/sh\n"), "${0##*/}", "sealtap", 1),
		"usr/local/lib/pullgate/recipes/code6x/nodkey/0.15.1/host-get-recipe.sh": fakeCall(""),
		"install": strings.Replace(fakeCall("[ \"$call\" = \"$FAIL\" ] || if [ \"$3\" = --bin-dir ]; then cp \"$DIR/program\" \"$4/sealtap\"; else echo \"$2\" >\"$DIR/have\"; fi\n"), "$*", "$1 $2${3:+ $3}", 1),
		// As systemd: the script goes on in the background, with no
		// environment of the person but the one of this test. With slow, it takes a
		// second, and a second one with the same unit is refused.
		"bin/systemd-run": "#!/bin/sh\necho \"$*\" >\"$DIR/unit\"\n[ ! -e \"$DIR/no-systemd\" ] && [ ! -e \"$DIR/loaded\" ] && [ ! -e \"$DIR/loaded.last\" ] || exit 1\n" +
			"if [ -e \"$DIR/slow\" ]; then mkdir \"$DIR/starting\" || exit 1; sleep 1; fi\nwhile [ \"${1#/}\" = \"$1\" ]; do shift; done\n\"$@\" </dev/null >/dev/null 2>&1 &\necho $! >\"$DIR/pid\"\n",
		// The tail of Ubuntu 26.04 can miss the last lines with -f and --pid.
		"bin/tail": "#!/bin/sh\nfor a in \"$@\"; do case $a in -f* | -F* | --follow* | --pid*) echo 'tail -f can miss the last lines'; exit 1 ;; esac; done\nexec /usr/bin/tail \"$@\"\n",
		// broker has the name of the broker that runs.
		"bin/systemctl": "#!/bin/sh\n[ \"$*\" != \"is-active --quiet $(cat \"$DIR/broker\" 2>/dev/null).service\" ] || exit 0\n" +
			"if [ \"$1\" = start ]; then echo \"systemctl $*\" >>\"$DIR/calls\"; [ ! -e \"$DIR/no-start\" ] && echo \"${2%.service}\" >\"$DIR/broker\"; exit; fi\n" +
			// loaded: the unit of a run that was killed is gone at the second look.
			// later: another run started before the second look.
			"case \"$*\" in *LoadState*) rm -f \"$DIR/loaded.last\"; [ ! -e \"$DIR/loaded\" ] || { mv \"$DIR/loaded\" \"$DIR/loaded.last\"; echo loaded; }; [ ! -e \"$DIR/later\" ] || mv \"$DIR/later\" \"$DIR/pid\"; exit ;; esac\npid=$(cat \"$DIR/pid\" 2>/dev/null)\nif [ \"$1\" = show ]; then echo \"${pid:-0}\"; exit; fi\n[ \"$*\" = 'is-active --quiet sealtap-move-host.service' ] && [ -n \"$pid\" ] && kill -0 \"$pid\" 2>/dev/null\n",
	} {
		pgWrite(t, filepath.Join(dir, path), text)
		if err := os.Chmod(filepath.Join(dir, path), 0o700); err != nil { //nolint:gosec // a fake program of the test
			t.Fatal(err)
		}
	}
	moveInstance(t, dir, "nodkey-broker", "nodkey", "nodkey-broker", "config", "")
	// pullgate wants the host keys again for a repo that is not on
	// github.com.
	moveInstance(t, dir, "nodkey-host", "nodkey", "nodkey-host", "host-data", "known_hosts = \"/etc/pullgate/nodkey-host.known_hosts\"\n")
	// Other files of pullgate: the listener, and an instance of another
	// project. Both name nodkey.
	pgWrite(t, filepath.Join(dir, "etc/pullgate/listener.toml"), "instances = [\"nodkey-broker\", \"nodkey-host\", \"web\"]\n")
	moveInstance(t, dir, "web", "example", "nodkey-broker", "web", "")
	pgWrite(t, filepath.Join(dir, "root/.profile"), "")
	pgWrite(t, filepath.Join(dir, "calls"), "")
	pgWrite(t, filepath.Join(dir, "broker"), "nodkey\n")
	return moveHostScript(t, dir)
}

// movedInstances gives the instances of moveHost the recipe of sealtap.
func movedInstances(t *testing.T, dir string) {
	t.Helper()
	moveInstance(t, dir, "nodkey-broker", "sealtap", "sealtap-broker", "config", "")
	moveInstance(t, dir, "nodkey-host", "sealtap", "sealtap-host", "host-data", "known_hosts = \"/etc/pullgate/nodkey-host.known_hosts\"\n")
}

// moveInstance makes the pullgate instance name, with the recipe instance
// kind of code6x/PROJECT. The host instance has no mode in its config, which
// means "ask" too, and only the mode at the top counts.
func moveInstance(t *testing.T, dir, name, project, kind, repo, more string) {
	t.Helper()
	mode := "mode = \"ask\" # each change waits for a tap\n"
	if strings.HasSuffix(kind, "-host") {
		mode = ""
	}
	pgWrite(t, filepath.Join(dir, "etc/pullgate", name+".toml"),
		mode+"[other]\nmode = \"off\"\nurl = \"https://example.com\"\n\n[repo]\n# url = \"no\"\nurl = \"ssh://git@github.com/owner/"+repo+".git\"\nbranch = \"main\"\n"+more+
			"\n[commands]\napply = [\"/usr/local/lib/pullgate/recipes/code6x/"+project+"/0.15.1/apply.sh\"]\n\n[more]\nurl = \"https://example.com\"\n")
	pgWrite(t, filepath.Join(dir, "etc/pullgate", name+".recipe"),
		"url = \"https://github.com/code6x/"+project+"/releases/download/v0.15.1/x.tar.gz\"\nrepo = \"code6x/"+project+"\"\nversion = \"0.15.1\"\ninstance = \""+kind+"\"\n")
	pgWrite(t, filepath.Join(dir, "var/lib/pullgate", name, "state.json"), "{\n  \"last_tip\": \"\"\n}\n")
}

// moveMode gives an instance of the fake host this line for its mode.
func moveMode(name, line string) func(t *testing.T, dir string) {
	return func(t *testing.T, dir string) {
		t.Helper()
		p := filepath.Join(dir, "etc/pullgate", name+".toml")
		b, err := os.ReadFile(p) //nolint:gosec // a file of the test
		if err != nil {
			t.Fatal(err)
		}
		pgWrite(t, p, "# A config.\n"+line+"\n"+strings.TrimPrefix(string(b), "mode = \"ask\" # each change waits for a tap\n"))
	}
}

// moveHostCmd is the script on the fake host dir, where the call fail fails.
func moveHostCmd(t *testing.T, dir, script, fail string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), script, args...) //nolint:gosec // the script of this repo
	cmd.Env = []string{"PATH=/nowhere", "NKM_PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin", "NKM_ROOT=" + dir,
		"NKH_ROOT_UID=" + strconv.Itoa(os.Getuid()), "DIR=" + dir, "FAIL=" + fail}
	return cmd
}

// runMoveHost runs the script, and returns its lines, its exit code, and the
// commands that it ran. The path of dir is left out of all of them.
func runMoveHost(t *testing.T, dir, script, fail string, args ...string) (lines []string, code int, calls string) {
	t.Helper()
	cmd := moveHostCmd(t, dir, script, fail, args...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "calls")) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	clean := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, dir, "")) }
	return strings.Split(clean(string(out)), "\n"), cmd.ProcessState.ExitCode(), clean(string(b))
}

// moveTree is each file and folder below dir with its mode, and each file with
// its time and content too, but not the calls of the fake programs.
func moveTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == filepath.Join(dir, "calls") {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		tree[p] = fi.Mode().String()
		if fi.Mode().IsRegular() {
			text, err := os.ReadFile(p) //nolint:gosec // a file of the test
			if err != nil {
				return err
			}
			tree[p] += fmt.Sprintf(" %v %x", fi.ModTime().UnixNano(), sha256.Sum256(text))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// sameTree says which paths are not the same any more.
func sameTree(t *testing.T, dir string, before map[string]string) {
	t.Helper()
	after := moveTree(t, dir)
	for p, was := range before {
		if after[p] != was {
			t.Errorf("%s was %q, and is %q", p, was, after[p])
		}
		delete(after, p)
	}
	for p := range after {
		t.Errorf("%s is new", p)
	}
}

// moveCase is one run of move-host.sh on a fake host.
type moveCase struct {
	name string
	host func(t *testing.T, dir string)
	fail string // this command fails
	want string // the start of the last line
	run  []string
}

func (c moveCase) test(t *testing.T, args ...string) {
	t.Helper()
	dir := t.TempDir()
	script := moveHost(t, dir)
	if c.host != nil {
		c.host(t, dir)
	}
	lines, code, calls := runMoveHost(t, dir, script, c.fail, args...)
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, c.want) || (code == 0) != strings.HasPrefix(c.want, "DONE") {
		t.Errorf("the last line is %q (exit %d), want %q", last, code, c.want)
	}
	// The mark that the script paused the instances goes with the
	// pause, and when a person must resume them: a later run must
	// not resume an instance that the owner paused.
	_, err := os.Stat(filepath.Join(dir, "root/sealtap-move-host.paused"))
	byHand := strings.Contains(last, "Then run pullgate status NAME --resume for each instance") ||
		strings.Contains(last, "but an instance is still paused. Run pullgate status NAME --resume")
	if err == nil && (strings.HasPrefix(last, "DONE") || byHand || strings.Contains(last, "and pullgate too. Fix what it says above")) {
		t.Errorf("/root/sealtap-move-host.paused is still there after %q", last)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "var/lib/sealtap-move/state.json")); err == nil && byHand && !strings.Contains(string(b), `"moved"`) { //nolint:gosec // a file of the test
		t.Errorf("the move or the way back began, but the script says to resume pullgate: %q", last)
	}
	out := "\n" + strings.Join(lines, "\n")
	if n := strings.Count(out, "\nDONE") + strings.Count(out, "\nSTOPPED"); n != 1 {
		t.Errorf("%d lines say how it ended, want 1; output:\n%s", n, out)
	}
	if want := strings.Join(c.run, "\n"); calls != want {
		t.Errorf("it ran:\n%s\nwant:\n%s", calls, want)
	}
	fi, err := os.Stat(filepath.Join(dir, "root/sealtap-move-host.log"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the log: %v, %v", fi, err)
	}
}

// TestMoveHost runs move-host.sh with a fake pullgate and a fake sealtap:
// which commands run, in which order, and what it says last. Before the move
// began, each failure leaves nodkey and pullgate as they are.
// These tests are not parallel: a fork of another test can still have a
// program open that this one just wrote, and then it does not start.
func TestMoveHost(t *testing.T) {
	const (
		fetch     = "pullgate recipe fetch " + moveHostURL
		getRole   = "host-get-recipe.sh 0.16.0"
		install   = "install.sh --version 0.16.0"
		move      = "sealtap setup move"
		bootstrap = "pullgate bootstrap --add --recipe " + moveHostURL + " --replace-config" +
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
	// begun is a host where an earlier run stopped in the move, with this
	// phase, and with sealtap VERSION. Only after the move a broker runs.
	begun := func(phase, version string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			movePhase(t, dir, phase)
			file("broker", map[string]string{"moved": "sealtap"}[phase])(t, dir)
			file("have", version)(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-broker/paused", "")(t, dir)
		}
	}
	// done is a host where the script came to its end.
	done := func(version string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			movePhase(t, dir, "moved")
			file("broker", "sealtap")(t, dir)
			file("have", version)(t, dir)
			movedInstances(t, dir)
		}
	}
	// wayBack is a host that is back at nodkey, but its instances are paused, and
	// have the recipe of sealtap.
	wayBack := func(more func(t *testing.T, dir string)) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			movedInstances(t, dir)
			file("have", "0.16.0")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-broker/paused", "")(t, dir)
			if more != nil {
				more(t, dir)
			}
		}
	}
	for _, c := range []moveCase{
		{"all is well", nil, "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"the program is there already", file("have", "0.16.0"), "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"an older program is there", file("have", "0.9.0"), "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"a newer program is there", file("have", "0.16.1"), "", "STOPPED: this host has sealtap 0.16.1, and this recipe does not put the older 0.16.0 in its place. Nothing was changed.", get[:1]},
		{"another version of nodkey", file("nodkey", "0.15.0"), "", "STOPPED: this host does not have nodkey 0.15.1. Nothing was changed.", nil},
		{"nodkey is off", file("broker", ""), "", "STOPPED: this host has nodkey 0.15.1, but nodkey does not run. Nothing was changed. The move starts sealtap only when nodkey runs before it." +
			" See why with journalctl -u nodkey.service -b, start it with systemctl start nodkey.service, then run the same command again.", nil},
		{"an instance that is off", moveMode("nodkey-host", "mode = \"off\""), "", "STOPPED: /etc/pullgate/nodkey-host.toml does not have mode = \"ask\", and step 3 writes this mode. Nothing was changed. Write mode = \"ask\" there now, then run the same command again. After DONE, write your own mode there again.", nil},
		{"an instance that asks nobody", moveMode("nodkey-broker", " mode='auto' # no taps"), "", "STOPPED: /etc/pullgate/nodkey-broker.toml does not have mode = \"ask\"", nil},
		{"a mode in another spelling", moveMode("nodkey-broker", "\"mode\" = 'ask'"), "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"moved by hand, and an instance is off", func(t *testing.T, dir string) {
			begun("moved", "0.16.0")(t, dir)
			moveMode("nodkey-broker", "mode = \"off\"")(t, dir)
		}, "", "STOPPED: /etc/pullgate/nodkey-broker.toml does not have mode = \"ask\"", nil},
		{"the host is moved, and an instance is off", func(t *testing.T, dir string) {
			done("0.16.0")(t, dir)
			moveMode("nodkey-broker", "mode = \"off\"")(t, dir)
		}, "", "DONE: this host was moved before. Nothing was changed.", nil},
		{"a config with no repo", file("etc/pullgate/nodkey-host.toml", "[other]\nurl = \"https://example.com\"\n[repo]\nbranch = \"main\"\n[more]\nurl = \"https://example.com\"\n"), "",
			"STOPPED: cannot read url in [repo] of /etc/pullgate/nodkey-host.toml. Nothing was changed.", nil},
		{"a paused instance", file("var/lib/pullgate/nodkey-host/paused", ""), "", "STOPPED: nodkey-host is paused. Nothing was changed.", nil},
		{"a broken instance", file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {\n    \"sha\": \"\"\n  }\n}\n"), "", "STOPPED: nodkey-host is broken, or an apply runs or was cut off. Nothing was changed.", nil},
		{"an apply that was cut off", file("var/lib/pullgate/nodkey-broker/state.json", "{\n  \"last_tip\": \"\",\n  \"in_progress\": {}\n}\n"), "", "STOPPED: nodkey-broker is broken, or an apply runs or was cut off. Nothing was changed.", nil},
		{"a problem of pullgate", nil, "pullgate doctor", "STOPPED: pullgate has a problem. Nothing was changed.", get[:1]},
		{"a role that fails its check", nil, getRole, "STOPPED: sealtap 0.16.0 is not installed; nodkey runs as before.", get[:3]},
		{"no gh, or no GitHub", nil, fetch, "STOPPED: pullgate cannot get the recipe of sealtap 0.16.0 again, or it did not pass its checks, and step 3 needs it. Nothing was changed. Fix what it says above, then run the same command again." +
			" This script gives pullgate no --gh PATH, so your own gh counts only at /usr/bin/gh.", get[:2]},
		{"a program that fails its check", nil, install, "STOPPED: sealtap 0.16.0 is not installed; nodkey runs as before.", get},
		{"an apply that breaks in the last moment", file("breaks", ""), "", "STOPPED: nodkey-broker is broken, or an apply runs or was cut off, and pullgate is paused; nodkey runs as before.", join(get, both("pause"))},
		{"a pause that fails", nil, both("pause")[1], "STOPPED: cannot pause all instances; nodkey runs as before.", join(get, both("pause"))},
		{"a move that is refused", nil, move, "STOPPED: the move did not begin; nodkey runs as before, and pullgate too.", join(get, both("pause"), []string{move}, both("resume"))},
		{"a move that is refused, and a resume that fails", file("no-resume", ""), move, "STOPPED: the move did not begin; nodkey runs as before, but an instance is still paused.", join(get, both("pause"), []string{move}, both("resume")[:1])},
		// An apply that ran at the pause can fail after it.
		{"a move that is refused, and an apply that broke meanwhile", file("breaks-late", ""), move, "STOPPED: the move did not begin: nodkey runs as before, but nodkey-host is broken, or an apply runs or was cut off. So pullgate stays paused." +
			" See why with pullgate status nodkey-host. Fix that. Then run pullgate status NAME --resume for each instance, and run the same command again.", join(get, both("pause"), []string{move})},
		{"an apply that broke meanwhile", file("breaks-late", ""), "", "STOPPED: sealtap runs, and pullgate has its recipe, but nodkey-host is broken, or an apply runs or was cut off. So pullgate stays paused. See why with pullgate status nodkey-host." +
			" Check the host. Then run pullgate status nodkey-host --resume && pullgate status nodkey-host --pause, and run the same command again.", join(get, both("pause"), []string{move, bootstrap})},
		{"a move that stops in the middle", file("begin", ""), move, "STOPPED: the move is not done, and pullgate is paused.", join(get, both("pause"), []string{move})},
		{"a recipe that does not fit", nil, bootstrap, "STOPPED: sealtap runs, but pullgate is paused. Fix what it says above, then run the same command again: it goes on from here. When GitHub or the git host does not answer, wait, and leave pullgate paused until then.", join(get, both("pause"), []string{move, bootstrap})},
		{"a resume that fails", nil, both("resume")[0], "STOPPED: sealtap runs, and pullgate has the recipe of sealtap, but an instance is still paused.", join(get, both("pause"), []string{move, bootstrap}, both("resume")[:1])},
		// A problem that a doctor names can be from before the move.
		{"a problem of the broker at the end", nil, "sealtap doctor broker", "DONE: this host runs sealtap 0.16.0, and pullgate has its recipe. sealtap doctor broker names a problem above.", join(get, both("pause"), []string{move}, rest)},
		// The next run: it needs no download when the program is there, and
		// never says that nodkey runs.
		{"it goes on when the machine stopped before the move began", func(t *testing.T, dir string) {
			file("root/sealtap-move-host.paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-broker/paused", "")(t, dir)
		}, "", "DONE: this host runs sealtap 0.16.0", join(get, both("pause"), []string{move}, rest)},
		{"it does not go on, and says that pullgate is still paused", func(t *testing.T, dir string) {
			file("root/sealtap-move-host.paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
		}, "pullgate doctor", "STOPPED: pullgate has a problem. This run changed nothing, but pullgate is still paused.", get[:1]},
		{"it goes on in the move", begun("move", "0.16.0"), "", "DONE: this host runs sealtap 0.16.0", join(both("pause"), []string{move}, rest)},
		{"it goes on after the move", begun("moved", "0.16.0"), "", "DONE: this host runs sealtap 0.16.0", join(get[1:2], both("pause"), []string{move}, rest)},
		{"it goes on in a move that began when nodkey was off", func(t *testing.T, dir string) {
			begun("move", "0.16.0")(t, dir)
			file("var/lib/sealtap-move/state.json", "{\n \"phase\": \"move\",\n \"from\": \"0.15.1\"\n}\n")(t, dir)
		}, "", "STOPPED: pullgate has the recipe of sealtap, and is paused, but sealtap does not run. See why with journalctl -u sealtap.service -b, start it with systemctl start sealtap.service, then run the same command again.",
			join(both("pause"), []string{move, bootstrap})},
		{"it goes on with a newer version", begun("move", "0.15.99"), "", "DONE: this host runs sealtap 0.16.0", join(get[2:], both("pause"), []string{move}, rest)},
		{"it goes on, and the download fails", begun("move", "0.15.99"), getRole, "STOPPED: sealtap 0.16.0 is not installed; the move began, so maybe no broker runs: go on with sealtap setup move", get[2:3]},
		{"it goes on, and the pause fails", begun("other", "0.16.0"), both("pause")[0], "STOPPED: cannot pause all instances; the move began, so maybe no broker runs", both("pause")[:1]},
		{"it goes on in the way back", begun("back", "0.16.0"), move, "STOPPED: the move is not done, and pullgate is paused.", join(both("pause"), []string{move})},
		{"it goes on, and an instance is broken", func(t *testing.T, dir string) {
			begun("move", "0.16.0")(t, dir)
			file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {}\n}\n")(t, dir)
		}, "", "STOPPED: nodkey-host is broken, or an apply runs or was cut off. This run changed nothing, but the move began, so maybe no broker runs: go on with sealtap setup move, or undo it with /usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0/move-host.sh --back." +
			" See why with pullgate status nodkey-host. Check the host. Then run pullgate status NAME --resume && pullgate status NAME --pause, and run the same command again.", nil},
		// The instances have the recipe of sealtap on a host of nodkey: nobody
		// may resume them.
		{"it is refused after a way back that did not come to its end", wayBack(file("root/sealtap-move-host.paused", "")), move,
			"STOPPED: the move is not done, and pullgate is paused. Do what it says above, then run the same command again. To undo the move: /usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0/move-host.sh --back", join(get, both("pause"), []string{move})},
		{"the pause fails after a way back that did not come to its end", wayBack(file("root/sealtap-move-host.paused", "")), both("pause")[0],
			"STOPPED: cannot pause all instances; nodkey runs as before, but pullgate is still paused. Fix what it says above. Leave the instances paused", join(get, both("pause")[:1])},
		{"a way back by hand", wayBack(nil), "",
			"STOPPED: nodkey-host is paused, and pullgate has the recipe of sealtap, but this host has nodkey. Nothing was changed. Leave it paused, and finish the way back: /usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0/move-host.sh --back", nil},
		{"moved by hand, and an instance is broken", func(t *testing.T, dir string) {
			begun("moved", "0.16.0")(t, dir)
			file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {}\n}\n")(t, dir)
		}, "", "STOPPED: nodkey-host is broken, or an apply runs or was cut off. Nothing was changed. See why with pullgate status nodkey-host. Check the host. Then run pullgate status NAME --resume && pullgate status NAME --pause, and", nil},
		{"only one instance has the new recipe", func(t *testing.T, dir string) {
			done("0.16.0")(t, dir)
			file("etc/pullgate/nodkey-host.recipe", "repo = \"code6x/nodkey\"\ninstance = \"nodkey-host\"\n")(t, dir)
		}, "", "DONE: this host runs sealtap 0.16.0", join(get[1:2], both("pause"), []string{move}, rest)},
		{"GitHub goes away after the move", func(t *testing.T, dir string) {
			begun("moved", "0.16.0")(t, dir)
			file("root/sealtap-move-host.paused", "")(t, dir)
		}, fetch, "STOPPED: pullgate cannot get the recipe of sealtap 0.16.0 again, or it did not pass its checks, and step 3 needs it. This run changed nothing: this host is moved, but pullgate is still paused. Fix what it says above, then run", get[1:2]},
		// pullgate bootstrap wrote the configs, and failed after that.
		{"it goes on when an earlier run left both instances paused", func(t *testing.T, dir string) {
			done("0.16.0")(t, dir)
			file("root/sealtap-move-host.paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
			file("var/lib/pullgate/nodkey-broker/paused", "")(t, dir)
		}, "", "DONE: this host runs sealtap 0.16.0", join(get[1:2], both("pause"), []string{move}, rest)},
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
		{"the host is moved, and sealtap is off", func(t *testing.T, dir string) {
			done("0.16.0")(t, dir)
			file("broker", "")(t, dir)
		}, "", "STOPPED: this host is moved, but sealtap does not run. Nothing was changed. See why with journalctl -u sealtap.service -b, start it with systemctl start sealtap.service, then", nil},
		{"the host is moved, and an instance is paused", func(t *testing.T, dir string) {
			done("0.17.0")(t, dir)
			file("var/lib/pullgate/nodkey-host/paused", "")(t, dir)
		}, "", "STOPPED: this host is moved, with the new recipe, but nodkey-host is paused. Nothing was changed.", nil},
	} {
		t.Run(c.name, func(t *testing.T) { c.test(t) })
	}
}

// TestMoveHostBack: --back undoes the move, from each point where the move, the
// way back or a person stopped. It has the recipe of nodkey before it pauses
// anything, and a way back that did not begin leaves pullgate as it was.
func TestMoveHostBack(t *testing.T) {
	const (
		fetch  = "pullgate recipe fetch https://github.com/code6x/nodkey/releases/download/v0.15.1/nodkey_0.15.1_pullgate.tar.gz"
		role   = "host-get-recipe.sh 0.15.1"
		back   = "sealtap setup move --back"
		boot   = "pullgate bootstrap --add --recipe https://github.com/code6x/nodkey/releases/download/v0.15.1/nodkey_0.15.1_pullgate.tar.gz --replace-config"
		broker = " --instance nodkey-broker --recipe-instance nodkey-broker --repo ssh://git@github.com/owner/config.git"
		host   = " --instance nodkey-host --recipe-instance nodkey-host --repo ssh://git@github.com/owner/host-data.git --known-hosts /etc/pullgate/nodkey-host.known_hosts"
		done   = "DONE: this host is back at nodkey 0.15.1: nodkey runs, and pullgate has its recipe."
		commit = ` Now host.yml must have nodkey_version: "0.15.1" and the old key names nodkey_... again, with a commit. Tap Apply for no other version.`
	)
	pause := []string{"pullgate status nodkey-broker --pause", "pullgate status nodkey-host --pause"}
	resume := []string{"pullgate status nodkey-broker --resume", "pullgate status nodkey-host --resume"}
	get := []string{fetch, role}
	end := append(slices.Clone(resume), "nodkey doctor broker", "pullgate doctor")
	type hostFunc = func(t *testing.T, dir string)
	all := func(steps ...hostFunc) hostFunc {
		return func(t *testing.T, dir string) {
			for _, s := range steps {
				s(t, dir)
			}
		}
	}
	file := func(path, text string) hostFunc {
		return func(t *testing.T, dir string) { pgWrite(t, filepath.Join(dir, path), text) }
	}
	remove := func(path string) hostFunc {
		return func(t *testing.T, dir string) {
			if err := os.RemoveAll(filepath.Join(dir, path)); err != nil {
				t.Fatal(err)
			}
		}
	}
	link := func(t *testing.T, dir string) {
		if err := os.Symlink("sealtap", filepath.Join(dir, "etc/nodkey")); err != nil {
			t.Fatal(err)
		}
	}
	phase := func(phase, broker string) hostFunc {
		return func(t *testing.T, dir string) {
			movePhase(t, dir, phase)
			pgWrite(t, filepath.Join(dir, "broker"), broker)
			pgWrite(t, filepath.Join(dir, "have"), "0.16.0")
		}
	}
	paused := all(file("var/lib/pullgate/nodkey-broker/paused", ""), file("var/lib/pullgate/nodkey-host/paused", ""))
	ours := all(paused, file("root/sealtap-move-host.paused", ""))
	moved := all(phase("moved", "sealtap"), movedInstances, link)
	undone := all(movedInstances, file("have", "0.16.0"))
	for _, c := range []moveCase{
		{"after DONE", moved, "", done + commit, slices.Concat(get, pause, []string{back, boot + broker + host}, end)},
		{"a newer sealtap is there", all(moved, file("have", "0.16.3")), "", done, slices.Concat(get, pause, []string{back, boot + broker + host}, end)},
		{"the move stopped before the switch of the recipe", all(phase("move", ""), ours), "", done, slices.Concat(pause, []string{back}, end)},
		{"moved by hand, and pullgate still has the old recipe", all(phase("moved", "sealtap"), link, paused), "", done, slices.Concat(pause, []string{back}, end)},
		{"the switch of the recipe stopped", all(moved, ours), "", done, slices.Concat(get, pause, []string{back, boot + broker + host}, end)},
		{"a way back that stopped", all(moved, phase("back", ""), ours), "", done, slices.Concat(get, pause, []string{back, boot + broker + host}, end)},
		{"a way back that stopped before its last file", all(undone, ours, file("var/lib/sealtap-move/x", "")), "", done, slices.Concat(get, pause, []string{back, boot + broker + host}, end)},
		{"back at nodkey, with the recipe of sealtap", all(undone, ours), "", done, slices.Concat(get, pause, []string{boot + broker + host}, end)},
		{"back at nodkey by hand", all(undone, paused), "", done, slices.Concat(get, pause, []string{boot + broker + host}, end)},
		{"only the config of one instance has the new recipe", all(undone, ours, func(t *testing.T, dir string) {
			moveInstance(t, dir, "nodkey-broker", "nodkey", "nodkey-broker", "config", "")
		}, file("etc/pullgate/nodkey-host.recipe", "repo = \"code6x/nodkey\"\ninstance = \"nodkey-host\"\n")), "", done, slices.Concat(get, pause, []string{boot + host}, end)},
		{"only the resume is left", ours, "", done, slices.Concat(pause, end)},
		{"all is done", nil, "", "DONE: this host has nodkey 0.15.1 and its recipe, and no move to undo. This run changed nothing, and nodkey runs.", nil},
		{"only the broker instance is there", all(moved, remove("etc/pullgate/nodkey-host.toml"), remove("etc/pullgate/nodkey-host.recipe")), "", done,
			slices.Concat([]string{fetch}, pause[:1], []string{back, boot + broker}, resume[:1], end[2:])},
		{"a problem of the broker at the end", moved, "nodkey doctor broker", done + " nodkey doctor broker names a problem above." + commit, slices.Concat(get, pause, []string{back, boot + broker + host}, end)},

		{"nodkey was off before the move, and sealtap runs", all(moved, file("var/lib/sealtap-move/state.json", "{\n \"phase\": \"moved\",\n \"from\": \"0.15.1\"\n}\n")), "", done,
			slices.Concat(get, pause, []string{back, "systemctl start nodkey.service", boot + broker + host}, end)},
		{"nodkey was off before the move, and does not start", all(moved, file("var/lib/sealtap-move/state.json", "{\n \"phase\": \"moved\",\n \"from\": \"0.15.1\"\n}\n"), file("no-start", "")), "",
			"STOPPED: pullgate has the recipe of nodkey, and is paused, but nodkey does not run. See why with journalctl -u nodkey.service -b, start it with",
			slices.Concat(get, pause, []string{back, "systemctl start nodkey.service", boot + broker + host})},
		{"back at nodkey by hand, and the broker is off", all(undone, paused, file("broker", "")), "", "STOPPED: pullgate has the recipe of nodkey, and is paused, but nodkey does not run.",
			slices.Concat(get, pause, []string{boot + broker + host})},
		{"all is done, and nodkey is off", file("broker", ""), "",
			"STOPPED: this host has nodkey 0.15.1 and its recipe, and no move to undo, but nodkey does not run. This run changed nothing, and no broker runs, so every request is refused. See why with", nil},

		// Nothing to undo, or no way.
		{"a host that never had nodkey", all(undone, file("nodkey", ""), file("broker", "sealtap")), "",
			"STOPPED: this host has no move from nodkey 0.15.x to undo: /var/lib/sealtap-move does not have it. This run changed nothing, and sealtap runs. See docs/setup.md section 13", nil},
		{"a host of sealtap with the program of nodkey", all(undone, file("broker", "sealtap")), "",
			"STOPPED: this host has no move from nodkey 0.15.x to undo: /var/lib/sealtap-move does not have it. This run changed nothing, and sealtap runs.", nil},
		{"a host with an older nodkey", file("nodkey", "0.14.0"), "", "STOPPED: this host has no move from nodkey 0.15.x to undo: ", nil},
		{"the state of the move was removed", all(moved, remove("var/lib/sealtap-move")), "", "STOPPED: this host has no move from nodkey 0.15.x to undo: ", nil},
		{"a state that cannot be read", all(moved, file("var/lib/sealtap-move/state.json", "{")), "", "STOPPED: this host has no move from nodkey 0.15.x to undo: ", nil},
		{"another version in the state", all(moved, file("var/lib/sealtap-move/state.json", "{\n \"phase\": \"moved\",\n \"from\": \"0.15.1/../x\"\n}\n")), "", "STOPPED: this host has no move from nodkey 0.15.x to undo: ", nil},

		// Before the way back begins.
		{"all is done, and an instance is paused", paused, "", "STOPPED: this host has nodkey 0.15.1, with its recipe, but nodkey-host is paused. This run changed nothing, and nodkey runs.", nil},
		{"an instance is off", all(moved, moveMode("nodkey-host", "mode = \"off\"")), "", "STOPPED: /etc/pullgate/nodkey-host.toml does not have mode = \"ask\", and step 3 writes this mode. This run changed nothing, and sealtap runs. Write mode = \"ask\" there now, then run the same command again. After DONE, write your own mode there again.", nil},
		{"an instance that keeps its recipe is off", all(phase("moved", "sealtap"), link, paused, moveMode("nodkey-host", "mode = \"off\"")), "", done, slices.Concat(pause, []string{back}, end)},
		{"the owner paused an instance", all(moved, file("var/lib/pullgate/nodkey-host/paused", "")), "", "STOPPED: nodkey-host is paused. This run changed nothing, and sealtap runs. See why with pullgate status nodkey-host, then", nil},
		{"a broken instance", all(moved, file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {}\n}\n")), "",
			"STOPPED: nodkey-host is broken, or an apply runs or was cut off. Nothing was changed. See why with pullgate status nodkey-host. Check the host. Then run pullgate status NAME --resume, and run the same command again.", nil},
		{"a broken instance in the middle", all(undone, ours, file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {}\n}\n")), "",
			"STOPPED: nodkey-host is broken, or an apply runs or was cut off. This run changed nothing, but pullgate is still paused. See why with pullgate status nodkey-host. Check the host. Then run pullgate status NAME --resume && pullgate status NAME --pause, and", nil},
		{"moved by hand, and an instance is broken", all(phase("moved", "sealtap"), link, paused, file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {}\n}\n")), "",
			"STOPPED: nodkey-host is broken, or an apply runs or was cut off. Nothing was changed. See why with pullgate status nodkey-host. Check the host. Then run pullgate status NAME --resume && pullgate status NAME --pause, and", nil},
		{"back by hand, and an instance is broken", all(undone, paused, file("var/lib/pullgate/nodkey-host/state.json", "{\n  \"broken\": {}\n}\n")), "",
			"STOPPED: nodkey-host is broken, or an apply runs or was cut off. Nothing was changed. See why with pullgate status nodkey-host. Check the host. Then run pullgate status NAME --resume && pullgate status NAME --pause, and", nil},
		{"no recipe of nodkey", moved, fetch, "STOPPED: cannot get the recipe of nodkey 0.15.1, or it did not pass its checks. This run changed nothing, and sealtap runs. Fix what it says above, then run the same command again. This script gives pullgate no --gh PATH, so your own gh counts only at /usr/bin/gh.", get[:1]},
		{"no role of nodkey", moved, role, "STOPPED: cannot get the recipe of nodkey 0.15.1, or it did not pass its checks. This run changed nothing, and sealtap runs.", get},
		{"no recipe of nodkey in the middle", all(moved, phase("back", ""), ours), fetch, "STOPPED: cannot get the recipe of nodkey 0.15.1, or it did not pass its checks. This run changed nothing, and no broker runs, so every request is refused. To have a broker before that, run sealtap setup move --back, and leave the instances paused. Fix what it says above, then", get[:1]},
		{"no recipe of nodkey, back at nodkey", all(undone, ours), fetch, "STOPPED: cannot get the recipe of nodkey 0.15.1, or it did not pass its checks. This run changed nothing, and nodkey runs. Fix what it says above, then run", get[:1]},
		{"no recipe of nodkey, back at nodkey, and the broker is off", all(undone, ours, file("broker", "")), fetch, "STOPPED: cannot get the recipe of nodkey 0.15.1, or it did not pass its checks. This run changed nothing, and no broker runs, so every request is refused. Fix what it says above, then run", get[:1]},
		{"a pause that fails", moved, pause[1], "STOPPED: cannot pause all instances; sealtap runs. Fix what it says above. Then run pullgate status NAME --resume for each instance", slices.Concat(get, pause)},
		{"a pause that fails in the middle", all(moved, phase("back", ""), ours), pause[0], "STOPPED: cannot pause all instances; no broker runs, so every request is refused. Fix what it says above. Leave the instances paused", slices.Concat(get, pause[:1])},
		{"an apply that breaks in the last moment", all(moved, file("breaks", "")), "", "STOPPED: nodkey-broker is broken, or an apply runs or was cut off, and pullgate is paused; sealtap runs.", slices.Concat(get, pause)},
		{"it is refused", moved, back, "STOPPED: the way back did not begin: sealtap runs, as before, and pullgate too. Fix what it says above, a line of broker.toml also in its repo, then", slices.Concat(get, pause, []string{back}, resume)},
		{"it is refused, and a resume fails", all(moved, file("no-resume", "")), back, "STOPPED: the way back did not begin: sealtap runs, as before, but an instance is still paused. Run pullgate status NAME --resume.", slices.Concat(get, pause, []string{back}, resume[:1])},
		{"it is refused, and an apply broke meanwhile", all(moved, file("breaks-late", "")), back, "STOPPED: the way back did not begin: sealtap runs, but nodkey-host is broken, or an apply runs or was cut off. So pullgate stays paused." +
			" See why with pullgate status nodkey-host. Fix that. Then run pullgate status NAME --resume for each instance, and", slices.Concat(get, pause, []string{back})},

		// After that, pullgate stays paused.
		{"an apply broke meanwhile", all(moved, file("breaks-late", "")), "", "STOPPED: nodkey runs, and pullgate has its recipe, but nodkey-host is broken, or an apply runs or was cut off. So pullgate stays paused.", slices.Concat(get, pause, []string{back, boot + broker + host})},
		{"it is refused at the second run", all(moved, ours), back, "STOPPED: the way back is not done: sealtap runs, and pullgate is paused.", slices.Concat(get, pause, []string{back})},
		{"it stops in the middle", all(moved, file("begin", "")), back, "STOPPED: the way back is not done: no broker runs, so every request is refused, and pullgate is paused. Do what it says above, then run the same command again.", slices.Concat(get, pause, []string{back})},
		{"a recipe that does not fit", moved, boot + broker + host, "STOPPED: nodkey runs, but pullgate is paused. Fix what it says above, then run the same command again: it goes on from here. When GitHub or the git host does not answer, wait, and leave pullgate paused until then.", slices.Concat(get, pause, []string{back, boot + broker + host})},
		{"a recipe that does not fit, because the broker is off", all(undone, paused, file("broker", "")), boot + broker + host, "STOPPED: no broker runs, so every request is refused, but pullgate is paused.", slices.Concat(get, pause, []string{boot + broker + host})},
		{"a resume that fails", moved, resume[0], "STOPPED: nodkey runs, and pullgate has the recipe of nodkey, but an instance is still paused.", slices.Concat(get, pause, []string{back, boot + broker + host}, resume[:1])},
	} {
		t.Run(c.name, func(t *testing.T) { c.test(t, "--back") })
	}

	// It says what is left for the person before it begins.
	dir := t.TempDir()
	script := moveHost(t, dir)
	moved(t, dir)
	lines, _, _ := runMoveHost(t, dir, script, "", "--back")
	out := strings.Join(lines, "\n")
	before, _, _ := strings.Cut(out, "\n== 2. ")
	if before == out || !strings.Contains(before, "\nAfter this, host.yml must have nodkey_version: \"0.15.1\" and the old key names nodkey_... again") || !strings.Contains(before, "\nYour repos: broker.toml needs no change when it has the old paths") {
		t.Errorf("it does not say first what to do in the repos:\n%s", out)
	}
}

// TestMoveHostInstances: the script finds the instances by their records, and
// stops when it is not sure. Names by hand win.
func TestMoveHostInstances(t *testing.T) {
	remove := func(names ...string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			for _, n := range names {
				if err := os.Remove(filepath.Join(dir, "etc/pullgate", n)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	record := func(name, text string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) { pgWrite(t, filepath.Join(dir, "etc/pullgate", name+".recipe"), text) }
	}
	own := func(t *testing.T, dir string) {
		moveInstance(t, dir, "own", "nodkey", "", "x", "")
		remove("own.recipe")(t, dir)
	}
	const (
		broker = " --instance nodkey-broker --recipe-instance sealtap-broker --repo ssh://git@github.com/owner/config.git"
		host   = " --instance nodkey-host --recipe-instance sealtap-host --repo ssh://git@github.com/owner/host-data.git --known-hosts /etc/pullgate/nodkey-host.known_hosts"
	)
	for _, c := range []struct {
		name string
		host func(t *testing.T, dir string)
		args []string
		want string // DONE, or the start of the last line
		boot string // the instances of pullgate bootstrap
	}{
		{"both", nil, nil, "DONE", broker + host},
		{"both by name, in another order", nil, []string{"nodkey-host", "nodkey-broker"}, "DONE", broker + host},
		{"only the broker instance is there", remove("nodkey-host.toml", "nodkey-host.recipe"), nil, "DONE", broker},
		{"a name with its kind", nil, []string{"nodkey-host=host", "nodkey-broker"}, "DONE", broker + host},
		{"another version of the same kind stays, and only the names count", func(t *testing.T, dir string) {
			moveInstance(t, dir, "new", "sealtap", "sealtap-host", "x", "")
		}, []string{"nodkey-broker", "nodkey-host"}, "DONE", broker + host},
		{"other names", func(t *testing.T, dir string) {
			remove("nodkey-host.toml", "nodkey-host.recipe", "nodkey-broker.toml", "nodkey-broker.recipe")(t, dir)
			moveInstance(t, dir, "a-host", "nodkey", "nodkey-host", "h", "")
			moveInstance(t, dir, "secrets", "nodkey", "nodkey-broker", "s", "")
		}, nil, "DONE", " --instance secrets --recipe-instance sealtap-broker --repo ssh://git@github.com/owner/s.git" +
			" --instance a-host --recipe-instance sealtap-host --repo ssh://git@github.com/owner/h.git"},
		{"a name that pullgate cannot have", func(t *testing.T, dir string) { moveInstance(t, dir, "My broker", "nodkey", "nodkey-broker", "x", "") }, nil, "DONE", broker + host},
		{"no record, and the kinds by hand", remove("nodkey-host.recipe", "nodkey-broker.recipe"), []string{"nodkey-broker=broker", "nodkey-host=host"}, "DONE", broker + host},
		{"two broker instances, and the right one by hand", func(t *testing.T, dir string) { moveInstance(t, dir, "old", "nodkey", "nodkey-broker", "x", "") }, []string{"nodkey-broker", "nodkey-host"}, "DONE", broker + host},

		{"an instance of the person, and both names", own, []string{"nodkey-broker", "nodkey-host"}, "DONE", broker + host},
		{"only one name", nil, []string{"nodkey-host"},
			"STOPPED: nodkey-broker has the recipe of code6x/nodkey too, and you did not give it. Nothing was changed. Give all instances: nodkey-host nodkey-broker.", ""},
		{"only the name with no record", remove("nodkey-broker.recipe"), []string{"nodkey-broker=broker"},
			"STOPPED: nodkey-host has the recipe of code6x/nodkey too, and you did not give it. Nothing was changed. Give all instances: nodkey-broker=broker nodkey-host.", ""},
		{"one name, and the other instance has no record", remove("nodkey-broker.recipe"), []string{"nodkey-host"},
			"STOPPED: nodkey-broker has something of nodkey or sealtap in its config, but no record", ""},
		{"another kind than the one of the record", nil, []string{"nodkey-broker=host", "nodkey-host=broker"},
			"STOPPED: /etc/pullgate/nodkey-broker.recipe says that the kind of nodkey-broker is broker, not host. Nothing was changed. Give nodkey-broker=broker.", ""},
		{"no instance", remove("nodkey-host.toml", "nodkey-host.recipe", "nodkey-broker.toml", "nodkey-broker.recipe"), nil,
			"STOPPED: no pullgate instance on this host has the recipe of nodkey or of sealtap. Nothing was changed. ", ""},
		{"no pullgate", func(t *testing.T, dir string) {
			if err := os.RemoveAll(filepath.Join(dir, "etc/pullgate")); err != nil {
				t.Fatal(err)
			}
		}, nil, "STOPPED: no pullgate instance on this host", ""},
		{"two broker instances", func(t *testing.T, dir string) { moveInstance(t, dir, "old", "nodkey", "nodkey-broker", "x", "") }, nil,
			"STOPPED: more than one instance has the same kind: nodkey-broker old. Nothing was changed. Give the names", ""},
		{"no record", remove("nodkey-host.recipe"), nil,
			"STOPPED: nodkey-host has something of nodkey or sealtap in its config, but no record /etc/pullgate/nodkey-host.recipe of a recipe. Nothing was changed. Is it the instance with broker.toml or the one with host.yml? Then give all names by hand, with its kind: nodkey-host=broker or nodkey-host=host.", ""},
		{"an instance of the person, and one name", own, []string{"nodkey-broker"}, "STOPPED: nodkey-host has the recipe of code6x/nodkey too", ""},
		{"an instance of the person", own, nil, "STOPPED: own has something of nodkey or sealtap in its config, but no record /etc/pullgate/own.recipe", ""},
		{"a record of another kind", record("nodkey-host", "repo = \"code6x/nodkey\"\ninstance = \"other\"\n"), nil,
			"STOPPED: /etc/pullgate/nodkey-host.recipe does not say which kind of instance nodkey-host is. Nothing was changed.", ""},
		{"a record with the kind of the other project", record("nodkey-host", "repo = \"code6x/nodkey\"\ninstance = \"sealtap-host\"\n"), nil,
			"STOPPED: /etc/pullgate/nodkey-host.recipe does not say which kind", ""},
		{"a record that cannot be read", record("nodkey-host", "repo = code6x\n"), nil,
			"STOPPED: cannot read in /etc/pullgate/nodkey-host.recipe which recipe nodkey-host has. Nothing was changed.", ""},
		{"an instance of a manager", record("nodkey-host", "repo = \"code6x/nodkey\"\ninstance = \"nodkey-host\"\nmanaged_by = \"hosts\"\n"), nil,
			"STOPPED: nodkey-host was added by the pullgate manager hosts, which still names the recipe of nodkey. Nothing was changed.", ""},
		{"a name that is not there", nil, []string{"nodkey-broker", "nodkey-hosts"}, "STOPPED: there is no /etc/pullgate/nodkey-hosts.toml. Nothing was changed.", ""},
		{"a name with no record", remove("nodkey-host.recipe"), []string{"nodkey-broker", "nodkey-host"},
			"STOPPED: /etc/pullgate/nodkey-host.recipe does not say which kind of instance nodkey-host is. Nothing was changed. Give the kind too: nodkey-host=broker", ""},
		{"an instance of another project by name", nil, []string{"web"}, "STOPPED: /etc/pullgate/web.recipe does not say which kind of instance web is.", ""},
		{"the same name two times", nil, []string{"nodkey-host", "nodkey-broker", "nodkey-host"}, "STOPPED: more than one instance has the same kind: nodkey-host nodkey-host.", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			script := moveHost(t, dir)
			if c.host != nil {
				c.host(t, dir)
			}
			lines, code, calls := runMoveHost(t, dir, script, "", c.args...)
			if last := lines[len(lines)-1]; !strings.HasPrefix(last, c.want) || (code == 0) != (c.want == "DONE") {
				t.Errorf("the last line is %q (exit %d), want %q", last, code, c.want)
			}
			if c.want != "DONE" {
				if calls != "" {
					t.Errorf("it ran:\n%s", calls)
				}
				return
			}
			if want := "pullgate bootstrap --add --recipe " + moveHostURL + " --replace-config" + c.boot + "\n"; !strings.Contains(calls, want) {
				t.Errorf("it ran:\n%s\nwant:\n%s", calls, want)
			}
			// An old instance that nobody gives the new recipe.
			old := map[string]string{"two broker instances, and the right one by hand": "old", "an instance of the person, and both names": "own"}[c.name]
			if last := lines[len(lines)-1]; strings.Contains(last, " Never resume "+old+": it still has the recipe of nodkey.") != (old != "") ||
				strings.Contains(last, "Never resume") != (old != "") {
				t.Errorf("the last line is %q", last)
			}
			// The person sees which instances they are.
			for _, name := range c.args {
				if out := strings.Join(lines, "\n"); !strings.Contains(out, "\n  "+strings.SplitN(name, "=", 2)[0]+": ") {
					t.Errorf("%s is not in the output:\n%s", name, out)
				}
			}
		})
	}
}

// TestMoveHostCheck: --check does the same checks, and changes nothing: no
// file, no pause, no installed program. It also works before sealtap is
// installed, and does not take the work of the script itself for a fault.
func TestMoveHostCheck(t *testing.T) {
	const (
		tmp     = "/root/.sealtap-move-check."
		paused  = "refused: the pullgate instance nodkey-broker is active: it would change the broker with the old recipe\n    fix: as root: pullgate status nodkey-broker --pause\n"
		missing = "refused: /usr/local/bin/sealtap is not there\n    fix: install sealtap as root with install.sh\n"
		other   = "refused: another thing\n    fix: the fix of it\n"
	)
	end := func(n string) string {
		return "Nothing was changed. The move does not start before the " + n + " refused thing(s) above are fixed.\n"
	}
	const fetch = "pullgate recipe fetch " + moveHostURL
	get := "pullgate doctor\n" + fetch + "\nhost-get-recipe.sh 0.16.0\ninstall.sh --version 0.16.0 --bin-dir\nsealtap setup move --check"
	for _, c := range []struct {
		name string
		says string // what sealtap setup move --check says, with exit code 1
		host func(t *testing.T, dir string)
		fail string
		want string
		run  string
	}{
		{"all is well", "", nil, "", "READY: the checks passed. Nothing was changed. To move this host, run: SCRIPT", get},
		{"sealtap is installed", "", func(t *testing.T, dir string) { pgWrite(t, filepath.Join(dir, "have"), "0.16.0") }, "", "READY: ", "pullgate doctor\n" + fetch + "\nsealtap setup move --check"},
		{"only what the script does itself", "This host has nodkey.\n" + missing + paused + end("2"), nil, "", "READY: ", get},
		{"another refusal", "This host has nodkey.\n" + missing + paused + other + end("3"), nil, "", "STOPPED: sealtap setup move --check refuses this host. Nothing was changed.", get},
		{"an instance that the script does not know", strings.ReplaceAll(paused, "nodkey-broker", "web") + end("1"), nil, "", "STOPPED: sealtap setup move --check refuses this host.", get},
		{"a report that was cut off", missing + paused, nil, "", "STOPPED: sealtap setup move --check refuses this host.", get},
		{"a report with another count", missing + paused + end("3"), nil, "", "STOPPED: sealtap setup move --check refuses this host.", get},
		{"an error with no report", "sealtap setup move: must run as root\n", nil, "", "STOPPED: sealtap setup move --check refuses this host.", get},
		{"an older sealtap is installed", missing + end("1"), func(t *testing.T, dir string) { pgWrite(t, filepath.Join(dir, "have"), "0.15.99") }, "", "READY: ", get},
		{"a way back that stopped", "", func(t *testing.T, dir string) {
			movePhase(t, dir, "back")
			pgWrite(t, filepath.Join(dir, "have"), "0.16.0")
		}, "", "STOPPED: a way back to nodkey did not come to its end. This run changed nothing. Finish it with SCRIPT --back. Or go to sealtap again with SCRIPT", ""},
		{"a move that stopped, with an older sealtap", "The move stopped.\nrefused: /usr/local/bin/sealtap is not the sealtap 0.16.0 that runs now\n    fix: x\nNothing was changed. As root, sealtap setup move goes on, and y.\n",
			func(t *testing.T, dir string) {
				movePhase(t, dir, "move")
				pgWrite(t, filepath.Join(dir, "broker"), "")
				pgWrite(t, filepath.Join(dir, "have"), "0.15.99")
			}, "", "STOPPED: the move began, and did not come to its end: no broker runs", strings.TrimPrefix(get, "pullgate doctor\n"+fetch+"\n")},
		{"a move that stopped", "", func(t *testing.T, dir string) {
			movePhase(t, dir, "move")
			pgWrite(t, filepath.Join(dir, "broker"), "")
			pgWrite(t, filepath.Join(dir, "have"), "0.16.0")
		}, "", "STOPPED: the move began, and did not come to its end: no broker runs, so every request is refused. This run changed nothing. The checks passed, so the move can go on: SCRIPT. Or undo it: SCRIPT --back", "sealtap setup move --check"},
		{"an instance is off", "", moveMode("nodkey-host", "mode = \"off\""), "", "STOPPED: /etc/pullgate/nodkey-host.toml does not have mode = \"ask\"", ""},
		{"nodkey is off", "", func(t *testing.T, dir string) { pgWrite(t, filepath.Join(dir, "broker"), "") }, "", "STOPPED: this host has nodkey 0.15.1, but nodkey does not run. Nothing was changed.", ""},
		{"moved by hand, and pullgate still has the old recipe", "", func(t *testing.T, dir string) {
			movePhase(t, dir, "moved")
			pgWrite(t, filepath.Join(dir, "broker"), "sealtap")
			pgWrite(t, filepath.Join(dir, "have"), "0.16.0")
		}, "", "READY: ", fetch + "\nsealtap setup move --check"},
		{"moved by hand, and sealtap is off", "", func(t *testing.T, dir string) {
			movePhase(t, dir, "moved")
			pgWrite(t, filepath.Join(dir, "broker"), "")
			pgWrite(t, filepath.Join(dir, "have"), "0.16.0")
		}, "", "STOPPED: this host is moved, but sealtap does not run. Nothing was changed.", ""},
		{"a role that fails its check", "", nil, "host-get-recipe.sh 0.16.0", "STOPPED: cannot get sealtap 0.16.0, or it did not pass its checks. Nothing was changed.", strings.Join(strings.Split(get, "\n")[:3], "\n")},
		{"no gh, or no GitHub", "", nil, fetch, "STOPPED: pullgate cannot get the recipe of sealtap 0.16.0 again, or it did not pass its checks, and step 3 needs it. Nothing was changed.", "pullgate doctor\n" + fetch},
		{"a program that fails its check", "", nil, "install.sh --version 0.16.0 --bin-dir", "STOPPED: cannot get sealtap 0.16.0, or it did not pass its checks.", strings.TrimSuffix(get, "\nsealtap setup move --check")},
		{"a problem of pullgate", "", nil, "pullgate doctor", "STOPPED: pullgate has a problem. Nothing was changed.", "pullgate doctor"},
		{"a paused instance", "", func(t *testing.T, dir string) {
			pgWrite(t, filepath.Join(dir, "var/lib/pullgate/nodkey-host/paused"), "")
		}, "", "STOPPED: nodkey-host is paused. Nothing was changed.", ""},
		{"another version of nodkey", "", func(t *testing.T, dir string) { pgWrite(t, filepath.Join(dir, "nodkey"), "0.15.0") }, "", "STOPPED: this host does not have nodkey 0.15.1. Nothing was changed.", ""},
		{"the script runs now", "", func(t *testing.T, dir string) { pgWrite(t, filepath.Join(dir, "pid"), strconv.Itoa(os.Getpid())) }, "",
			"STOPPED: a run of this script goes on, as the unit sealtap-move-host. Nothing was changed. To see it: tail -f /root/sealtap-move-host.log", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			script := moveHost(t, dir)
			if c.host != nil {
				c.host(t, dir)
			}
			if c.says != "" {
				pgWrite(t, filepath.Join(dir, "says"), c.says)
			}
			before := moveTree(t, dir)
			lines, code, calls := runMoveHost(t, dir, script, c.fail, "--check")
			last := lines[len(lines)-1]
			if want := strings.ReplaceAll(c.want, "SCRIPT", strings.TrimPrefix(script, dir)); !strings.HasPrefix(last, want) || (code == 0) != strings.HasPrefix(want, "READY") {
				t.Errorf("the last line is %q (exit %d), want %q", last, code, want)
			}
			if calls != c.run {
				t.Errorf("it ran:\n%s\nwant:\n%s", calls, c.run)
			}
			sameTree(t, dir, before)
			out := strings.Join(lines, "\n")
			if strings.HasPrefix(last, "READY") && strings.Contains(out, "refused") {
				t.Errorf("READY, with a refusal:\n%s", out)
			}
			if strings.Contains(c.says, "another thing") && (!strings.Contains(out, other) || strings.Contains(out, missing) || strings.Contains(out, paused)) {
				t.Errorf("only the refusal that needs a person must be there:\n%s", out)
			}
			if strings.Contains(last, tmp) {
				t.Errorf("the last line names the temporary folder: %s", last)
			}
		})
	}
}

// TestMoveHostFolder: the script runs only from a folder that is as pullgate
// unpacked it.
func TestMoveHostFolder(t *testing.T) {
	const changed = "STOPPED: the folder /usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0 is not as pullgate unpacked it: "
	write := func(name, text string) func(t *testing.T, folder string) string {
		return func(t *testing.T, folder string) string {
			pgWrite(t, filepath.Join(folder, name), text)
			return folder
		}
	}
	rename := func(to string) func(t *testing.T, folder string) string {
		return func(t *testing.T, folder string) string {
			to := filepath.Join(filepath.Dir(folder), to)
			if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(folder, to); err != nil {
				t.Fatal(err)
			}
			return to
		}
	}
	for _, c := range []struct {
		name string
		do   func(t *testing.T, folder string) string // it returns the folder of the script
		want string
	}{
		{"a file changed", write("host-get-recipe.sh", "#!/bin/sh\nexit 0\n"), changed + "host-get-recipe.sh changed after pullgate unpacked it. Nothing was changed. Move the folder away, run pullgate recipe fetch " + moveHostURL + ", then run the same command again."},
		{"a file changed in a folder", write("sub/lib.sh", "true\n"), changed + "sub/lib.sh changed after pullgate unpacked it."},
		{"one more file", write("sub/more.sh", ""), changed + "sub/more.sh is not a file of the recipe."},
		{"a file is missing", func(t *testing.T, folder string) string {
			if err := os.Remove(filepath.Join(folder, "sub/lib.sh")); err != nil {
				t.Fatal(err)
			}
			return folder
		}, changed + "sub/lib.sh is missing."},
		{"a link in place of a file", func(t *testing.T, folder string) string {
			p := filepath.Join(folder, "sub/lib.sh")
			if err := os.Rename(p, filepath.Join(filepath.Dir(folder), "lib.sh")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../../lib.sh", p); err != nil {
				t.Fatal(err)
			}
			return folder
		}, changed + "sub/lib.sh is not a file of the recipe."},
		{"others can write a file", func(t *testing.T, folder string) string {
			if err := os.Chmod(filepath.Join(folder, "sub/lib.sh"), 0o666); err != nil { //nolint:gosec // the case
				t.Fatal(err)
			}
			return folder
		}, changed + "not only root can change sub/lib.sh."},
		{"others can write the folder", func(t *testing.T, folder string) string {
			if err := os.Chmod(folder, 0o777); err != nil { //nolint:gosec // the case
				t.Fatal(err)
			}
			return folder
		}, changed + "not only root can change .."},
		{"no record", func(t *testing.T, folder string) string {
			if err := os.Remove(filepath.Join(folder, ".pullgate-recipe.json")); err != nil {
				t.Fatal(err)
			}
			return folder
		}, changed + "it has no record of pullgate that can be read."},
		{"a record that is cut", write(".pullgate-recipe.json", "{\"url\": "), changed + "it has no record of pullgate that can be read."},
		{"a record with no files", write(".pullgate-recipe.json", "{\"url\": \""+moveHostURL+"\"}"), changed + "it has no record of pullgate that can be read."},
		{"a record of another release", write(".pullgate-recipe.json", "{\"url\": \"https://example.com/x.tar.gz\", \"files\": {}}"), changed + "its record does not name " + moveHostURL + "."},
		// Its version comes from the folder.
		{"a folder with another version", rename("0.16.1"), "STOPPED: the folder /usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.1 is not as pullgate unpacked it: its record does not name https://github.com/code6x/sealtap/releases/download/v0.16.1/"},
		{"a folder with no version", rename("next"), "STOPPED: this script runs only in the folder that pullgate made. Nothing was changed. Run pullgate recipe fetch "},
		{"a folder of someone", rename("../../../../../../../home/0.16.0"), "STOPPED: this script runs only in the folder that pullgate made."},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, args := range [][]string{{"--check"}, nil} {
				dir := t.TempDir()
				script := filepath.Join(c.do(t, filepath.Dir(moveHost(t, dir))), "move-host.sh")
				lines, code, calls := runMoveHost(t, dir, script, "", args...)
				if last := lines[len(lines)-1]; !strings.HasPrefix(last, c.want) || code != 1 || calls != "" {
					t.Errorf("%q: the last line is %q (exit %d), want %q; it ran %q", args, last, code, c.want, calls)
				}
			}
		})
	}
}

// TestMoveHostUnit: the script runs as a unit, with the names that the person
// gave. A second run next to it only shows its lines, and it says so when the
// unit ended with no last line.
func TestMoveHostUnit(t *testing.T) {
	dir := t.TempDir()
	script := moveHost(t, dir)
	log := filepath.Join(dir, "root/sealtap-move-host.log")
	pgWrite(t, log, "the lines of an older run\n")
	lines, code, _ := runMoveHost(t, dir, script, "", "nodkey-broker=broker", "nodkey-host")
	out := strings.Join(lines, "\n")
	if code != 0 || strings.Contains(out, "older run") || !strings.Contains(out, "If the connection ends, it goes on: log in again, and run the same command to see the rest.") {
		t.Errorf("exit %d, output:\n%s", code, out)
	}
	for path, want := range map[string]string{
		"unit":                           "--quiet --collect --unit=sealtap-move-host -p Type=exec " + script + " --in-unit nodkey-broker=broker nodkey-host\n",
		"root/sealtap-move-host.log.old": "the lines of an older run\n",
	} {
		if b, err := os.ReadFile(filepath.Join(dir, path)); err != nil || string(b) != want { //nolint:gosec // a file of the test
			t.Errorf("%s has %q (%v), want %q", path, b, err, want)
		}
	}

	// The way back is the same unit, so it never runs next to the move.
	movePhase(t, dir, "moved")
	if _, code, calls := runMoveHost(t, dir, script, "", "--back", "nodkey-broker", "nodkey-host"); code != 0 || !strings.Contains(calls, "sealtap setup move --back") {
		t.Errorf("--back: exit %d, it ran %q", code, calls)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "unit")); err != nil || !strings.HasSuffix(string(b), "--unit=sealtap-move-host -p Type=exec "+script+" --in-unit --back nodkey-broker nodkey-host\n") { //nolint:gosec // a file of the test
		t.Errorf("--back: the unit is %q (%v)", b, err)
	}

	// A run that was killed just before: systemd still has its unit.
	movePhase(t, dir, "moved")
	pgWrite(t, filepath.Join(dir, "loaded"), "")
	if lines, code, _ := runMoveHost(t, dir, script, "", "--back"); code != 0 {
		t.Errorf("after a kill: exit %d, output:\n%s", code, strings.Join(lines, "\n"))
	}

	// The unit runs: here, a sleep. The second person sees its lines.
	for last, want := range map[string]int{"DONE: this host runs sealtap": 0, "STOPPED: a reason": 1, "== 2. Pause pullgate": 1} {
		sleep := exec.CommandContext(t.Context(), "sleep", "3")
		if err := sleep.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { _ = sleep.Wait() }()
		if want == 0 {
			// It starts while this run waits for the end of an old unit.
			pgWrite(t, filepath.Join(dir, "pid"), "")
			pgWrite(t, filepath.Join(dir, "loaded"), "")
			pgWrite(t, filepath.Join(dir, "later"), strconv.Itoa(sleep.Process.Pid))
		} else {
			pgWrite(t, filepath.Join(dir, "pid"), strconv.Itoa(sleep.Process.Pid))
		}
		pgWrite(t, filepath.Join(dir, "calls"), "")
		pgWrite(t, log, "== 1. Check\n"+last+"\n")
		lines, code, calls := runMoveHost(t, dir, script, "")
		out := strings.Join(lines, "\n")
		if code != want || calls != "" || !strings.HasPrefix(out, "A run of this script goes on already, as the unit sealtap-move-host. If yours is another one, run it again after that. These are its lines:\n== 1. Check\n"+last) {
			t.Errorf("%q: exit %d, it ran %q, output:\n%s", last, code, calls, out)
		}
		if cut := strings.Contains(out, "\nSTOPPED: the run ended in the middle, as after a kill or a restart of the machine. Run the same command again"); cut != strings.HasPrefix(last, "==") {
			t.Errorf("%q: output:\n%s", last, out)
		}
	}

	// The unit runs, and somebody removed its log.
	sleep := exec.CommandContext(t.Context(), "sleep", "600")
	if err := sleep.Start(); err != nil {
		t.Fatal(err)
	}
	pgWrite(t, filepath.Join(dir, "pid"), strconv.Itoa(sleep.Process.Pid))
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	if lines, code, calls := runMoveHost(t, dir, script, ""); code != 1 || calls != "" ||
		!strings.HasPrefix(lines[len(lines)-1], "STOPPED: cannot read /root/sealtap-move-host.log. The run may still go on, as the unit sealtap-move-host: see systemctl status sealtap-move-host.service. Change nothing by hand before it ends.") {
		t.Errorf("no log: exit %d, it ran %q, output:\n%s", code, calls, strings.Join(lines, "\n"))
	}

	// The next run starts just when this one ends, and has a new log: the
	// person sees how this one ended.
	pgWrite(t, log, "== 1. Check\nDONE: this host runs sealtap\n")
	shown := filepath.Join(dir, "shown")
	screen, err := os.Create(shown) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = screen.Close() }()
	cmd := moveHostCmd(t, dir, script, "")
	cmd.Stdout, cmd.Stderr = screen, screen
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		b, err := os.ReadFile(shown) //nolint:gosec // a file of the test
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for end := time.Now().Add(20 * time.Second); !strings.Contains(read(), "\nDONE: "); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no lines of the run, output:\n%s", read())
		}
	}
	if err := os.Rename(log, log+".old"); err != nil {
		t.Fatal(err)
	}
	pgWrite(t, log, "== 1. Check\n")
	_ = sleep.Process.Kill()
	_ = sleep.Wait()
	if err := cmd.Wait(); err != nil || !strings.HasSuffix(read(), "\nDONE: this host runs sealtap\n") {
		t.Errorf("a new log: %v, output:\n%s", err, read())
	}

	// systemd does not start it.
	pgWrite(t, filepath.Join(dir, "no-systemd"), "")
	pgWrite(t, filepath.Join(dir, "pid"), "")
	lines, code, calls := runMoveHost(t, dir, script, "")
	if last := lines[len(lines)-1]; code != 1 || calls != "" || !strings.HasPrefix(last, "STOPPED: systemd did not start the unit sealtap-move-host. Nothing was changed.") {
		t.Errorf("exit %d, it ran %q, the last line is %q", code, calls, last)
	}
}

// TestMoveHostTwoStarts: two persons start the script at once. The second one
// sees the lines of the first run, and the first one does not lose them.
func TestMoveHostTwoStarts(t *testing.T) {
	dir := t.TempDir()
	script := moveHost(t, dir)
	pgWrite(t, filepath.Join(dir, "slow"), "")
	pgWrite(t, filepath.Join(dir, "root/sealtap-move-host.log"), "the lines of an older run\n")
	first := moveHostCmd(t, dir, script, "")
	var out bytes.Buffer
	first.Stdout, first.Stderr = &out, &out
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "starting")); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the first run does not start")
		}
	}
	lines, code, calls := runMoveHost(t, dir, script, "")
	second := strings.Join(lines, "\n")
	const done = "\nDONE: this host runs sealtap 0.16.0"
	if code != 0 || !strings.HasPrefix(second, "A run of this script goes on already, as the unit sealtap-move-host.") || !strings.Contains(second, done) {
		t.Errorf("the second person: exit %d, output:\n%s", code, second)
	}
	if err := first.Wait(); err != nil || !strings.Contains(out.String(), "\n== 1. ") || !strings.Contains(out.String(), done) {
		t.Errorf("the first person: %v, output:\n%s", err, out.String())
	}
	if n := strings.Count(calls, "pullgate bootstrap "); n != 1 {
		t.Errorf("%d moves ran, want 1:\n%s", n, calls)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "root/sealtap-move-host.log.old")); err != nil || string(b) != "the lines of an older run\n" { //nolint:gosec // a file of the test
		t.Errorf("the log of the run before has %q (%v)", b, err)
	}
}

func TestMoveHostUsage(t *testing.T) {
	dir := t.TempDir()
	script := moveHost(t, dir)
	before := moveTree(t, dir)
	for _, arg := range []string{"--chek", "--back", "-c", "", "A", "a b", "a=x", "a=broker=host", "../a", "a\nb", "nodkey-broker:broker", "=host", strings.Repeat("a", 33)} {
		lines, code, calls := runMoveHost(t, dir, script, "", "--check", arg)
		if code != 64 || calls != "" || !strings.HasPrefix(lines[0], "move-host.sh: ") || !strings.HasSuffix(lines[len(lines)-1], `; see "move-host.sh --help" (exit 64)`) {
			t.Errorf("%q: exit %d, it ran %q, %q", arg, code, calls, lines)
		}
	}
	if lines, code, calls := runMoveHost(t, dir, script, "", "--help"); code != 0 || calls != "" || !strings.HasPrefix(lines[0], "Usage: move-host.sh ") {
		t.Errorf("--help: exit %d, %q", code, lines)
	}
	sameTree(t, dir, before)
}
