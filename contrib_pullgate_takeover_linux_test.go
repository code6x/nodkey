package sealtap

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The tests of a takeover by the host instance of the pullgate recipe
// (docs/setup.md, "Take over a host with an older sealtap"): sealtap A is
// installed, older than the recipe B, from the oldest supported version
// (NKH_OLDEST, 0.8.0) on. The scripts run the Ansible recipe of B until
// the first Apply updates sealtap to B. The container test with a real
// 0.8.0 is contrib/pullgate/test/takeover.sh.

const takeoverOldest = "0.8.0"

// takeoverDir copies the scripts of contrib/pullgate into a new folder,
// with the version v in the manifest: the recipe of release v.
func (e *hostEnv) takeoverDir(t *testing.T, v string) string {
	t.Helper()
	d, err := os.MkdirTemp(e.dir, "recipe-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // G302: the folder of a recipe, as pullgate unpacks it.
		t.Fatal(err)
	}
	src := filepath.Join("contrib", "pullgate")
	ents, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if ent.IsDir() {
			continue
		}
		data := readFile(t, filepath.Join(src, ent.Name()))
		mode := os.FileMode(0o644)
		if strings.HasSuffix(ent.Name(), ".sh") {
			mode = 0o755
		}
		if ent.Name() == "pullgate-recipe.toml" {
			re := regexp.MustCompile(`(?m)^version = "[0-9.]+"$`)
			if !re.Match(data) {
				t.Fatalf("%s has no version line", ent.Name())
			}
			data = re.ReplaceAll(data, []byte(`version = "`+v+`"`))
		}
		if err := os.WriteFile(filepath.Join(d, ent.Name()), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// newTakeoverEnv is a host with sealtap inst installed, the recipe of
// hostNew for the host instance (its record names hostNew), and the
// broker config instance on inst.
func newTakeoverEnv(t *testing.T, inst string) (*hostEnv, string) {
	t.Helper()
	e := newHostEnv(t)
	pgWrite(t, filepath.Join(e.fake, "version"), inst+"\n")
	e.record(t, "sealtap-host", hostNew)
	e.record(t, "sealtap-broker", inst)
	return e, e.takeoverDir(t, hostNew)
}

// TestPullgateHostTakeoverCheck: on a takeover, host-check.sh runs
// check-data of the recipe's version B (so keys that the installed A
// does not know pass), and takes only sealtap_version B.
func TestPullgateHostTakeoverCheck(t *testing.T) {
	for _, inst := range []string{takeoverOldest, "0.12.0"} {
		t.Run(inst, func(t *testing.T) {
			e, dir := newTakeoverEnv(t, inst)
			check := func(yml string) (int, string) {
				tree := e.tree(t, yml)
				return e.run(t, "host-check.sh", hostRun{dir: dir, tree: tree, changed: e.changed(t, tree)})
			}
			if code, out := check(hostYML(hostNew)); code != 0 || !strings.Contains(out, "host.yml passed check-data of sealtap "+hostNew+" (sealtap_version "+hostNew+")") {
				t.Errorf("sealtap_version B: exit %d, output:\n%s", code, out)
			}
			// sealtap_ssh_keys: a key that the check-data of 0.8.0 does not
			// have. The check-data of B takes it.
			if code, out := check(hostYML(hostNew, "sealtap_ssh_keys:\n  - name: deploy\n")); code != 0 {
				t.Errorf("a key of B: exit %d, output:\n%s", code, out)
			}
			for _, v := range []string{inst, "1.2.5"} {
				code, out := check(hostYML(v))
				if code != 1 || !strings.Contains(out, "sealtap_version must be \""+hostNew+"\"") ||
					!strings.Contains(out, "Fix host.yml in the data repo: set sealtap_version: \""+hostNew+"\".") {
					t.Errorf("sealtap_version %s: exit %d, output:\n%s", v, code, out)
				}
			}
			// Older than the installed one: check-data refuses it first.
			if code, out := check(hostYML("0.7.0")); code != 1 || !strings.Contains(out, "older than the installed sealtap "+inst) {
				t.Errorf("sealtap_version 0.7.0: exit %d, output:\n%s", code, out)
			}
		})
	}
	t.Run("newer than the recipe", func(t *testing.T) {
		// No takeover: the recipe of the installed sealtap, as before (such
		// as after a pullgate recipe use that failed).
		e := newHostEnv(t)
		pgWrite(t, filepath.Join(e.fake, "version"), hostNew+"\n")
		dir := e.takeoverDir(t, hostOld)
		tree := e.tree(t, hostYML(hostNew))
		code, out := e.run(t, "host-check.sh", hostRun{dir: dir, tree: tree, changed: e.changed(t, tree)})
		if code != 0 || !strings.Contains(out, "passed check-data of sealtap "+hostNew) {
			t.Errorf("exit %d, output:\n%s", code, out)
		}
		tree = e.tree(t, hostYML(hostOld))
		if code, out := e.run(t, "host-check.sh", hostRun{dir: dir, tree: tree, changed: e.changed(t, tree)}); code != 1 || !strings.Contains(out, "older than the installed sealtap "+hostNew) {
			t.Errorf("an older sealtap_version: exit %d, output:\n%s", code, out)
		}
	})
	t.Run("older than the oldest", func(t *testing.T) {
		// No takeover: the recipe of 0.7.0 is not there, so the check fails.
		e, dir := newTakeoverEnv(t, "0.7.0")
		tree := e.tree(t, hostYML(hostNew))
		code, out := e.run(t, "host-check.sh", hostRun{dir: dir, tree: tree, changed: e.changed(t, tree)})
		if code != 1 || !strings.Contains(out, "the Ansible recipe of sealtap 0.7.0 is not in") {
			t.Errorf("exit %d, output:\n%s", code, out)
		}
	})
}

// TestPullgateHostTakeoverSummary: the first question of a takeover
// starts with the ⚠ line of the update and the restart.
func TestPullgateHostTakeoverSummary(t *testing.T) {
	for _, c := range []struct {
		name, more, inst string
		first            []string
	}{
		{"a restart", "", takeoverOldest, []string{"⚠ sealtap " + takeoverOldest + " → " + hostNew + ": Apply updates sealtap and restarts the broker; all grants end"}},
		{"a restart, the last version whose grants all end", "", "0.14.0", []string{"⚠ sealtap 0.14.0 → " + hostNew + ": Apply updates sealtap and restarts the broker; all grants end"}},
		{"a restart, a later version", "", "0.14.1", []string{"⚠ sealtap 0.14.1 → " + hostNew + ": Apply updates sealtap and restarts the broker; short grants end"}},
		{"a stale broker", "", "1.0.0", []string{"⚠ sealtap 1.0.0 → " + hostNew + ": Apply updates sealtap and restarts the broker; short grants end; all grants if the broker still runs nodkey 0.14.0 or older"}},
		{"a stale broker, no restart", "sealtap_restart: false\n", "1.0.0", []string{
			"⚠ sealtap 1.0.0 → " + hostNew + ": Apply updates sealtap",
			"⚠ a broker restart is due, but sealtap_restart is false: the broker runs as before until you restart it by hand; then short grants end; all grants if the broker still runs nodkey 0.14.0 or older",
		}},
		{"no systemd", "", "1.0.0", []string{"⚠ sealtap 1.0.0 → " + hostNew + ": Apply updates sealtap and restarts the broker; short grants end; all grants if the broker still runs nodkey 0.14.0 or older"}},
		{"no restart, a later version", "sealtap_restart: false\n", "1.0.0", []string{
			"⚠ sealtap 1.0.0 → " + hostNew + ": Apply updates sealtap",
			"⚠ a broker restart is due, but sealtap_restart is false: the broker runs as before until you restart it by hand; then short grants end",
		}},
		{"no restart", "sealtap_restart: false\n", takeoverOldest, []string{
			"⚠ sealtap " + takeoverOldest + " → " + hostNew + ": Apply updates sealtap",
			"⚠ a broker restart is due, but sealtap_restart is false: the broker runs as before until you restart it by hand; then all grants end",
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, dir := newTakeoverEnv(t, c.inst)
			switch {
			case strings.HasPrefix(c.name, "a stale broker"):
				pgWrite(t, filepath.Join(e.fake, "mainpid"), "4242\n")
				pgWrite(t, filepath.Join(e.fake, "started"), "Thu 2026-01-01 00:00:00 UTC\n")
			case c.name == "no systemd":
				pgWrite(t, filepath.Join(e.fake, "systemctl-fails"), "")
			}
			code, out := e.run(t, "host-summary.sh", hostRun{dir: dir, tree: e.tree(t, hostYML(hostNew, c.more))})
			lines := strings.Split(out, "\n")
			if code != 0 || len(lines) < len(c.first) {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			for i, want := range c.first {
				if lines[i] != want {
					t.Errorf("line %d is %q, want %q; output:\n%s", i+1, lines[i], want, out)
				}
			}
			if strings.Count(out, "⚠") != len(c.first) || !strings.Contains(out, "this instance runs the recipe of "+hostNew+" already") ||
				strings.Contains(out, "both pullgate instances move") || !strings.Contains(out, "First apply: the values in host.yml.") {
				t.Errorf("output:\n%s", out)
			}
		})
	}
}

// TestPullgateHostTakeoverApply: the first Apply of a takeover runs the
// playbook of B, and moves only the instances that are not on B yet; a
// sealtap_version other than B changes nothing.
func TestPullgateHostTakeoverApply(t *testing.T) {
	playbook := regexp.MustCompile(`(?m)^ansible-playbook -i localhost, --connection local --diff \S+/sealtap-ansible-` + regexp.QuoteMeta(hostNew) + `/playbooks/broker-host\.yml -e sealtap_data_file=\S+/host\.yml$`)
	t.Run("the first Apply", func(t *testing.T) {
		e, dir := newTakeoverEnv(t, takeoverOldest)
		code, out := e.run(t, "host-apply.sh", hostRun{dir: dir, tree: e.tree(t, hostYML(hostNew))})
		calls := e.calls(t)
		if code != 0 || !strings.Contains(out, "sealtap host apply: sealtap "+takeoverOldest+" → "+hostNew) ||
			!strings.Contains(out, "sealtap host apply: done, sealtap "+hostNew) {
			t.Fatalf("exit %d, output:\n%s", code, out)
		}
		if !playbook.MatchString(calls) || !strings.HasSuffix(calls, "pullgate recipe use sealtap-broker "+hostNew+"\n") ||
			strings.Contains(calls, "recipe use sealtap-host") {
			t.Errorf("calls:\n%s", calls)
		}
	})
	t.Run("both instances on B", func(t *testing.T) {
		e, dir := newTakeoverEnv(t, takeoverOldest)
		e.record(t, "sealtap-broker", hostNew)
		code, out := e.run(t, "host-apply.sh", hostRun{dir: dir, tree: e.tree(t, hostYML(hostNew))})
		calls := e.calls(t)
		if code != 0 || !playbook.MatchString(calls) || strings.Contains(calls, "pullgate ") {
			t.Errorf("exit %d, output:\n%s\ncalls:\n%s", code, out, calls)
		}
	})
	for _, v := range []string{takeoverOldest, "1.2.5"} {
		t.Run("sealtap_version "+v, func(t *testing.T) {
			e, dir := newTakeoverEnv(t, takeoverOldest)
			code, out := e.run(t, "host-apply.sh", hostRun{dir: dir, tree: e.tree(t, hostYML(v))})
			if code != 1 || !strings.Contains(out, "sealtap_version must be \""+hostNew+"\"") || !strings.Contains(out, "Nothing was changed") || e.calls(t) != "" {
				t.Errorf("exit %d, output:\n%s\ncalls:\n%s", code, out, e.calls(t))
			}
		})
	}
	t.Run("a cut first Apply", func(t *testing.T) {
		// The playbook fails after sealtap update: sealtap B is installed, the
		// commit is held. The next run is no takeover any more: the same
		// commit passes the check, its question says that a restart may be
		// due, and the next Apply runs the playbook of B again.
		e, dir := newTakeoverEnv(t, takeoverOldest)
		pgWrite(t, filepath.Join(e.fake, "playbook-fails"), "")
		tree := e.tree(t, hostYML(hostNew))
		if code, out := e.run(t, "host-apply.sh", hostRun{dir: dir, tree: tree}); code != 1 || strings.Contains(e.calls(t), "recipe use") {
			t.Fatalf("exit %d, output:\n%s\ncalls:\n%s", code, out, e.calls(t))
		}
		if err := os.Remove(filepath.Join(e.fake, "playbook-fails")); err != nil {
			t.Fatal(err)
		}
		pgWrite(t, filepath.Join(e.fake, "version"), hostNew+"\n")
		if code, out := e.run(t, "host-check.sh", hostRun{dir: dir, tree: tree, changed: e.changed(t, tree)}); code != 0 {
			t.Errorf("check: exit %d, output:\n%s", code, out)
		}
		failed := strings.Repeat("0123456789abcdef", 2) + "01234567"
		code, out := e.run(t, "host-summary.sh", hostRun{dir: dir, tree: tree, failed: failed})
		if code != 0 || !strings.HasPrefix(out, "⚠ the last apply failed part way: a broker restart may be due\n") || strings.Contains(out, "→ "+hostNew+": Apply") {
			t.Errorf("summary: exit %d, output:\n%s", code, out)
		}
		code, out = e.run(t, "host-apply.sh", hostRun{dir: dir, tree: tree})
		if calls := e.calls(t); code != 0 || strings.Count(calls, "ansible-playbook") != 2 || !strings.HasSuffix(calls, "pullgate recipe use sealtap-broker "+hostNew+"\n") {
			t.Errorf("the next Apply: exit %d, output:\n%s\ncalls:\n%s", code, out, calls)
		}
	})
	t.Run("no takeover without the recipe of B", func(t *testing.T) {
		// The same recipe as the installed sealtap: no takeover, as before.
		e := newHostEnv(t)
		dir := e.takeoverDir(t, hostOld)
		code, out := e.run(t, "host-apply.sh", hostRun{dir: dir, tree: e.tree(t, hostYML(hostOld))})
		if code != 0 || strings.Contains(out, "→") {
			t.Errorf("exit %d, output:\n%s", code, out)
		}
	})
}

// TestPullgateSetupTakeover: setup.sh host takes an installed sealtap that
// is older than the recipe, from the oldest supported version on, with
// the stock unit; a newer one, and one older than the oldest, are
// refused; the broker config instance keeps the rule of the same version.
func TestPullgateSetupTakeover(t *testing.T) {
	pg := newPGEnv(t)
	e := newHostEnv(t)
	dir := e.takeoverDir(t, hostNew)
	me, err := exec.CommandContext(t.Context(), "id", "-un").Output()
	if err != nil {
		t.Fatal(err)
	}
	user := string(bytes.TrimSpace(me))
	for _, role := range []string{"broker", "host"} {
		pgWrite(t, filepath.Join(e.pgetc, "sealtap-"+role+".toml"), "[commands]\ncheck_user = \""+user+"\"\n")
	}
	run := func(t *testing.T, role, inst string) (int, string) {
		t.Helper()
		pgWrite(t, filepath.Join(e.fake, "version"), inst+"\n")
		return e.run(t, "setup.sh", hostRun{dir: dir, args: []string{role}, env: []string{
			"PATH=" + pg.bin + ":" + e.bin + ":/usr/local/bin:/usr/bin:/bin",
			"PULLGATE_INSTANCE=sealtap-" + role,
			"NKP_ETC=" + pg.etc, "NKP_UNIT=sealtap.service", "NKP_HEALTH_TIMEOUT=2",
			"NKP_CREDENTIALS=" + pg.creds, "NKP_SETTINGS=" + pg.settings, "NKP_ROOT_UID=" + strconv.Itoa(os.Getuid()),
		}})
	}
	// The live unit is the stock unit of the releases from 0.8.0 on.
	stock := readFile(t, filepath.Join("contrib", "systemd", "sealtap.service"))
	pgWrite(t, filepath.Join(e.dir, "sealtap.service"), string(stock))
	for _, c := range []struct{ inst, started, ends string }{
		{takeoverOldest, "@9999999999", "all grants end"},
		{"0.12.0", "@9999999999", "all grants end"},
		{"0.15.0", "@9999999999", "short grants end"},
		// The broker started before the installed file changed.
		{"0.15.0", "@1767225600", "short grants end; all grants if the broker still runs nodkey 0.14.0 or older"},
	} {
		inst, ends := c.inst, c.ends
		pgWrite(t, filepath.Join(pg.fake, "started"), c.started+"\n")
		code, out := run(t, "host", inst)
		if code != 0 || !strings.Contains(out, "ok: sealtap "+inst+" is installed; the first Apply updates it to "+hostNew+" (the broker restarts, "+ends+")") ||
			!strings.Contains(out, "the Ansible recipe of sealtap "+hostNew+" is checked") ||
			!strings.Contains(out, "is the stock unit of a release; the first Apply replaces it with the unit of sealtap "+hostNew) ||
			!strings.Contains(out, "every check passed") {
			t.Errorf("host with %s: exit %d, output:\n%s", inst, code, out)
		}
	}
	// A unit with hand edits in the lines of the data: the rules of #255.
	pgWrite(t, filepath.Join(e.dir, "sealtap.service"), e.unitWith(t, hostNew, "LoadCredentialEncrypted=ssh-example:/etc/sealtap/credentials/ssh-example.cred\n", "2G"))
	if code, out := run(t, "host", takeoverOldest); code != 0 || !strings.Contains(out, "only in LoadCredentialEncrypted= and MemoryMax= lines") {
		t.Errorf("a unit with data lines: exit %d, output:\n%s", code, out)
	}
	pgWrite(t, filepath.Join(e.dir, "sealtap.service"), e.unitWith(t, hostNew, "Environment=EXAMPLE_TOKEN=do-not-show\n", ""))
	if code, out := run(t, "host", takeoverOldest); code != 1 || !strings.Contains(out, "(Environment)") || strings.Contains(out, "do-not-show") {
		t.Errorf("a unit with another setting: exit %d, output:\n%s", code, out)
	}
	pgWrite(t, filepath.Join(e.dir, "sealtap.service"), string(stock))
	for _, c := range []struct{ role, inst, want string }{
		{"host", "0.7.0", "sealtap 0.7.0 is installed, older than " + takeoverOldest + ", the oldest sealtap that the host instance takes over. Fix: as root, update sealtap to " + takeoverOldest + " or newer first"},
		{"host", "1.2.5", "this is the recipe of sealtap " + hostNew + ", but sealtap 1.2.5 is installed, which is newer: the host instance never goes back. Fix:"},
		{"broker", takeoverOldest, "this is the recipe of sealtap " + hostNew + ", but sealtap " + takeoverOldest + " is installed. Fix: give the recipe of the installed version"},
	} {
		code, out := run(t, c.role, c.inst)
		if code != 1 || !strings.Contains(out, "PROBLEM: "+c.want) || !strings.Contains(out, "pullgate wrote no config and enabled no unit") {
			t.Errorf("%s with %s: exit %d, output:\n%s\nwant %q", c.role, c.inst, code, out, c.want)
		}
	}
}

// TestPullgateHostSummaryReplacedBinary: the summary sees a broker that
// started before the installed sealtap file changed, from systemd's start
// time and the time the file was last written (mtime).
func TestPullgateHostSummaryReplacedBinary(t *testing.T) {
	for _, c := range []struct {
		name, started, more string
		first               string // "" means no ⚠ line
	}{
		{"started before the change", "Thu 2026-01-01 00:00:00 UTC", "", "⚠ broker restart: short grants end; all grants if the broker still runs nodkey 0.14.0 or older"},
		{"started before the change, in seconds", "@1767225600", "", "⚠ broker restart: short grants end; all grants if the broker still runs nodkey 0.14.0 or older"},
		{"a start time that cannot be read", "not a date", "", ""},
		{"started before the change, no restart", "Thu 2026-01-01 00:00:00 UTC", "sealtap_restart: false\n",
			"⚠ a broker restart is due, but sealtap_restart is false: the broker runs as before until you restart it by hand; then short grants end; all grants if the broker still runs nodkey 0.14.0 or older"},
		{"started after the change", time.Now().Add(time.Hour).UTC().Format("Mon 2006-01-02 15:04:05 MST"), "", ""},
		// A chmod or chown changes the ctime, not the mtime: no restart line.
		{"a chmod after the start", time.Now().Add(-time.Hour).UTC().Format("Mon 2006-01-02 15:04:05 MST"), "", ""},
		// systemd cannot be asked, such as in pullgate's check sandbox.
		{"no systemd", "Thu 2026-01-01 00:00:00 UTC", "", ""},
		{"no systemd, no restart", "Thu 2026-01-01 00:00:00 UTC", "sealtap_restart: false\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newHostEnv(t)
			switch c.name {
			case "a chmod after the start":
				old := time.Now().Add(-2 * time.Hour)
				if err := os.Chtimes(filepath.Join(e.bin, "sealtap"), old, old); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(e.bin, "sealtap"), 0o700); err != nil { //nolint:gosec // G302: the fake sealtap of the test must run.
					t.Fatal(err)
				}
			case "no systemd", "no systemd, no restart":
				pgWrite(t, filepath.Join(e.fake, "systemctl-fails"), "")
			}
			pgWrite(t, filepath.Join(e.fake, "mainpid"), "4242\n")
			name := "started"
			if strings.HasPrefix(c.started, "@") {
				name = "started-unix"
			}
			pgWrite(t, filepath.Join(e.fake, name), c.started+"\n")
			old := e.tree(t, hostYML(hostOld, c.more))
			code, out := e.run(t, "host-summary.sh", hostRun{tree: e.tree(t, hostYML(hostOld, c.more)), old: old})
			if code != 0 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			note := "The broker started before " + filepath.Join(e.bin, "sealtap") + " changed: it may run an older binary, so the restart is due."
			if c.first == "" {
				unsure := "This question cannot tell whether the broker runs " + filepath.Join(e.bin, "sealtap") + ": if it does not, "
				if c.more == "" {
					unsure += "Apply restarts it (short grants end; all grants if the broker still runs nodkey 0.14.0 or older)."
				} else {
					unsure += "a restart is due, but sealtap_restart is false: restart it by hand; then short grants end; all grants if the broker still runs nodkey 0.14.0 or older."
				}
				if strings.Contains(out, "⚠") || strings.Contains(out, note) || (c.started == "not a date" || strings.HasPrefix(c.name, "no systemd")) != strings.Contains(out, unsure) {
					t.Errorf("output:\n%s", out)
				}
				return
			}
			if !strings.HasPrefix(out, c.first+"\n") || !strings.Contains(out, note) {
				t.Errorf("want the first line %q and %q; output:\n%s", c.first, note, out)
			}
		})
	}

	// A new version, while the broker still runs an older binary: the
	// line of the restart says so too.
	t.Run("a new version", func(t *testing.T) {
		e := newHostEnv(t)
		pgWrite(t, filepath.Join(e.fake, "mainpid"), "4242\n")
		pgWrite(t, filepath.Join(e.fake, "started"), "Thu 2026-01-01 00:00:00 UTC\n")
		code, out := e.run(t, "host-summary.sh", hostRun{tree: e.tree(t, hostYML(hostNew)), old: e.tree(t, hostYML(hostOld))})
		if want := "⚠ broker restart: short grants end; all grants if the broker still runs nodkey 0.14.0 or older\n"; code != 0 || !strings.HasPrefix(out, want) {
			t.Errorf("exit %d, want the first line %q; output:\n%s", code, want, out)
		}
	})
}

// TestPullgateHealthBinary: health.sh --binary (the host instance) fails,
// with a fix, when the broker's process does not run the installed sealtap
// file: it was replaced since the process started, or it is another
// file. With sealtap_restart: false in the applied host.yml it passes,
// with a note. The "broker" is a copy of sh, started from the path of
// the installed sealtap.
func TestPullgateHealthBinary(t *testing.T) {
	// A shell that waits for its input: a copy of a multi-call program,
	// such as sleep of some systems, would act by its new name and end.
	sh, err := exec.LookPath("sh")
	if err == nil {
		sh, err = filepath.EvalSymlinks(sh)
	}
	if err != nil {
		t.Skip("no sh")
	}
	start := func(t *testing.T, e *pgEnv) string {
		t.Helper()
		bin := filepath.Join(e.dir, "installed", "sealtap")
		pgWrite(t, bin, string(readFile(t, sh)))
		if err := os.Chmod(bin, 0o755); err != nil { //nolint:gosec // G302: a program of the test.
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), bin, "-c", "read -r x") //nolint:gosec // G204: the test's own copy of sh.
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Skipf("cannot run a program from %s: %v", bin, err)
		}
		t.Cleanup(func() {
			_ = in.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		pgWrite(t, filepath.Join(e.fake, "pid"), strconv.Itoa(cmd.Process.Pid)+"\n")
		e.runFake(t, "status", "started")
		e.args = []string{"--binary"}
		e.extra = []string{"NKH_SEALTAP=" + bin}
		return bin
	}
	// replace puts a new file in place, as install.sh does: a new inode.
	replace := func(t *testing.T, bin string) {
		t.Helper()
		pgWrite(t, bin+".new", string(readFile(t, bin)))
		if err := os.Chmod(bin+".new", 0o755); err != nil { //nolint:gosec // G302: a program of the test.
			t.Fatal(err)
		}
		if err := os.Rename(bin+".new", bin); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("the installed file", func(t *testing.T) {
		e := newPGEnv(t)
		start(t, e)
		if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 || strings.Contains(out, "Note") {
			t.Errorf("exit %d:\n%s", code, out)
		}
	})
	t.Run("a replaced file", func(t *testing.T) {
		e := newPGEnv(t)
		replace(t, start(t, e))
		code, out := e.run(t, "health.sh", e.dir, "")
		if code != 1 || !strings.Contains(out, "runs a sealtap file that was replaced or removed since it started") ||
			!strings.Contains(out, "Fix: as root, run systemctl restart sealtap.service (short grants end; all grants if it runs nodkey 0.14.0 or older), then pullgate status sealtap-broker --resume") {
			t.Errorf("exit %d:\n%s", code, out)
		}
		// Without --binary, as for the broker config instance: it passes.
		e.args = nil
		if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 {
			t.Errorf("without --binary: exit %d:\n%s", code, out)
		}
	})
	t.Run("another file", func(t *testing.T) {
		e := newPGEnv(t)
		start(t, e)
		e.extra = []string{"NKH_SEALTAP=" + sh}
		if code, out := e.run(t, "health.sh", e.dir, ""); code != 1 || !strings.Contains(out, "does not run "+sh) {
			t.Errorf("exit %d:\n%s", code, out)
		}
	})
	t.Run("a replaced file with sealtap_restart false", func(t *testing.T) {
		// health.sh reads sealtap_restart with PyYAML of /usr/bin/python3, its
		// default, and refuses without it.
		if err := exec.CommandContext(t.Context(), "/usr/bin/python3", "-I", "-c", "import yaml").Run(); err != nil {
			skipOrFail(t, "/usr/bin/python3 with PyYAML is missing: %v", err)
		}
		e := newPGEnv(t)
		replace(t, start(t, e))
		tree := filepath.Join(e.dir, "tree")
		pgWrite(t, filepath.Join(tree, "host.yml"), hostYML(hostOld, "sealtap_restart: false\n"))
		code, out := e.run(t, "health.sh", tree, "")
		if code != 0 || !strings.Contains(out, "Note: the broker (process") || !strings.Contains(out, "sealtap_restart is false") {
			t.Errorf("exit %d:\n%s", code, out)
		}
		// sealtap_restart true, the text "false", or a link: the check counts.
		for _, more := range []string{"sealtap_restart: true\n", "sealtap_restart: \"false\"\n"} {
			pgWrite(t, filepath.Join(tree, "host.yml"), hostYML(hostOld, more))
			if code, out := e.run(t, "health.sh", tree, ""); code != 1 {
				t.Errorf("%q: exit %d:\n%s", more, code, out)
			}
		}
		pgWrite(t, filepath.Join(e.dir, "false.yml"), hostYML(hostOld, "sealtap_restart: false\n"))
		if err := os.Remove(filepath.Join(tree, "host.yml")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(e.dir, "false.yml"), filepath.Join(tree, "host.yml")); err != nil {
			t.Fatal(err)
		}
		if code, out := e.run(t, "health.sh", tree, ""); code != 1 {
			t.Errorf("a link: exit %d:\n%s", code, out)
		}
	})
	t.Run("an unknown option", func(t *testing.T) {
		e := newPGEnv(t)
		e.args = []string{"--other"}
		if code, out := e.run(t, "health.sh", e.dir, ""); code != 64 || !strings.Contains(out, "the only option is --binary") {
			t.Errorf("exit %d:\n%s", code, out)
		}
	})
}
