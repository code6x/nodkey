package setup

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"sealtap.dev/sealtap/contrib/systemd"
	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/doctor"
)

// newClient returns a machine with nodkey, and no broker: the Ansible role
// set up its ssh-agent.
func newClient(t *testing.T) *moveHost {
	t.Helper()
	m := newMoveHost(t)
	m.kill(oldUnit)
	for _, p := range []string{oldEtc, oldState, oldUnitPath, oldUnitPath + ".d", multiUser + "/" + oldUnit} {
		m.remove(p)
	}
	m.reload()
	m.write("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nsync:x:4:65534::/bin:/bin/sync\nana:x:1001:1001::/home/ana:/bin/sh\nbo:x:1002:1002::/home/bo:/bin/sh\n", 0o644)
	m.write(oldBinary, "nodkey 0.12.0\n", 0o755)
	return m
}

const (
	oldUserUnitText = "[Unit]\nDescription=nodkey ssh-agent\n[Service]\nExecStart=/usr/local/bin/nodkey ssh-agent\n"
	newUserUnitText = "[Unit]\nDescription=sealtap ssh-agent\n[Service]\nExecStart=/usr/local/bin/sealtap ssh-agent\n"
)

func (m *moveHost) userUnit() {
	m.t.Helper()
	m.write(userUnitDir+"/"+oldUserUnit, oldUserUnitText, 0o644)
	m.link("../"+oldUserUnit, userWantsDir+"/"+oldUserUnit)
}

func TestMoveClient(t *testing.T) {
	m := newClient(t)
	m.userUnit()
	m.write("/home/ana/.config/nodkey/client.toml", "x", 0o600)
	m.write("/home/bo/.config/systemd/user/nodkey-ssh-agent.service", "x", 0o644)
	m.procs = []Process{{PID: 42, UID: 1001, Exe: oldBinary + " (deleted)"}}
	before, snapshot := m.tree(), m.snapshot()

	r, err := m.MoveCheck(nil)
	if err != nil || len(r.Refusals) > 0 || m.snapshot() != snapshot {
		t.Fatalf("MoveCheck: %+v, %v", r, err)
	}
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nodkey 0.12.0, and no broker", "/home/ana/.config/nodkey", "/home/bo/.config/systemd/user/nodkey-ssh-agent.service",
		"process 42 of the user ID 1001", "nothing in a home folder changes"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("--check does not say %q:\n%s", want, b.String())
		}
	}

	changes := m.mustMove(MoveOptions{})
	if !m.isLink(oldBinary, "sealtap") || m.exists(userUnitDir+"/"+oldUserUnit) || m.exists(userWantsDir+"/"+oldUserUnit) ||
		!m.isLink(userWantsDir+"/"+newUserUnit, "../"+newUserUnit) || m.read(userUnitDir+"/"+newUserUnit) != newUserUnitText {
		t.Errorf("after the move: %q", diff(before, m.tree()))
	}
	for p := range m.tree() {
		if strings.HasPrefix(p, "/home/") && before[p] != m.tree()[p] {
			t.Errorf("the move changed %s", p)
		}
	}
	for _, c := range m.calls {
		if strings.HasPrefix(c, "systemctl ") || strings.HasPrefix(c, "usermod") {
			t.Errorf("the move of a client ran %q", c)
		}
	}
	moved := m.tree()
	m.mustMove(MoveOptions{Back: true})
	if d := diff(before, m.tree()); len(d) > 0 {
		t.Errorf("after --back: %q", d)
	}

	// A stop after each change.
	for i, what := range changes {
		for _, back := range []bool{false, true} {
			m := newClient(t)
			m.userUnit()
			m.write("/home/ana/.config/nodkey/client.toml", "x", 0o600)
			m.write("/home/bo/.config/systemd/user/nodkey-ssh-agent.service", "x", 0o644)
			_, _ = m.move(MoveOptions{}, i)
			m.mustMove(MoveOptions{Back: back})
			want := moved
			if back {
				want = before
			}
			if d := diff(want, m.tree()); len(d) > 0 {
				t.Errorf("a stop at %d %q, then back %v: %q", i, what, back, d)
			}
		}
	}
}

func TestMoveNothingToDo(t *testing.T) {
	m := newClient(t)
	m.remove(oldBinary)
	before := m.tree()
	r, err := m.MoveCheck(nil)
	if err != nil || len(r.Refusals) > 0 || !strings.Contains(r.State, "There is no nodkey on this machine") || r.Next != "There is nothing to do." {
		t.Errorf("MoveCheck: %+v, %v", r, err)
	}
	m.mustMove(MoveOptions{})
	// A link that a person made, or a move whose folder is gone.
	m.link("sealtap", oldBinary)
	m.mustMove(MoveOptions{})
	if !strings.Contains(strings.Join(m.said, "\n"), "moved from nodkey to sealtap already") {
		t.Errorf("said %q", m.said)
	}
	m.remove(oldBinary)
	if d := diff(before, m.tree()); len(d) > 0 {
		t.Errorf("changed %q", d)
	}
	if _, err := m.move(MoveOptions{Back: true}, -1); err == nil || !strings.Contains(err.Error(), "no move to undo") {
		t.Errorf("--back: %v", err)
	}
}

// TestMoveClientRefuses: also a client has things that the move does not
// know.
func TestMoveClientRefuses(t *testing.T) {
	m := newClient(t)
	m.remove(oldBinary)
	m.link("/opt/nodkey", oldBinary)
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), oldBinary+" is not a plain file") {
		t.Errorf("a link to another program: %v", err)
	}
	m = newClient(t)
	_, _ = m.move(MoveOptions{}, slices.Index(newClient(t).mustMove(MoveOptions{}), "mark move program"))
	m.write(oldBinary, "nodkey 0.13.0\n", 0o755)
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), oldBinary+" is new, or it changed") {
		t.Errorf("another program in the middle: %v", err)
	}
}

func TestMoveLocks(t *testing.T) {
	for _, path := range applyLocks {
		t.Run(path, func(t *testing.T) {
			m := newMoveHost(t)
			m.write(path, "", 0o600)
			f, err := os.Open(m.Root + path) //nolint:gosec // G304: a file of the test.
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			for _, opts := range []MoveOptions{{}, {Back: true}} {
				var refused MoveRefused
				if _, err := m.move(opts, -1); !errors.As(err, &refused) || !strings.Contains(err.Error(), "it has the lock "+path) {
					t.Errorf("Move(%+v): %v", opts, err)
				}
			}
			if r, err := m.MoveCheck(nil); err != nil || !strings.Contains(MoveRefused(r.Refusals).Error(), path) {
				t.Errorf("--check: %+v, %v", r, err)
			}
			m.runs(oldUnit)
		})
	}
}

// at returns the number of the first change of a move that is what.
func at(t *testing.T, what string) int {
	t.Helper()
	changes := newMoveHost(t).mustMove(MoveOptions{})
	i := slices.Index(changes, what)
	if i < 0 {
		t.Fatalf("no change %q in %q", what, changes)
	}
	return i
}

// TestMoveStartedInBetween: someone starts the old broker after the move
// stopped it, and before its unit is masked.
func TestMoveStartedInBetween(t *testing.T) {
	m := newMoveHost(t)
	m.after = func(what string) {
		m.rules(what)
		if what == "disabled "+oldUnit {
			m.mustStart(oldUnit)
		}
	}
	if err := m.Move(MoveOptions{}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	m.runs(doctor.Unit)
	m.audited()
}

// TestMoveNotReady: the new broker does not start well. The move goes on
// after a fix, or back.
func TestMoveNotReady(t *testing.T) {
	// It only needs longer than others, so the same run goes on.
	m := newMoveHost(t)
	if err := m.during(MoveOptions{}, "started "+doctor.Unit, func() { m.brokers[doctor.Unit].starting = slowPolls - 1 }); err != nil {
		t.Errorf("Move: %v", err)
	}
	if !strings.Contains(strings.Join(m.said, "\n"), "sealtap.service runs, and is not ready after 2 minutes. The move waits at most 8 minutes more") {
		t.Errorf("said %q", m.said)
	}
	m.runs(doctor.Unit)
	// systemd started it again, so it does not only need longer.
	m = newMoveHost(t)
	m.notUp = true
	err := m.during(MoveOptions{}, "started "+doctor.Unit, func() { m.restarts[doctor.Unit] = 1 })
	if err == nil || !strings.Contains(err.Error(), "did not get ready") || strings.Contains(strings.Join(m.said, "\n"), "is not ready after 2 minutes") {
		t.Errorf("Move: %v, said %q", err, m.said)
	}
	m.runs("")
	// It never gets ready.
	for _, back := range []bool{false, true} {
		m := newMoveHost(t)
		_, _ = m.move(MoveOptions{}, at(t, "mark move start"))
		m.notUp = true
		if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "sealtap.service did not get ready; as root, read journalctl -u sealtap.service -b") ||
			!strings.Contains(err.Error(), "No broker runs now") || m.enabled(doctor.Unit) ||
			!strings.Contains(err.Error(), "sealtap setup move --back to undo it") {
			t.Fatalf("Move: %v", err)
		}
		m.runs("")
		m.notUp = false
		m.mustMove(MoveOptions{Back: back})
		if back {
			m.runs(oldUnit)
		} else {
			m.runs(doctor.Unit)
		}
		m.audited()
	}
}

// TestMoveLimits: a broker gets 2 minutes to start, and 10 when systemd did
// not start it again. A slow machine needs the time.
func TestMoveLimits(t *testing.T) {
	for restarts, want := range []time.Duration{10 * time.Minute, 2 * time.Minute} {
		m := newMoveHost(t)
		m.notUp = true
		var clock, waited time.Duration
		sleep := m.MoveEnv.Sleep
		m.MoveEnv.Sleep = func(d time.Duration) { clock += d; sleep(d) }
		err := m.during(MoveOptions{}, "started "+doctor.Unit, func() {
			clock, m.restarts[doctor.Unit] = 0, restarts
			m.onStop = func(string) { waited = clock }
		})
		if err == nil || !strings.Contains(err.Error(), "did not get ready") {
			t.Errorf("%d restarts: Move: %v", restarts, err)
		}
		if waited < want || waited > want+pollEvery {
			t.Errorf("%d restarts: the move waited %v, want %v", restarts, waited, want)
		}
	}
}

// TestNoOverlay: test/move/ci.sh builds a sealtap that waits less than the
// limits above, with go build -overlay and a changed copy of
// moveunit_linux.go. No other file of the repository may use -overlay, so no
// other build takes a changed copy this way.
func TestNoOverlay(t *testing.T) {
	root := filepath.Join("..", "..")
	found := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root {
			// Another checkout, such as a worktree, is not this source.
			if _, err := os.Lstat(filepath.Join(path, ".git")); err == nil || d.Name() == ".git" {
				return filepath.SkipDir
			}
		}
		if !d.Type().IsRegular() || d.Name() == "movemore_linux_test.go" {
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: a file of the repository.
		// A file with a zero byte is a program that somebody built here.
		if err != nil || slices.Contains(data, 0) || !strings.Contains(string(data), "-overlay") {
			return err
		}
		if path != filepath.Join(root, "test", "move", "ci.sh") {
			t.Errorf("%s has -overlay, with which a build can have another moveunit_linux.go", path)
		}
		found++
		return nil
	})
	if err != nil || found == 0 {
		t.Errorf("found %d files with -overlay, and want test/move/ci.sh: %v", found, err)
	}
}

// cut takes the last anchor out of the journal, as a power cut does when
// journald did not write it to the disk yet, and starts the broker again.
func (m *moveHost) cut(unit string) audit.Anchor {
	m.t.Helper()
	m.kill(unit)
	m.mustStart(unit)
	m.kill(unit)
	m.order = m.order[:len(m.order)-1]
	m.mustStart(unit)
	return m.openHead()
}

// openHead returns the head of the newest open line of the journal.
func (m *moveHost) openHead() audit.Anchor {
	m.t.Helper()
	for _, line := range slices.Backward(m.order) {
		if _, head, ok := strings.Cut(line, "audit open "); ok {
			a, err := audit.ParseAnchor(strings.Fields(head)[0])
			if err != nil {
				m.t.Fatal(err)
			}
			return a
		}
	}
	m.t.Fatal("no open line")
	return audit.Anchor{}
}

func TestMoveAcceptOpen(t *testing.T) {
	m := newMoveHost(t)
	head := m.cut(oldUnit)
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "--accept-open") {
		t.Fatalf("Move with a gap: %v", err)
	}
	m.runs(oldUnit)
	// The checks in the middle and at the end know it too, also after a stop.
	_, _ = m.move(MoveOptions{Accept: []audit.Anchor{head}}, at(t, "mark move audit"))
	m.mustMove(MoveOptions{})
	m.runs(doctor.Unit)
}

// TestMoveAuditStops: between the first check and the stop, the log got an
// entry without an anchor. The move stops there, and moves nothing.
func TestMoveAuditStops(t *testing.T) {
	m := newMoveHost(t)
	m.kill(oldUnit)
	m.mustStart(oldUnit)
	_, _ = m.move(MoveOptions{}, at(t, "mark move audit"))
	lines := m.order
	m.order = m.order[:len(m.order)-1]
	_, err := m.move(MoveOptions{}, -1)
	if err == nil || !strings.Contains(err.Error(), "no anchor of the last entry 2 of the audit log") {
		t.Fatalf("Move: %v", err)
	}
	if !m.isDir(oldEtc) || !m.isDir(oldState) || m.exists(etcDir) {
		t.Error("the folders moved all the same")
	}
	m.runs("")
	if text := err.Error(); !strings.Contains(text, "After a power cut") ||
		strings.Index(text, "sealtap setup move --back") > strings.Index(text, "sealtap setup move --accept-open SEQ:HASH") {
		t.Errorf("the error does not say what to do: %v", err)
	}
	m.order = lines
	m.mustMove(MoveOptions{Back: true})
	m.runs(oldUnit)

	// The power cut took the last lines of the journal. What the error says
	// brings the move to its end.
	_, _ = m.move(MoveOptions{}, at(t, "mark move audit"))
	m.order = m.order[:len(m.order)-1]
	if _, err := m.move(MoveOptions{}, -1); err == nil {
		t.Fatal("a lost anchor passes")
	}
	m.mustMove(MoveOptions{Back: true})
	m.runs(oldUnit)
	r, err := m.MoveCheck(nil)
	if text := MoveRefused(r.Refusals).Error(); err != nil || len(r.Refusals) != 1 ||
		!strings.Contains(text, "passes with --accept-open SEQ:HASH") || !strings.Contains(text, `grep "audit open"`) {
		t.Fatalf("--check: %+v, %v", r, err)
	}
	m.mustMove(MoveOptions{Accept: []audit.Anchor{m.openHead()}})
	m.runs(doctor.Unit)
}

// TestMoveKeepsInstall: a target and another name that a drop-in names under
// [Install] come with the new unit.
func TestMoveKeepsInstall(t *testing.T) {
	m := newMoveHost(t)
	alias := unitsDir + "/broker.service"
	m.write(oldUnitPath+".d/install.conf", "[Install]\nWantedBy=backup.target\nAlias=broker.service\n", 0o644)
	m.link(oldUnitPath, alias)
	m.write(unitsDir+"/backup.target.wants/x", "", 0o644)
	m.link("../"+oldUnit, unitsDir+"/backup.target.wants/"+oldUnit)
	m.reload()
	if r, err := m.MoveCheck(nil); err != nil || len(r.Refusals) > 0 {
		t.Errorf("MoveCheck: %+v, %v", r, err)
	}
	if err := m.during(MoveOptions{}, "disabled "+oldUnit, func() {
		if m.exists(alias) {
			t.Error("the old unit is still enabled with its other name")
		}
	}); err != nil {
		t.Fatal(err)
	}
	if !m.isLink(alias, unitPath) || m.exists(unitsDir+"/backup.target.wants/"+oldUnit) {
		t.Error("the links of [Install] did not move")
	}
	m.mustMove(MoveOptions{Back: true})
	if !m.isLink(alias, oldUnitPath) {
		t.Error("the other name did not come back")
	}
}

func newMovedHost(t *testing.T) *moveHost {
	t.Helper()
	m := newMoveHost(t)
	m.mustMove(MoveOptions{})
	return m
}

func TestMoveBackRefuses(t *testing.T) {
	tests := []struct {
		name  string
		setup func(m *moveHost)
		want  string
	}{
		{"a config with the new folder", func(m *moveHost) {
			m.write(oldConfig, "# /etc/sealtap/x\n"+strings.Replace(brokerConfig(), "/etc/nodkey/known", "/etc/sealtap/known", 1), 0o644)
		}, "names /etc/sealtap or /var/lib/sealtap, in line 5,"},
		{"a config with the home directory", func(m *moveHost) {
			m.write(oldConfig, strings.Replace(brokerConfig(), "/etc/nodkey/known", "~/known", 1), 0o644)
		}, "names a file with ~/, in known_hosts: this is the home directory of the broker's user, which the move changes; fix: as root, write the whole path into these settings of /etc/sealtap/broker.toml: ~ is /var/lib/nodkey on this machine"},
		{"a kept file that changed", func(m *moveHost) { m.write(m.kept("-old-nodkey"), "x", 0o755) }, "-old-nodkey for " + oldBinary + " is not there, or it changed"},
		{"a kept file that is gone", func(m *moveHost) { m.remove(m.kept("-old-nodkey.service")) }, "-old-nodkey.service for " + oldUnitPath + " is not there, or it changed"},
		{"an active pullgate instance", func(m *moveHost) {
			m.write("/etc/pullgate/broker.toml", "[commands]\napply = [\"/etc/pullgate-recipes/sealtap-broker/apply.sh\"]\n", 0o644)
		}, "the pullgate instance broker is active"},
		{"a later sealtap wrote to the log", func(m *moveHost) {
			m.kill(doctor.Unit)
			m.write(binaryPath, "sealtap 0.18.0\n", 0o755)
			m.mustStart(doctor.Unit)
		}, `entries of sealtap "0.18.0"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMovedHost(t)
			tt.setup(m)
			before := m.tree()
			var refused MoveRefused
			if _, err := m.move(MoveOptions{Back: true}, -1); !errors.As(err, &refused) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("--back: %v, want %q", err, tt.want)
			}
			if d := diff(before, m.tree()); len(d) > 0 {
				t.Errorf("the refused way back changed %q", d)
			}
			m.runs(doctor.Unit)
		})
	}
}

func TestMoveMarkFile(t *testing.T) {
	for _, data := range []string{"", "{", `{"format":2,"kind":"broker","phase":"move"}`, `{"format":1,"kind":"broker","phase":"move","more":1}`,
		`{"format":1,"kind":"other","phase":"move"}`, `{"format":1,"kind":"broker","phase":"move","temp":"x"}`, `{"format":1,"kind":"broker","phase":"move","temp":".sealtap-move-/../x"}`, `{"format":1,"kind":"broker","phase":"other"}`} {
		m := newMoveHost(t)
		m.write(moveMark, data, 0o600)
		m.chmod(moveDir, 0o700)
		before := m.tree()
		for _, opts := range []MoveOptions{{}, {Back: true}} {
			if _, err := m.move(opts, -1); err == nil || !strings.Contains(err.Error(), "is not a mark file of this version") {
				t.Errorf("%q: Move(%+v): %v", data, opts, err)
			}
		}
		if _, err := m.MoveCheck(nil); err == nil {
			t.Errorf("%q: MoveCheck passed", data)
		}
		if what, unfinished := m.MoveUnfinished(); !unfinished || what == "" {
			t.Errorf("%q: MoveUnfinished = %q, %v", data, what, unfinished)
		}
		if d := diff(before, m.tree()); len(d) > 0 {
			t.Errorf("%q: changed %q", data, d)
		}
	}
	// A step that this version does not know.
	m := newMoveHost(t)
	m.write(moveMark, `{"format":1,"kind":"broker","phase":"move","step":"later","temp":".sealtap-move-x"}`, 0o600)
	for _, opts := range []MoveOptions{{}, {Back: true}} {
		if _, err := m.move(opts, -1); err == nil || !strings.Contains(err.Error(), "a step that this sealtap does not know") {
			t.Errorf("an unknown step: Move(%+v): %v", opts, err)
		}
	}
	m.runs(oldUnit)
}

// TestMoveStep: the setup and the doctor of a broker look at nothing else
// on a machine that has to move first.
func TestMoveStep(t *testing.T) {
	stopAt := func(m *moveHost, what string) { _, _ = m.move(MoveOptions{}, at(t, what)) }
	tests := []struct {
		name  string
		setup func(m *moveHost)
		want  string // a part of the detail; "" for no step
		fix   string
	}{
		{"not moved", func(*moveHost) {}, "this machine has a broker of nodkey", "sealtap setup move --check"},
		{"only the config is left", func(m *moveHost) {
			m.kill(oldUnit)
			m.remove(oldUnitPath)
			m.remove(oldState)
		}, "(" + oldEtc + ")", "sealtap setup move --check"},
		{"stopped before the folders", func(m *moveHost) { stopAt(m, "mark move folders") }, "stopped at the step folders", "setup move to go on"},
		{"stopped at the end", func(m *moveHost) { stopAt(m, "mark move program") }, "stopped at the step program", "setup move to go on"},
		{"moved", func(m *moveHost) { m.mustMove(MoveOptions{}) }, "", ""},
		{"a way back stopped", func(m *moveHost) {
			m.mustMove(MoveOptions{})
			_, _ = m.move(MoveOptions{Back: true}, 3)
		}, "the way back to nodkey stopped", "--back to go on"},
		{"the folder of the move is gone", func(m *moveHost) { m.mustMove(MoveOptions{}); m.remove(moveDir) }, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMoveHost(t)
			tt.setup(m)
			s, p := m.MoveStep(), m.MoveProblem()
			if tt.want == "" {
				if s != nil || p != nil {
					t.Fatalf("a step on a moved machine: %+v", s)
				}
				return
			}
			if s == nil || !strings.Contains(s.Detail, tt.want) || !strings.Contains(s.Fix, tt.fix) || s.State == Done || s.Optional {
				t.Fatalf("MoveStep = %+v", s)
			}
			if p == nil || p.What != s.Detail || p.Fix != s.Fix || p.Docs == "" || p.Why == "" {
				t.Errorf("MoveProblem = %+v", p)
			}
			if steps := m.Check(); len(steps) != 1 || steps[0].Name != "nodkey" || Complete(steps) {
				t.Errorf("Check = %+v", steps)
			}
			m.Doctor.OldBroker = m.MoveProblem
			if r := doctor.Run(doctor.BrokerChecks(m.Doctor)); r.OK() || len(r.Checks) != 1 || r.Checks[0].What != s.Detail {
				t.Errorf("doctor: %+v", r)
			}
			before, users := m.tree(), len(m.users)
			err := m.Make(Options{}, func(s string) { t.Errorf("Make made %q", s) })
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Make: %v", err)
			}
			if _, err := m.makeKey("deploy"); err == nil || !strings.Contains(err.Error(), tt.want) || len(m.said) > 0 {
				t.Errorf("MakeKey: %v, and it said %q", err, m.said)
			}
			if d := diff(before, m.tree()); len(d) > 0 || len(m.users) != users {
				t.Errorf("Make or MakeKey changed %q", d)
			}
		})
	}
}

func TestMoveNotes(t *testing.T) {
	m := newMoveHost(t)
	m.firewall()
	m.write(unitsDir+"/backup.service", "[Unit]\nAfter=nodkey.service\n", 0o644)
	m.write("/etc/pullgate/broker.toml", "[commands]\napply = [\"/etc/pullgate-recipes/nodkey-broker/apply.sh\"]\n", 0o644)
	m.write("/etc/pullgate/listener.toml", "instances = [\"nodkey-broker\"]\n", 0o644)
	m.write("/var/lib/pullgate/broker/paused", "", 0o600)
	m.write(oldUnitPath+".d/more.conf", "[Service]\nBindReadOnlyPaths=/srv/nodkey-data\nEnvironment=X=made-up\n", 0o644)
	m.reload()
	r, err := m.MoveCheck(nil)
	if err != nil || len(r.Refusals) > 0 {
		t.Fatalf("MoveCheck: %+v, %v", r, err)
	}
	all := strings.Join(r.Notes, "\n")
	for _, want := range []string{"the loaded table inet nodkey", "name nodkey, and the move does not change them: /etc/systemd/system/backup.service. ",
		"the pullgate instances broker stay paused", "the settings BindReadOnlyPaths of " + oldUnitPath + ".d/more.conf"} {
		if !strings.Contains(all, want) {
			t.Errorf("no note %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "made-up") {
		t.Errorf("a note shows a value:\n%s", all)
	}
}

// TestUnitNames has the units of the docs, of the Ansible role and of
// people.
func TestUnitNames(t *testing.T) {
	if got := newUnitText(oldStockUnit(t)); got != systemd.BrokerUnit {
		t.Errorf("the unit of 0.15 does not become the example unit:\n%s", got)
	}
	tests := []struct{ old, want string }{
		{"LoadCredentialEncrypted=nodkey-x:/etc/nodkey/credentials/x.cred", "LoadCredentialEncrypted=nodkey-x:/etc/sealtap/credentials/x.cred"},
		{"EnvironmentFile=-/etc/nodkey/proxy.env", "EnvironmentFile=-/etc/sealtap/proxy.env"},
		{"ReadWritePaths=/var/lib/nodkey /etc/nodkey", "ReadWritePaths=/var/lib/sealtap /etc/sealtap"},
		{"ReadWritePaths=/srv/etc/nodkey /etc/nodkey2 /etc/nodkey-old /etc/nodkey.d /srv/nodkey", ""},
		{"ReadOnlyPaths=%E/nodkey %S/nodkey/x", "ReadOnlyPaths=%E/sealtap %S/sealtap/x"},
		{"StateDirectory=nodkey nodkey/stores nodkey2 x/nodkey nodkey:y", "StateDirectory=sealtap sealtap/stores nodkey2 x/nodkey sealtap:y"},
		{"  User = nodkey ", "  User = sealtap "},
		{"User=nodkey-user", ""},
		{"Group=nodkey", "Group=sealtap"},
		{"SupplementaryGroups=tss nodkey", "SupplementaryGroups=tss sealtap"},
		{"EnvironmentFile=/etc/nodkey+proxy", ""},
		{"ReadOnlyPaths=/etc/nodkey~ /etc/nodkey@x -/etc/nodkey/x +/etc/nodkey", "ReadOnlyPaths=/etc/nodkey~ /etc/nodkey@x -/etc/sealtap/x +/etc/sealtap"},
		{"BindPaths=/etc/nodkey:/x:rbind /var/lib/nodkey:/etc/nodkey", "BindPaths=/etc/sealtap:/x:rbind /var/lib/sealtap:/etc/sealtap"},
		{"ExecStartPre=-+/usr/local/bin/nodkey doctor", "ExecStartPre=-+/usr/local/bin/sealtap doctor"},
		{"Environment=HTTPS_PROXY=http://nodkey.example.com:3128", ""},
		{"Environment=SSL_CERT_FILE=/etc/nodkey/ca.pem", "Environment=SSL_CERT_FILE=/etc/sealtap/ca.pem"},
		{"# nodkey reads /etc/nodkey", "# sealtap reads /etc/sealtap"},
		{"MemoryMax=1G\r", ""},
		{"ExecStart=/usr/local/bin/nodkey broker \\", "ExecStart=/usr/local/bin/sealtap broker \\"},
	}
	for _, tt := range tests {
		want := tt.want
		if want == "" {
			want = tt.old
		}
		for _, end := range []string{"", "\n"} {
			got := renameUnit(tt.old + end)
			if got != want+end {
				t.Errorf("%q becomes %q, want %q", tt.old+end, got, want+end)
			}
		}
	}
	// Where the lines about nodkey.service go.
	for old, want := range map[string]string{
		"[Unit]\nAfter=x\n\n# y\n[Service]\nUser=nodkey\n": "[Unit]\nAfter=x\n" + oldUnitLines + "\n# y\n[Service]\nUser=sealtap\n",
		"[Unit]\nAfter=x \\\n y\n[Service]\n":              "[Unit]\nAfter=x \\\n y\n" + oldUnitLines + "[Service]\n",
		"[Service]\nUser=nodkey\n":                         "[Unit]\n" + oldUnitLines + "\n[Service]\nUser=sealtap\n",
		"[Unit]\nAfter=x":                                  "[Unit]\nAfter=x\n" + oldUnitLines,
	} {
		if got := newUnitText(old); got != want {
			t.Errorf("%q becomes %q, want %q", old, got, want)
		}
	}
	if got := oldNamesLeft("[Unit]\nConflicts=nodkey.service\nAfter=nodkey.service\n[Service]\nReadOnlyPaths=/srv/nodkey\nUser=sealtap\n"); !slices.Equal(got, []string{"ReadOnlyPaths"}) {
		t.Errorf("oldNamesLeft = %q", got)
	}
}

// TestMoveTooManyNotes: a long list ends.
func TestMoveTooManyNotes(t *testing.T) {
	var list []string
	for i := range 15 {
		list = append(list, strconv.Itoa(i))
	}
	if got := someOf(list); !strings.HasSuffix(got, "9 and 5 more") {
		t.Errorf("someOf = %q", got)
	}
}

// TestMoveCheckForMoveHost: move-host.sh --check of the pullgate recipe runs
// setup move --check before it installs sealtap and pauses its instances.
// It must know these refusals by their texts, and no other one.
func TestMoveCheckForMoveHost(t *testing.T) {
	script, err := os.ReadFile("../../contrib/pullgate/move-host.sh")
	if err != nil {
		t.Fatal(err)
	}
	functions, ok := strings.CutSuffix(string(script), "\nmain \"$@\"\n")
	if !ok {
		t.Fatal("the last line of move-host.sh does not start it")
	}
	for name, tt := range map[string]struct {
		setup func(m *moveHost)
		own   int // the refusals that are the work of the script
		left  int // the other ones
	}{
		// The next release has the fix. The version of the test is 0.16.0.
		"a move that stopped, with another version of sealtap": {func(m *moveHost) {
			for _, n := range []string{"config", "host"} {
				m.write("/var/lib/pullgate/"+n+"/paused", "", 0o600)
			}
			m.write(binaryPath, "sealtap 0.16.0\n", 0o755)
			if changes, err := m.move(MoveOptions{}, 5); err != nil || len(changes) != 6 {
				t.Fatalf("the move did not stop after 6 changes: %q, %v", changes, err)
			}
			m.write(binaryPath, "sealtap 0.15.99\n", 0o755)
		}, 1, 0},
		"sealtap is not installed, and pullgate runs": {func(*moveHost) {}, 3, 0},
		"another version of sealtap is installed":     {func(m *moveHost) { m.write(binaryPath, "sealtap 0.15.99\n", 0o755) }, 3, 0},
		"another instance": {func(m *moveHost) {
			m.write("/etc/pullgate/more.toml", "[commands]\napply = [\"/etc/pullgate-recipes/nodkey-broker/apply.sh\"]\n", 0o644)
		}, 3, 1},
		"an apply that was cut off": {func(m *moveHost) {
			m.write("/var/lib/pullgate/config/state.json", `{"in_progress": {}}`, 0o600)
		}, 3, 1},
		"a bad program": {func(m *moveHost) { m.write(oldBinary, "nodkey 0.15.0\n", 0o777) }, 3, 1},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveHost(t)
			m.remove(binaryPath)
			for _, n := range []string{"config", "host"} {
				m.write("/etc/pullgate/"+n+".toml", "[commands]\napply = [\"/usr/local/lib/pullgate/recipes/code6x/nodkey/0.15.1/apply.sh\"]\n", 0o644)
			}
			tt.setup(m)
			r, err := m.MoveCheck(nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Refusals) != tt.own+tt.left {
				t.Fatalf("%d refusals: %q", len(r.Refusals), r.Refusals)
			}
			var report strings.Builder
			if err := r.Write(&report); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "sh", "-c", functions+"\nV=0.16.0 instances='config:broker host:host'\nnot_ours") //nolint:gosec // the script of this repo
			cmd.Stdin = strings.NewReader(report.String())
			out, err := cmd.Output()
			if n := strings.Count("\n"+string(out), "\nrefused: "); (err == nil) != (tt.left == 0) || n != tt.left || strings.Count(string(out), "    fix: ") != tt.left ||
				!strings.HasPrefix(string(out), r.State) || strings.Contains(string(out), " stay paused: ") != (name == "another instance") {
				t.Errorf("%v, %d refusals left, want %d; output:\n%s", err, n, tt.left, out)
			}
		})
	}
}
