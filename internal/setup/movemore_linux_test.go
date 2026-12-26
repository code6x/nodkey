package setup

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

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
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "is another program than the one that the move keeps a copy of") {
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

// TestMoveOldUnitIsBack: something puts the old unit back in the middle. The
// same unit is masked again; another one stops the move, both ways.
func TestMoveOldUnitIsBack(t *testing.T) {
	put := func(m *moveHost, text string) {
		m.alone = false
		m.remove(oldUnitPath)
		m.write(oldUnitPath, text, 0o644)
		m.reload()
	}
	for _, step := range []string{"audit", "folders", "user", "unit", "start"} {
		m := newMoveHost(t)
		_, _ = m.move(MoveOptions{}, at(t, "mark move "+step))
		put(m, oldStockUnit(t)+"# another one\n")
		for _, opts := range []MoveOptions{{}, {Back: true}} {
			before := m.tree()
			var refused MoveRefused
			if _, err := m.move(opts, -1); !errors.As(err, &refused) || !strings.Contains(err.Error(), "something put "+oldUnitPath+" there") {
				t.Errorf("at the step %s, Move(%+v): %v", step, opts, err)
			}
			if d := diff(before, m.tree()); len(d) > 0 {
				t.Errorf("at the step %s, the refused Move(%+v) changed %q", step, opts, d)
			}
		}
		put(m, oldStockUnit(t))
		m.mustMove(MoveOptions{})
		if !strings.Contains(strings.Join(m.said, "\n"), "but the step stop is not done any more") {
			t.Errorf("at the step %s, it said %q", step, m.said)
		}
		m.runs(doctor.Unit)
		m.audited()
	}
	// At the last step, sealtap runs: the move cannot mask the unit again, as
	// it would have to stop sealtap.
	again := newMoveHost(t)
	_, _ = again.move(MoveOptions{}, at(t, "mark move program"))
	put(again, oldStockUnit(t))
	again.refused(MoveOptions{}, "something put "+oldUnitPath+" there")
	again.runs(doctor.Unit)
	// In the same run, between two steps.
	m := newMoveHost(t)
	m.after = func(what string) {
		if what == "linked "+oldEtc {
			m.after = nil
			put(m, oldStockUnit(t))
			_ = m.start(oldUnit) // it fails, and systemd starts it again and again
		}
	}
	if err := m.Move(MoveOptions{}, func(string) {}); err == nil || !strings.Contains(err.Error(), "is not stopped and masked any more") ||
		!strings.Contains(err.Error(), "No broker runs now") {
		t.Errorf("in the same run: %v", err)
	}
	m.mustMove(MoveOptions{})
	m.runs(doctor.Unit)

	// After the move, also when the folder of the move is gone. No fix
	// takes the live folders away.
	for _, gone := range []bool{false, true} {
		m = newMovedHost(t)
		if gone {
			m.remove(moveDir)
		}
		put(m, oldStockUnit(t))
		_, err := m.move(MoveOptions{}, -1)
		r, cerr := m.MoveCheck(nil)
		if err == nil || cerr != nil || len(r.Refusals) != 1 {
			t.Fatalf("Move: %v; MoveCheck: %+v, %v", err, r, cerr)
		}
		s := m.MoveStep()
		checkStep(t, s)
		for _, text := range []string{err.Error(), r.Refusals[0].String(), s.Detail + s.Fix} {
			for _, want := range []string{"this machine was moved to sealtap, and " + oldUnitPath + " of nodkey is there again", "keep them",
				"systemctl disable --now nodkey.service", "systemctl mask nodkey.service", "systemctl start sealtap.service"} {
				if !strings.Contains(text, want) {
					t.Errorf("no %q in %q", want, text)
				}
			}
		}
	}
	// Someone starts it, also with a user nodkey: no old broker runs on the
	// links.
	m.role()
	m.write("/etc/passwd", m.read("/etc/passwd")+"nodkey:x:991:990::/var/lib/nodkey:/usr/sbin/nologin\n", 0o644)
	if err := m.start(oldUnit); err == nil {
		t.Error("the old unit starts")
	}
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

// TestMoveSandbox: systemd shows the new unit with less protection, such as
// from a drop-in in another folder. No broker starts.
func TestMoveSandbox(t *testing.T) {
	m := newMoveHost(t)
	m.show[doctor.Unit+" NoNewPrivileges"] = "no"
	_, err := m.move(MoveOptions{}, -1)
	if err == nil || !strings.Contains(err.Error(), "other values for these settings of sealtap.service than for nodkey.service: NoNewPrivileges") {
		t.Fatalf("Move: %v", err)
	}
	if m.exists(unitPath) {
		t.Error("the unit with less protection stays")
	}
	m.runs("")
	m.reboot()
	m.runs("")
	delete(m.show, doctor.Unit+" NoNewPrivileges")
	m.mustMove(MoveOptions{})
	m.runs(doctor.Unit)
}

// TestMoveNotReady: the new broker does not start well. The move goes on
// after a fix, or back.
func TestMoveNotReady(t *testing.T) {
	for _, back := range []bool{false, true} {
		m := newMoveHost(t)
		_, _ = m.move(MoveOptions{}, at(t, "mark move start"))
		m.notUp = true
		if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "sealtap.service did not get ready") ||
			!strings.Contains(err.Error(), "sealtap setup move --back to undo it") {
			t.Fatalf("Move: %v", err)
		}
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

// cut takes the last anchor out of the journal, as a power cut does when
// journald did not write it to the disk yet, and starts the broker again.
func (m *moveHost) cut() audit.Anchor {
	m.t.Helper()
	m.kill(oldUnit)
	m.mustStart(oldUnit)
	m.kill(oldUnit)
	m.order = m.order[:len(m.order)-1]
	m.mustStart(oldUnit)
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
	head := m.cut()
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

// TestMoveBackKeepsChanges: what a person changed in the new unit after the
// move goes back too, with the old names.
func TestMoveBackKeepsChanges(t *testing.T) {
	m := newMoveHost(t)
	m.mustMove(MoveOptions{})
	m.alone = false
	m.write(unitPath, strings.Replace(m.read(unitPath), "\n[Service]\n", "\n[Service]\nLoadCredentialEncrypted=new:/etc/sealtap/credentials/new.cred\n", 1), 0o644)
	m.write(unitPath+".d/new.conf", "[Service]\nReadOnlyPaths=/etc/sealtap/x\n", 0o640)
	m.remove(unitPath + ".d/local.conf")
	m.reload()
	before := slices.Index(newMovedHost(t).mustMove(MoveOptions{Back: true}), "removed "+unitPath)
	_, _ = m.move(MoveOptions{Back: true}, before) // also after a stop
	m.mustMove(MoveOptions{Back: true})
	m.runs(oldUnit)
	want := strings.Replace(oldStockUnit(t), "\n[Service]\n", "\n[Service]\nLoadCredentialEncrypted=new:/etc/nodkey/credentials/new.cred\n", 1)
	if got := m.read(oldUnitPath); got != want {
		t.Errorf("the old unit is\n%s", got)
	}
	if got := m.read(oldUnitPath + ".d/new.conf"); got != "[Service]\nReadOnlyPaths=/etc/nodkey/x\n" {
		t.Errorf("the new drop-in is %q", got)
	}
	if fi, err := os.Stat(m.Root + oldUnitPath + ".d/new.conf"); err != nil || fi.Mode() != 0o640 {
		t.Errorf("the mode of the new drop-in: %v, %v", fi, err)
	}
	if m.exists(oldUnitPath + ".d/local.conf") {
		t.Error("a removed drop-in came back")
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
			m.write(oldConfig, brokerConfig+"# /etc/sealtap/x\nknown_hosts = \"/etc/sealtap/known_hosts\"\n", 0o644)
		}, "names /etc/sealtap or /var/lib/sealtap, in line 3,"},
		{"a kept file that changed", func(m *moveHost) { m.write(keptDir+"/0-nodkey", "x", 0o600) }, "the copy " + keptDir + "/0-nodkey of " + oldBinary},
		{"a kept file that is gone", func(m *moveHost) { m.remove(keptDir + "/1-nodkey.service") }, "the copy " + keptDir + "/1-nodkey.service of "},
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

// TestMoveBackKeepsAnotherProgram: --back never replaces a program that is
// not the one of the move.
func TestMoveBackKeepsAnotherProgram(t *testing.T) {
	m := newMovedHost(t)
	m.remove(oldBinary)
	m.write(oldBinary, "nodkey 0.15.1\n", 0o755)
	if _, err := m.move(MoveOptions{Back: true}, -1); err == nil || !strings.Contains(err.Error(), "is another program") {
		t.Errorf("--back: %v", err)
	}
	m.runs(doctor.Unit)
	if m.read(oldBinary) != "nodkey 0.15.1\n" {
		t.Error("the program was replaced")
	}
}

// TestMoveChangedBefore: a file changed between the first look and the
// stop. The move stops; --back keeps the change.
func TestMoveChangedBefore(t *testing.T) {
	m := newMoveHost(t)
	_, _ = m.move(MoveOptions{}, at(t, "mark move stop"))
	changed := oldStockUnit(t) + "# changed\n"
	m.write(oldUnitPath, changed, 0o644)
	m.reload()
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "changed after the move began") {
		t.Fatalf("Move: %v", err)
	}
	m.mustMove(MoveOptions{Back: true})
	m.runs(oldUnit)
	if m.read(oldUnitPath) != changed {
		t.Error("--back replaced the changed unit")
	}
}

func TestMoveMarkFile(t *testing.T) {
	for _, data := range []string{"", "{", `{"format":2,"kind":"broker","phase":"move"}`, `{"format":1,"kind":"broker","phase":"move","more":1}`,
		`{"format":1,"kind":"other","phase":"move"}`, `{"format":1,"kind":"broker","phase":"other"}`} {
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
	m.write(moveMark, `{"format":1,"kind":"broker","phase":"move","step":"later"}`, 0o600)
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
	m.nft = "table inet nodkey { chain input { drop } }"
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
	for _, want := range []string{"the firewall table inet nodkey stays", "name nodkey, and the move does not change them: /etc/systemd/system/backup.service",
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
	if got := oldUnitText(systemd.BrokerUnit); got != oldStockUnit(t) {
		t.Errorf("the example unit does not become the unit of 0.15:\n%s", got)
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
		{"SupplementaryGroups=nodkey", ""},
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
			got := toSealtap.renameUnit(tt.old + end)
			if got != want+end {
				t.Errorf("%q becomes %q, want %q", tt.old+end, got, want+end)
			}
			if back := toNodkey.renameUnit(got); back != tt.old+end {
				t.Errorf("%q does not come back: %q", tt.old+end, back)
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
