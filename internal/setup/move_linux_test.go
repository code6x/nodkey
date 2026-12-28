package setup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"sealtap.dev/sealtap/contrib/systemd"
	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/doctor"
)

// stopped is what a test throws to stop the move at a change, as a kill
// does.
type stopped struct{}

// move runs the move, and stops it after the change number at (from 0; -1
// is never). It checks the rules of the move after each change, and
// returns the changes.
func (m *moveHost) move(opts MoveOptions, at int) (changes []string, err error) {
	m.t.Helper()
	m.said = nil
	m.after = func(what string) {
		changes = append(changes, what)
		m.rules(what)
		if len(changes)-1 == at {
			panic(stopped{})
		}
	}
	defer func() {
		m.after = nil
		if r := recover(); r != nil {
			if _, ok := r.(stopped); !ok {
				panic(r)
			}
		}
	}()
	err = m.Move(opts, func(s string) { m.said = append(m.said, s) })
	if refused := (MoveRefused)(nil); err != nil && !errors.As(err, &refused) && utf8.RuneCountInString(err.Error()) > 1800 {
		m.t.Errorf("the command cuts this error: %v", err)
	}
	return changes, err
}

func (m *moveHost) mustMove(opts MoveOptions) []string {
	m.t.Helper()
	changes, err := m.move(opts, -1)
	if err != nil {
		m.t.Fatalf("Move(%+v): %v", opts, err)
	}
	return changes
}

// rules are what must hold after each single change: no two brokers, no
// two units that systemd could start, and nothing that is open to others.
func (m *moveHost) rules(what string) {
	m.t.Helper()
	if len(m.brokers) > 1 {
		m.t.Fatalf("after %q, two brokers run", what)
	}
	if m.alone && m.isPlain(oldUnitPath) && m.exists(unitPath) {
		m.t.Fatalf("after %q, systemd can start both units", what)
	}
	for _, unit := range []string{oldUnitPath, unitPath} {
		if m.alone && m.isPlain(unit) && !m.isPlain(unit+".d/local.conf") {
			m.t.Fatalf("after %q, systemd can start %s without its drop-in", what, unit)
		}
	}
	if m.alone && m.enabled(oldUnit) && m.enabled(doctor.Unit) {
		m.t.Fatalf("after %q, both units are enabled", what)
	}
	for path, mode := range map[string]fs.FileMode{oldState: 0o700, stateDir: 0o700, moveDir: 0o700, keptDir: 0o700,
		oldEtc + "/credentials": 0o700, oldState + "/stores": 0o700,
		oldUnitPath + ".d/local.conf": 0o600, unitPath + ".d/local.conf": 0o600, moveMark: 0o600} {
		if fi, err := os.Lstat(m.Root + path); err == nil && fi.Mode()&fs.ModeSymlink == 0 && fi.Mode().Perm() != mode && (m.alone || path != moveDir) {
			m.t.Fatalf("after %q, %s has mode %04o, want %04o", what, path, fi.Mode().Perm(), mode)
		}
	}
	// The copies have the modes of the files, in a folder that only root can
	// open. No half written file is open to others.
	files, _ := filepath.Glob(m.Root + keptDir + "/*-local.conf")
	for _, f := range files {
		if fi, err := os.Lstat(f); err == nil && fi.Mode() != 0o600 {
			m.t.Fatalf("after %q, %s has mode %s", what, f, fi.Mode())
		}
	}
}

// audited checks the whole log with the journal of both units.
func (m *moveHost) audited() {
	m.t.Helper()
	lines, err := m.readJournal([]string{oldUnit, doctor.Unit})
	if err != nil {
		m.t.Fatal(err)
	}
	f, err := os.Open(m.Root + oldAuditLog)
	if err != nil {
		m.t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := audit.VerifyJournal(f, lines, nil, nil); err != nil {
		m.t.Fatalf("the audit log does not pass: %v", err)
	}
}

// runs checks that only the broker of unit runs, or none for "".
func (m *moveHost) runs(unit string) {
	m.t.Helper()
	if unit == "" && len(m.brokers) == 0 {
		return
	}
	if len(m.brokers) != 1 || m.brokers[unit] == nil {
		m.t.Fatalf("want only the broker of %q, got %v", unit, m.brokers)
	}
}

// current checks that the broker of unit started with the unit and the
// drop-ins that are there now.
func (m *moveHost) current(unit string) {
	m.t.Helper()
	if m.runs(unit); m.brokers[unit].text != m.load(unit).text {
		m.t.Fatalf("the broker of %s runs with the old settings\n%s", unit, m.brokers[unit].text)
	}
}

func TestMove(t *testing.T) {
	m := newMoveHost(t)
	before := m.tree()
	m.mustMove(MoveOptions{})
	m.runs(doctor.Unit)
	m.audited()

	for _, p := range [][2]string{{oldEtc, "sealtap"}, {oldState, "sealtap"}, {oldBinary, "sealtap"}, {oldUnitPath, "/dev/null"}} {
		if !m.isLink(p[0], p[1]) {
			t.Errorf("%s is not a link to %s", p[0], p[1])
		}
	}
	if got := m.read(unitPath); got != systemd.BrokerUnit {
		t.Errorf("the new unit is not the example unit:\n%s", got)
	}
	wantDropIn := "[Service]\nMemoryMax=1G\nEnvironment=HTTPS_PROXY=http://user:made-up@192.0.2.1:3128\n" +
		"ReadOnlyPaths=/etc/sealtap /srv/etc/nodkey\n"
	if got := m.read(unitPath + ".d/local.conf"); got != wantDropIn {
		t.Errorf("the new drop-in is\n%s", got)
	}
	if names, err := m.dirNames(oldUnitPath + ".d"); err != nil || len(names) != 1 || m.read(guardPath) != guardText || m.enabled(oldUnit) || !m.enabled(doctor.Unit) {
		t.Errorf("the old unit still has its link, or the drop-ins %q", names)
	}
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	if got := m.read("/etc/passwd"); !strings.Contains(got, "\nsealtap:x:"+uid+":"+gid+"::/var/lib/sealtap:/usr/sbin/nologin\nnodkeyx:x:4000:") {
		t.Errorf("/etc/passwd is\n%s", got)
	}
	if got := m.read("/etc/group"); !strings.Contains(got, "\nsealtap:x:"+gid+":\n") {
		t.Errorf("/etc/group is\n%s", got)
	}
	// The config, the credentials and the stores are the same files.
	after := m.tree()
	for old, now := range map[string]string{oldEtc: etcDir, oldState: stateDir} {
		for p, v := range before {
			if strings.HasPrefix(p, old+"/") && after[now+strings.TrimPrefix(p, old)] != v {
				t.Errorf("%s changed", p)
			}
		}
	}
	// No text and no mark file holds the value of a setting.
	if all := strings.Join(m.said, "\n") + m.read(moveMark); strings.Contains(all, "made-up") {
		t.Errorf("a value of the unit is in\n%s", all)
	}

	// A second run changes nothing.
	if c := m.mustMove(MoveOptions{}); len(c) != 0 {
		t.Errorf("the second run changed %q", c)
	}
	if !strings.Contains(strings.Join(m.said, "\n"), "nothing to do") {
		t.Errorf("the second run said %q", m.said)
	}
	// The setup of the broker goes on as on any other host.
	if s := m.MoveStep(); s != nil {
		t.Errorf("after the move: %+v", s)
	}

	// And back: everything is as before.
	m.mustMove(MoveOptions{Back: true})
	m.runs(oldUnit)
	m.audited()
	if d := diff(before, m.tree()); len(d) > 0 {
		t.Errorf("after --back: %q", d)
	}
	if _, err := m.move(MoveOptions{Back: true}, -1); err == nil || !strings.Contains(err.Error(), "no move to undo") {
		t.Errorf("a second --back: %v", err)
	}
	// The way can be gone again.
	m.mustMove(MoveOptions{})
	m.runs(doctor.Unit)
	m.audited()
}

// what happens between a stop and the next run.
var meanwhile = []struct {
	name string
	do   func(m *moveHost)
}{
	{"nothing", func(*moveHost) {}},
	{"a restart of the machine", (*moveHost).reboot},
	{"someone starts the old unit", func(m *moveHost) { m.reload(); _ = m.start(oldUnit); m.tick(); m.tick() }},
	{"someone starts the new unit", func(m *moveHost) { m.reload(); _ = m.start(doctor.Unit); m.tick(); m.tick() }},
	{"files that are half written", func(m *moveHost) {
		st, err := m.readMove()
		if err != nil || st.Phase == phaseMoved {
			return
		}
		dirs := []string{moveDir, keptDir, "/etc", "/var/lib", unitsDir, "/usr/local/bin", unitPath + ".d", oldUnitPath + ".d"}
		if st.Step == "keep" || st.Step == "stop" {
			dirs = dirs[:2] // the move writes nothing in the other folders then
		}
		for _, dir := range dirs {
			if m.isDir(dir) {
				m.write(dir+"/"+st.Temp, "half", 0o600)
			}
		}
	}},
}

// TestMoveStops stops the move after each single change, and then goes on,
// or goes back.
func TestMoveStops(t *testing.T) {
	ref := newMoveHost(t)
	before := ref.tree()
	changes := ref.mustMove(MoveOptions{})
	moved := ref.tree()
	if len(changes) < 25 {
		t.Fatalf("only %d changes: %q", len(changes), changes)
	}
	for i, what := range changes {
		for _, w := range meanwhile {
			t.Run(strconv.Itoa(i)+" "+what+"/"+w.name, func(t *testing.T) {
				t.Parallel()
				m := newMoveHost(t)
				_, _ = m.move(MoveOptions{}, i)
				w.do(m)
				m.rules("the stop")
				m.mustMove(MoveOptions{})
				m.runs(doctor.Unit)
				m.audited()
				if d := diff(moved, m.tree()); len(d) > 0 {
					t.Errorf("the second run: %q", d)
				}

				m = newMoveHost(t)
				_, _ = m.move(MoveOptions{}, i)
				w.do(m)
				m.rules("the stop")
				m.mustMove(MoveOptions{Back: true})
				m.runs(oldUnit)
				m.audited()
				if d := diff(before, m.tree()); len(d) > 0 {
					t.Errorf("--back: %q", d)
				}
			})
		}
	}
}

// TestMoveBackStops stops the way back after each single change. Then --back
// goes on, or the move goes to sealtap again.
func TestMoveBackStops(t *testing.T) {
	ref := newMoveHost(t)
	before := ref.tree()
	ref.mustMove(MoveOptions{})
	moved := ref.tree()
	changes := ref.mustMove(MoveOptions{Back: true})
	for i, what := range changes {
		for _, w := range meanwhile {
			t.Run(strconv.Itoa(i)+" "+what+"/"+w.name, func(t *testing.T) {
				t.Parallel()
				m := newMoveHost(t)
				m.mustMove(MoveOptions{})
				_, _ = m.move(MoveOptions{Back: true}, i)
				w.do(m)
				m.rules("the stop")
				if m.exists(moveDir) {
					m.mustMove(MoveOptions{Back: true})
				}
				m.runs(oldUnit)
				m.audited()
				if d := diff(before, m.tree()); len(d) > 0 {
					t.Errorf("--back: %q", d)
				}

				m = newMoveHost(t)
				m.mustMove(MoveOptions{})
				_, _ = m.move(MoveOptions{Back: true}, i)
				w.do(m)
				if st, err := m.readMove(); err == nil && st.Phase == phaseBack && st.Step == "keep" {
					m.refused(MoveOptions{}, "the way back to nodkey is done but for its last step")
					m.mustMove(MoveOptions{Back: true})
				}
				m.mustMove(MoveOptions{})
				m.runs(doctor.Unit)
				m.audited()
				if d := diff(moved, m.tree()); len(d) > 0 {
					t.Errorf("the move again: %q", d)
				}
			})
		}
	}
}

// TestMoveBrokerOff moves a broker that is disabled and does not run: it
// stays so, both ways.
func TestMoveBrokerOff(t *testing.T) {
	m := newMoveHost(t)
	m.kill(oldUnit)
	m.remove(multiUser + "/" + oldUnit)
	before := m.tree()
	m.mustMove(MoveOptions{})
	m.runs("")
	if m.enabled(doctor.Unit) {
		t.Error("the new unit is enabled")
	}
	m.mustMove(MoveOptions{Back: true})
	m.runs("")
	if n := strings.Count(strings.Join(m.said, "\n"), "did not run before the move"); n != 1 {
		t.Errorf("the way back said %d times that the broker was off: %q", n, m.said)
	}
	if d := diff(before, m.tree()); len(d) > 0 {
		t.Errorf("after --back: %q", d)
	}
}

func TestMoveCheck(t *testing.T) {
	m := newMoveHost(t)
	before := m.snapshot()
	r, err := m.MoveCheck(nil)
	if err != nil || len(r.Refusals) > 0 {
		t.Fatalf("MoveCheck: %+v, %v", r, err)
	}
	if after := m.snapshot(); after != before {
		t.Errorf("--check changed something:\n%s\nwant\n%s", after, before)
	}
	m.runs(oldUnit)
	for _, c := range m.calls {
		if f := strings.Fields(c); f[0] == "systemctl" && f[1] != "show" || strings.HasPrefix(c, "usermod --login") || strings.HasPrefix(c, "groupmod --new") {
			t.Errorf("--check ran %q", c)
		}
	}
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nodkey 0.15.0", "/etc/nodkey to /etc/sealtap", "every request is refused", "The move can start now", oldUnitPath + ".d/local.conf"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("--check does not say %q:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "made-up") {
		t.Errorf("--check shows a value of the unit:\n%s", b.String())
	}
	// In the middle, it says where the move stopped, and changes nothing.
	n := slices.Index(m.mustChanges(), "renamed "+oldEtc)
	m = newMoveHost(t)
	_, _ = m.move(MoveOptions{}, n)
	before = m.snapshot()
	r, err = m.MoveCheck(nil)
	if err != nil || !strings.Contains(r.State, "stopped at the step folders") || !strings.Contains(r.Next, "--back") {
		t.Errorf("MoveCheck in the middle: %+v, %v", r, err)
	}
	if m.snapshot() != before {
		t.Error("--check in the middle changed something")
	}
	m.mustMove(MoveOptions{})
	r, err = m.MoveCheck(nil)
	if err != nil || !strings.Contains(r.State, "already") || !strings.Contains(r.Next, "nothing to do") {
		t.Errorf("MoveCheck after the move: %+v, %v", r, err)
	}
}

// mustChanges returns the changes of a whole move, on another machine.
func (m *moveHost) mustChanges() []string {
	m.t.Helper()
	return newMoveHost(m.t).mustMove(MoveOptions{})
}

func TestMoveRefuses(t *testing.T) {
	restart := func(m *moveHost, version string) { // a broker of another version runs
		m.kill(oldUnit)
		m.write(oldBinary, "nodkey "+version+"\n", 0o755)
		m.mustStart(oldUnit)
	}
	unit := func(m *moveHost, from, to string) {
		text := m.read(oldUnitPath)
		if !strings.Contains(text, from) {
			m.t.Fatalf("the unit has no %q", from)
		}
		m.write(oldUnitPath, strings.Replace(text, from, to, 1), 0o644)
		m.reload()
	}
	pullgate := func(m *moveHost, state string, paused bool) {
		m.write("/etc/pullgate/broker.toml", "[commands]\napply = [\"/etc/pullgate-recipes/nodkey-broker/apply.sh\"]\n", 0o644)
		m.write("/var/lib/pullgate/broker/state.json", state, 0o600)
		if paused {
			m.write("/var/lib/pullgate/broker/paused", "", 0o600)
		}
	}
	tests := []struct {
		name  string
		setup func(m *moveHost)
		want  string // a part of a refusal
	}{
		{"0.14 is installed", func(m *moveHost) { restart(m, "0.14.2") }, "the broker is nodkey 0.14.2, and only 0.15.x can move"},
		{"0.15 is installed, and never started", func(m *moveHost) {
			restart(m, "0.14.2")
			m.write(oldBinary, "nodkey 0.15.0\n", 0o755)
		}, `the newest start in the audit log is of nodkey "0.14.2"`},
		{"no start in the log", func(m *moveHost) { m.write(oldAuditLog, "", 0o600) }, "no broker started with this audit log yet"},
		{"the old program is not there", func(m *moveHost) { m.remove(oldBinary) }, oldBinary + " is not there"},
		{"the old program is another one", func(m *moveHost) { m.write(oldBinary, "hello\n", 0o755) }, "does not say its version"},
		{"others can write the old program", func(m *moveHost) { m.write(oldBinary, "nodkey 0.15.0\n", 0o777) }, "mode 0777"},
		{"sealtap is not installed", func(m *moveHost) { m.remove(binaryPath) }, binaryPath + " is not there"},
		{"another sealtap is installed", func(m *moveHost) { m.write(binaryPath, "sealtap 0.17.0\n", 0o755) }, "is not the sealtap 0.16.0 that runs now"},
		{"a changed audit log", func(m *moveHost) {
			m.write(oldAuditLog, strings.Replace(m.read(oldAuditLog), "0.15.0", "0.15.1", 1), 0o600)
		}, "does not pass its check"},
		{"no anchors in the journal", func(m *moveHost) { m.order = nil }, "the audit log"},
		{"the start of the journal is gone", func(m *moveHost) {
			m.kill(oldUnit)
			m.mustStart(oldUnit)
			m.order = m.order[len(m.order)-2:]
			m.order = m.order[:1]
		}, "the audit log"},
		{"the journal cannot be read", func(m *moveHost) { m.fail["journal"] = true }, "cannot read the journal of nodkey.service"},
		{"an active pullgate instance", func(m *moveHost) { pullgate(m, "{}", false) }, "the pullgate instance broker is active"},
		{"a pullgate instance without a state", func(m *moveHost) {
			pullgate(m, "{}", false)
			m.remove("/var/lib/pullgate")
		}, "the pullgate instance broker is active"},
		{"an apply in progress", func(m *moveHost) { pullgate(m, `{"in_progress":{"sha":"x"}}`, true) }, "has an apply in progress"},
		{"a state of pullgate that is broken", func(m *moveHost) { pullgate(m, `{`, true) }, "cannot read /var/lib/pullgate/broker/state.json"},
		{"an apply that waits", func(m *moveHost) { m.write(oldEtc+"/pullgate-old/broker.toml", "x", 0o600) }, oldEtc + "/pullgate-old is there"},
		{"a credential that waits", func(m *moveHost) { m.write(oldEtc+"/credentials/pullgate-new/x.cred", "x", 0o600) }, "/credentials/pullgate-new is there"},
		{"the new config folder is there", func(m *moveHost) { m.write(etcDir+"/x", "x", 0o600) }, etcDir + " is there already"},
		{"the new state folder is there", func(m *moveHost) { m.write(stateDir+"/x", "x", 0o600) }, stateDir + " is there already"},
		{"the new unit is there", func(m *moveHost) { m.write(unitPath, "x", 0o600) }, unitPath + " is there already"},
		{"a drop-in of the new unit is there", func(m *moveHost) { m.write(unitPath+".d/x.conf", "x", 0o600) }, unitPath + ".d is there already"},
		{"the new user is there", func(m *moveHost) { m.write("/etc/passwd", m.read("/etc/passwd")+"sealtap:x:9:9::/:/bin/sh\n", 0o644) }, "there is a user or a group sealtap already"},
		{"the new group is there", func(m *moveHost) { m.write("/etc/group", m.read("/etc/group")+"sealtap:x:9:\n", 0o644) }, "there is a user or a group sealtap already"},
		{"the config folder is a link", func(m *moveHost) {
			m.rename(oldEtc, "/srv-etc")
			m.link("../srv-etc", oldEtc)
		}, oldEtc + " is not there, or it is not a folder"},
		{"the state folder is a link", func(m *moveHost) {
			m.rename(oldState, "/srv-state")
			m.link("../../srv-state", oldState)
		}, oldState + " is not there, or it is not a folder"},
		{"the state folder is open", func(m *moveHost) { m.chmod(oldState, 0o750) }, "mode 0750, which lets others in"},
		{"others can write the config folder", func(m *moveHost) { m.chmod(oldEtc, 0o775) }, "mode 0775, which lets others in"},
		{"others can write /var/lib", func(m *moveHost) { m.chmod("/var/lib", 0o777) }, "/var/lib is a link, or not a folder that only root can change"},
		{"a mount in the state folder", func(m *moveHost) { m.mounts += "21 20 0:2 / /var/lib/nodkey/stores rw - tmpfs tmpfs rw\n" }, "there is a mount at /var/lib/nodkey/stores"},
		{"the state folder is a mount", func(m *moveHost) { m.mounts += "21 20 0:2 / /var/lib/nodkey rw - ext4 /dev/sdb rw\n" }, "there is a mount at /var/lib/nodkey"},
		{"the mounts cannot be read", func(m *moveHost) { m.Doctor.ReadFile = func(string) ([]byte, error) { return nil, fs.ErrNotExist } }, "cannot read the mounts"},
		{"the unit is not there", func(m *moveHost) { m.remove(oldUnitPath); m.reload() }, "is not the unit that systemd has loaded"},
		{"the unit comes from another folder", func(m *moveHost) { m.show[oldUnit+" FragmentPath"] = "/usr/lib/systemd/system/nodkey.service" }, "is not the unit that systemd has loaded"},
		{"systemd did not read the unit", func(m *moveHost) { m.write(oldUnitPath, m.read(oldUnitPath)+"# x\n", 0o644) }, "did not read the newest text"},
		{"a drop-in elsewhere", func(m *moveHost) {
			m.show[oldUnit+" DropInPaths"] = "/etc/systemd/system.control/nodkey.service.d/50-MemoryMax.conf"
		}, "system.control/nodkey.service.d/50-MemoryMax.conf is not in"},
		{"a drop-in that is a link", func(m *moveHost) { m.link("/dev/null", oldUnitPath+".d/x.conf") }, "x.conf is not a plain file"},
		{"others can write a drop-in", func(m *moveHost) { m.chmod(oldUnitPath+".d/local.conf", 0o666) }, "local.conf has mode 0666"},
		{"another user", func(m *moveHost) { unit(m, "User=nodkey", "User=other") }, "does not run as the user and the group nodkey"},
		{"another program", func(m *moveHost) { unit(m, "ExecStart=/usr/local/bin/nodkey broker", "ExecStart=/opt/nodkey broker") }, "does not run exactly"},
		{"another config", func(m *moveHost) {
			unit(m, "ExecStart=/usr/local/bin/nodkey broker", "ExecStart=/usr/local/bin/nodkey broker --config /etc/other.toml")
		}, "does not run exactly"},
		{"a static unit", func(m *moveHost) { m.show[oldUnit+" UnitFileState"] = "static" }, `is "static", neither enabled nor disabled`},
		{"a broker that starts again and again", func(m *moveHost) { m.show[oldUnit+" ActiveState"] = "activating" }, `is "activating": it starts or stops now`},
		{"a config that does not load", func(m *moveHost) { m.write(oldConfig, "x", 0o644) }, "the config does not load, so no broker would start with it"},
		{"a config with the folder of the credentials", func(m *moveHost) {
			m.write(oldConfig, "# /run/credentials/nodkey.service/x\n"+
				strings.Replace(brokerConfig(), "${CREDENTIALS_DIRECTORY}/broker", "/run/credentials/nodkey.service/broker", 1), 0o644)
		}, "names the folder of the credentials of nodkey.service in line 3,"},
		{"the user is in a directory", func(m *moveHost) { m.write("/etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o644) }, "is not in /etc/passwd and /etc/group"},
		{"the user is root", func(m *moveHost) {
			m.write("/etc/passwd", "nodkey:x:0:0::/root:/bin/sh\n", 0o644)
			m.write("/etc/group", "nodkey:x:0:\n", 0o644)
		}, "the user nodkey is root"},
		{"a process of the user", func(m *moveHost) {
			m.procs = []Process{{PID: 77, UID: m.RootUID, Exe: "/bin/sh", Cgroup: "0::/user.slice"}}
		}, "the process 77 runs as the user of the broker, but not in its unit"},
		{"no systemd", func(m *moveHost) { m.remove("/run/systemd") }, "systemd does not run"},
		{"an account tool runs", func(m *moveHost) { m.write("/etc/gshadow.lock", "1", 0o600) }, "/etc/gshadow.lock is there"},
		{"the state folder of another user", func(m *moveHost) {
			m.write("/etc/passwd", strings.Replace(m.read("/etc/passwd"), "nodkey:x:"+strconv.Itoa(os.Getuid()), "nodkey:x:991", 1), 0o644)
		}, oldState + " does not belong to the user ID 991"},
		{"the config folder on another file system", func(m *moveHost) {
			m.device = func(path string, _ fs.FileInfo) uint64 { return uint64(len(path) / len(oldEtc)) }
		}, oldEtc + " is on another file system than /etc"},
		{"the state folder on another file system", func(m *moveHost) {
			m.device = func(path string, _ fs.FileInfo) uint64 { return uint64(len(path) / len(oldState)) }
		}, oldState + " is on another file system than /var/lib"},
		{"units that it wants", func(m *moveHost) {
			m.write(unitsDir+"/"+oldUnit+".wants/x", "", 0o644)
		}, unitsDir + "/nodkey.service.wants is there: nodkey.service starts the units in it"},
		{"units that it requires", func(m *moveHost) {
			m.write("/usr/lib/systemd/system/"+oldUnit+".requires/x", "", 0o644)
		}, "/usr/lib/systemd/system/nodkey.service.requires is there"},
		{"units that it upholds", func(m *moveHost) {
			m.write("/run/systemd/system/"+oldUnit+".upholds/x", "", 0o644)
		}, "/run/systemd/system/nodkey.service.upholds is there"},
		{"another unit wants it", func(m *moveHost) {
			m.write(unitsDir+"/backup.target.wants/x", "", 0o644)
			m.link("../"+oldUnit, unitsDir+"/backup.target.wants/"+oldUnit)
		}, unitsDir + "/backup.target.wants/nodkey.service is there, and " + oldUnitPath + " does not name backup.target under [Install]"},
		{"another unit requires it", func(m *moveHost) {
			m.write(unitsDir+"/multi-user.target.requires/x", "", 0o644)
			m.link("../"+oldUnit, unitsDir+"/multi-user.target.requires/"+oldUnit)
		}, unitsDir + "/multi-user.target.requires/nodkey.service is there"},
		{"another name of the unit", func(m *moveHost) {
			m.link(oldUnit, unitsDir+"/broker.service")
		}, unitsDir + "/broker.service is a link to nodkey.service, and " + oldUnitPath + " does not name it as Alias="},
		{"the new unit in /run", func(m *moveHost) { m.write("/run/systemd/system/"+doctor.Unit, "x", 0o644) }, "/run/systemd/system/sealtap.service is there already"},
		{"a drop-in of the new unit in /usr/lib", func(m *moveHost) {
			m.write("/usr/lib/systemd/system/"+doctor.Unit+".d/x.conf", "x", 0o644)
		}, "/usr/lib/systemd/system/sealtap.service.d is there already"},
		{"units that the new unit wants", func(m *moveHost) { m.write(unitsDir+"/"+doctor.Unit+".wants/x", "x", 0o644) }, "sealtap.service.wants is there already"},
		{"a state folder in two lines", func(m *moveHost) {
			unit(m, "StateDirectory=nodkey nodkey/stores", "StateDirectory=nodkey \\\n  nodkey/stores")
		}, "has the name nodkey in StateDirectory in a form that the move cannot change"},
		{"a user in quotes", func(m *moveHost) {
			m.write(oldUnitPath+".d/user.conf", "[Service]\nGroup=\"nodkey\"\n", 0o600)
			m.reload()
			m.show[oldUnit+" Group"] = oldName
		}, "user.conf has the name nodkey in Group in a form"},
		{"a config with the home directory", func(m *moveHost) {
			m.write(oldConfig, "# \"~/x\"\n"+strings.Replace(brokerConfig(), "/var/lib/nodkey/audit", `\u007e/audit`, 1), 0o644)
		}, "the config names a file with ~/, in audit_log: this is the home directory of the broker's user, which the move changes; fix: as root, write the whole path into these settings of /etc/nodkey/broker.toml: ~ is /var/lib/nodkey on this machine"},
		{"no usermod", func(m *moveHost) { m.fail["usermod --help"] = true }, "the program usermod is not there"},
		{"a file at the place of the mark", func(m *moveHost) { m.write(moveDir, "x", 0o600) }, moveDir + " is there, and is not a folder of root"},
		{"both units of the ssh-agent", func(m *moveHost) {
			m.write(userUnitDir+"/"+oldUserUnit, "x", 0o644)
			m.write(userUnitDir+"/"+newUserUnit, "x", 0o644)
		}, newUserUnit + " is there already"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := newMoveHost(t)
			tt.setup(m)
			running := len(m.brokers)
			before := m.snapshot()
			r, err := m.MoveCheck(nil)
			if err != nil {
				t.Fatal(err)
			}
			text := MoveRefused(r.Refusals).Error()
			if !strings.Contains(text, tt.want) {
				t.Errorf("--check: %q, want %q", text, tt.want)
			}
			if m.snapshot() != before {
				t.Error("--check changed something")
			}
			tree := m.tree()
			_, err = m.move(MoveOptions{}, -1)
			if refused, ok := err.(MoveRefused); !ok || !strings.Contains(refused.Error(), tt.want) { //nolint:errorlint // Move returns it as it is.
				t.Errorf("the move: %v, want %q", err, tt.want)
			}
			if d := diff(tree, m.tree()); len(d) > 0 || len(m.brokers) != running {
				t.Errorf("the refused move changed %q", d)
			}
			for _, x := range r.Refusals {
				checkFix(t, x)
			}
		})
	}
}

func (m *moveHost) rename(from, to string) {
	m.t.Helper()
	if err := os.Rename(m.Root+from, m.Root+to); err != nil {
		m.t.Fatal(err)
	}
}

func (m *moveHost) chmod(path string, mode fs.FileMode) {
	m.t.Helper()
	if err := os.Chmod(m.Root+path, mode); err != nil {
		m.t.Fatal(err)
	}
}
