package setup

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/doctor"
)

// The four rules of the move (DESIGN.md section 15): R1 a stop, R2 a machine
// that someone changed, R3 a repair while no broker runs, R4 the look right
// before a start. moveagain_linux_test.go and move_linux_test.go have the
// kills, the power cuts and the old Ansible role.

// TestMoveProgramFails (R1): each call of a program fails once, and each sync
// of the disks, on both ways. The same command finishes then, and the other
// one goes the other way.
func TestMoveProgramFails(t *testing.T) {
	ref := newMoveHost(t)
	before := ref.tree()
	ref.calls = nil
	ref.mustMove(MoveOptions{})
	moved := ref.tree()
	forth, forthSyncs := len(ref.calls), len(ref.synced)
	ref.mustMove(MoveOptions{Back: true})
	back, backSyncs := len(ref.calls)-forth, len(ref.synced)-forthSyncs
	type failure struct {
		name string
		set  func(m *moveHost)
	}
	failures := func(calls, syncs int) []failure {
		var out []failure
		for i := range calls {
			out = append(out, failure{"call " + strconv.Itoa(i+1), func(m *moveHost) { m.failCall = i + 1 }})
		}
		for i := range syncs {
			out = append(out, failure{"sync " + strconv.Itoa(i+1), func(m *moveHost) { m.badSync = i + 1 }})
		}
		// The disk is full after some of the files.
		for _, f := range []string{"usermod /etc/passwd", "usermod /etc/shadow", "usermod /etc/group", "usermod /etc/gshadow", "groupmod /etc/group", "groupmod /etc/gshadow"} {
			out = append(out, failure{f, func(m *moveHost) { m.fail[f] = true }})
		}
		return out
	}
	for _, undo := range []bool{false, true} {
		calls, syncs := forth, forthSyncs
		if undo {
			calls, syncs = back, backSyncs
		}
		for _, f := range failures(calls, syncs) {
			for _, next := range []bool{false, true} {
				t.Run(fmt.Sprintf("back %t/%s/then back %t", undo, f.name, next), func(t *testing.T) {
					t.Parallel()
					m := newMoveHost(t)
					if undo {
						m.mustMove(MoveOptions{})
					}
					f.set(m)
					tree := m.tree()
					_, err := m.move(MoveOptions{Back: undo}, -1)
					var refused MoveRefused
					if errors.As(err, &refused) {
						if d := diff(tree, m.tree()); len(d) > 0 || len(m.brokers) != 1 {
							t.Errorf("the refused move changed %q", d)
						}
					}
					if err == nil && !strings.HasPrefix(f.name, "call ") {
						t.Error("the disk did not take a change, and the move went on")
					}
					if err != nil && strings.Contains(err.Error(), "No broker runs now") != (len(m.brokers) == 0) && !strings.Contains(err.Error(), "systemctl show") {
						t.Errorf("%d brokers run, and the error is %v", len(m.brokers), err)
					}
					m.failCall, m.badSync, m.fail = 0, 0, map[string]bool{}
					if st, rerr := m.readMove(); rerr == nil && !next && st.Phase == phaseBack && st.Step == "keep" {
						m.mustMove(MoveOptions{Back: true})
					}
					want, unit := moved, doctor.Unit
					if next {
						want, unit = before, oldUnit
					}
					if !next || m.exists(moveDir) {
						m.mustMove(MoveOptions{Back: next})
					}
					m.current(unit)
					m.audited()
					if d := diff(want, m.tree()); len(d) > 0 {
						t.Errorf("at the end: %q", d)
					}
				})
			}
		}
	}
}

// failStart is a stop for stopTwice: the broker that the run starts is not the
// one that it wants, so the run stops and disables it.
const failStart = -2

// stopTwice stops a run at the change number at, or lets its start fail.
func (m *moveHost) stopTwice(opts MoveOptions, at int) {
	m.t.Helper()
	if at == failStart {
		m.statusConfig, at = "another config", -1
		defer func() { m.statusConfig = "" }()
	}
	_, _ = m.move(opts, at)
	m.rules("the stop")
}

// state is what the next run finds: the files, the mark, the broker that runs,
// and the units that systemd has loaded.
func (m *moveHost) state() string {
	return fmt.Sprint(m.tree(), slices.Sorted(maps.Keys(m.brokers)), m.loaded)
}

// TestMoveTwoStops (R1): each run can stop, also the one that goes on after a
// stop, and also when it goes the other way than the one before it. After
// each two stops, the same command finishes, and the other one undoes it. A
// stop is a kill after any change, or a start that fails. Many of them leave
// the same state, which counts once.
func TestMoveTwoStops(t *testing.T) {
	ref := newMoveHost(t)
	before := ref.tree()
	forth := ref.mustMove(MoveOptions{})
	moved := ref.tree()
	back := ref.mustMove(MoveOptions{Back: true})
	name := func(back bool, changes []string, at int) string {
		if at == failStart {
			return fmt.Sprintf("back %t, no start", back)
		}
		return fmt.Sprintf("back %t, %d %s", back, at, changes[at])
	}
	var done sync.Map
	for first, changes := range map[bool][]string{false: forth, true: back} {
		for i := failStart; i < len(changes); i++ {
			if i == -1 {
				continue // no stop
			}
			for _, second := range []bool{false, true} {
				t.Run(name(first, changes, i)+"/then back "+strconv.FormatBool(second), func(t *testing.T) {
					t.Parallel()
					stopped := func(t *testing.T) *moveHost {
						m := newMoveHost(t)
						if first {
							m.mustMove(MoveOptions{})
						}
						m.stopTwice(MoveOptions{Back: first}, i)
						return m
					}
					lastStep := func(m *moveHost) bool {
						st, err := m.readMove()
						return err == nil && st.Phase == phaseBack && st.Step == "keep"
					}
					m := stopped(t)
					if !m.exists(moveDir) || !second && lastStep(m) {
						return // it is at nodkey, or only --back goes on
					}
					next := []int{failStart}
					n, changed := 0, m.changed
					m.changed = func(what string) {
						if _, old := done.LoadOrStore(m.state(), true); !old {
							next = append(next, n)
						}
						n++
						changed(what)
					}
					again := m.mustMove(MoveOptions{Back: second})
					for _, j := range next {
						for _, last := range []bool{false, true} {
							t.Run(name(second, again, j)+"/then back "+strconv.FormatBool(last), func(t *testing.T) {
								m := stopped(t)
								m.stopTwice(MoveOptions{Back: second}, j)
								if !last && lastStep(m) {
									m.refused(MoveOptions{}, "the way back to nodkey is done but for its last step")
									m.mustMove(MoveOptions{Back: true})
								}
								want, unit := moved, doctor.Unit
								if last {
									want, unit = before, oldUnit
								}
								if !last || m.exists(moveDir) {
									m.mustMove(MoveOptions{Back: last})
								}
								m.current(unit)
								m.audited()
								if d := diff(want, m.tree()); len(d) > 0 {
									t.Errorf("at the end: %q", d)
								}
							})
						}
					}
				})
			}
		}
	}
}

// TestMoveSync: an error of the system call counts.
func TestMoveSync(t *testing.T) {
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := &mover{h: new(Host), disks: []*os.File{f}}
	if err := m.sync(); err != nil {
		t.Errorf("a good disk: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if m.sync() == nil {
		t.Error("a file that is closed passed")
	}
}

// TestMoveAccountFiles (R1): each of the four files of the accounts can have
// the old or the new name, as after a power cut. Both ways go on.
func TestMoveAccountFiles(t *testing.T) {
	ref := newMovedHost(t)
	files := []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"}
	var now []string
	for _, f := range files {
		now = append(now, ref.read(f))
	}
	for bits := range 1 << len(files) {
		for _, back := range []bool{false, true} {
			t.Run(fmt.Sprintf("%04b/%t", bits, back), func(t *testing.T) {
				t.Parallel()
				m := newMoveHost(t)
				m.stopAt(MoveOptions{}, "mark move user")
				for i, f := range files {
					if bits&(1<<i) != 0 {
						m.write(f, now[i], ref.mode(f))
					}
				}
				// A lock with the ID of a process that runs now, and an empty one.
				m.write("/etc/passwd.lock", "1", 0o600)
				m.write("/etc/group.lock", "", 0o600)
				m.mustMove(MoveOptions{Back: back})
				if back {
					m.runs(oldUnit)
				} else if m.runs(doctor.Unit); true {
					for i, f := range files {
						if m.read(f) != now[i] {
							t.Errorf("%s is\n%s", f, m.read(f))
						}
					}
				}
			})
		}
	}
}

func (m *moveHost) mode(path string) fs.FileMode {
	m.t.Helper()
	fi, err := os.Lstat(m.Root + path)
	if err != nil {
		m.t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// TestMoveAccountsBusy: another program has the lock of the accounts. The
// move does not take its lock files away.
func TestMoveAccountsBusy(t *testing.T) {
	m := newMoveHost(t)
	m.stopAt(MoveOptions{}, "mark move user")
	m.write("/etc/passwd.lock", "1", 0o600)
	// The lock of lckpwdf(3) is one of a process. F_OFD_SETLK gives one that
	// stands in its way in the same process too.
	f, err := os.OpenFile(m.Root+"/etc/.pwd.lock", os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	const setLock = 37 // F_OFD_SETLK
	if err := syscall.FcntlFlock(f.Fd(), setLock, &syscall.Flock_t{Type: syscall.F_WRLCK}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "another program changes the accounts now") {
		t.Errorf("Move: %v", err)
	}
	if !m.exists("/etc/passwd.lock") {
		t.Error("the lock of the other program is gone")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	m.mustMove(MoveOptions{})
}

// stopAt runs the move, and stops it after the first change that is what.
func (m *moveHost) stopAt(opts MoveOptions, what string) {
	m.t.Helper()
	done := false
	m.after = func(now string) {
		if m.rules(now); now == what {
			done = true
			panic(stopped{})
		}
	}
	defer func() {
		m.after = nil
		if r := recover(); r != nil && r != any(stopped{}) {
			panic(r)
		}
		if !done {
			m.t.Fatalf("Move(%+v) did not do %q", opts, what)
		}
	}()
	_ = m.Move(opts, func(string) {})
}

// changedWays are the ways in which a person can change what is at a path.
func (m *moveHost) changedWays(c content) map[string]func(path string) {
	aside := func(path string) string {
		if err := os.MkdirAll(m.Root+"/srv/aside", 0o700); err != nil {
			m.t.Fatal(err)
		}
		m.rename(path, "/srv/aside/x")
		return m.Root + "/srv/aside/x"
	}
	ways := map[string]func(path string){}
	if c.Kind == isNothing {
		ways["a new file"] = func(path string) { m.write(path, "# mine\n", 0o600) }
		ways["a new link"] = func(path string) { m.link("/srv/nowhere", path) }
		return ways
	}
	ways["removed"] = func(path string) { _ = aside(path) }
	ways["a link in its place"] = func(path string) { m.link(aside(path), path) }
	if c.Kind == isFile {
		ways["other content"] = func(path string) {
			mode := m.mode(path)
			m.write(path, m.read(path)+"# mine\n", mode)
		}
		ways["a folder in its place"] = func(path string) {
			_ = aside(path)
			m.write(path+"/x", "x", 0o600)
		}
	}
	if c.Kind == isLink {
		ways["a file in its place"] = func(path string) { m.remove(path); m.write(path, "# mine\n", 0o644) }
	} else {
		ways["another mode"] = func(path string) { m.chmod(path, c.Mode&^0o077|0o100) }
		// Only root can give a file away, but each user to a group of its own.
		groups, _ := os.Getgroups()
		if i := slices.IndexFunc(groups, func(g int) bool { return uint32(g) != c.GID }); i >= 0 { //nolint:gosec // G115: a group ID fits.
			ways["another group"] = func(path string) {
				if err := os.Chown(m.Root+path, -1, groups[i]); err != nil {
					m.t.Fatal(err)
				}
			}
		}
	}
	return ways
}

// repair does what a refusal says, as a person would.
func (m *moveHost) repair(x Refusal) {
	m.t.Helper()
	path, _, _ := strings.Cut(x.What, " ")
	if strings.Contains(x.Fix, maskAgain) {
		m.follow(x.Fix)
		return
	}
	if strings.Contains(x.Fix, "copy it to another place") || strings.Contains(x.Fix, " away") {
		m.remove(path)
	}
	text := x.Fix
	if _, commands, ok := strings.Cut(strings.Replace(text, "As root: ", "as root: ", 1), "as root: "); ok {
		text = commands
	}
	for command := range strings.SplitSeq(text, "; ") {
		w := strings.Fields(command)
		mode := func(i int) fs.FileMode {
			n, err := strconv.ParseUint(w[i], 8, 32)
			if err != nil {
				m.t.Fatal(err)
			}
			return fs.FileMode(n)
		}
		switch {
		case strings.HasPrefix(command, "cp -p --remove-destination "):
			m.remove(w[4])
			m.write(w[4], m.read(w[3]), m.mode(w[3])) // the copy has the right group, which is that of the test
		case strings.HasPrefix(command, "ln -sfnT "):
			m.remove(w[3])
			m.link(w[2], w[3])
		case strings.HasPrefix(command, "mv -T "):
			m.rename(w[2], w[3])
		case strings.HasPrefix(command, "rm "):
			if !m.isLink(w[1], userName) {
				m.t.Fatalf("%q removes something else than a link", command)
			}
			m.remove(w[1])
		case strings.HasPrefix(command, "ln -s "), strings.HasPrefix(command, "then: ln -s "):
			m.link(w[len(w)-2], w[len(w)-1])
		case strings.HasPrefix(command, "mkdir -m "):
			if err := os.MkdirAll(m.Root+w[3], 0o700); err != nil {
				m.t.Fatal(err)
			}
			m.chmod(w[3], mode(2))
		case strings.HasPrefix(command, "mkdir -p "):
			if err := os.MkdirAll(m.Root+w[2], 0o700); err != nil {
				m.t.Fatal(err)
			}
		case strings.HasPrefix(command, "chown root:"):
			gid, err := strconv.Atoi(strings.TrimPrefix(w[1], "root:"))
			if err != nil || os.Chown(m.Root+w[2], -1, gid) != nil {
				m.t.Fatalf("%q does not work", command)
			}
		case strings.HasPrefix(command, "chmod "):
			m.chmod(w[2], mode(1))
		}
	}
	m.reload()
}

// TestMoveChangedByAPerson (R2): a person changes one thing, in each way. The
// move that goes on, and the way back, refuse while the broker runs, name the
// thing, and change nothing. What the refusal says opens the way.
func TestMoveChangedByAPerson(t *testing.T) {
	for _, kind := range []string{"broker", "broker/back", "client", "client/back"} {
		broker, back := strings.HasPrefix(kind, "broker"), strings.HasSuffix(kind, "back")
		running := map[string]string{"broker": oldUnit, "broker/back": doctor.Unit}[kind]
		host := func(t *testing.T) *moveHost {
			t.Helper()
			m, when := (*moveHost)(nil), "mark move stop" // the broker still runs
			if broker {
				m = newMoveHost(t)
			} else {
				m, when = newClient(t), "mark move program"
			}
			m.userUnit()
			if back {
				m.mustMove(MoveOptions{})
			} else {
				m.stopAt(MoveOptions{}, when)
			}
			m.alone = false
			return m
		}
		ref := host(t)
		st, err := ref.readMove()
		if err != nil {
			t.Fatal(err)
		}
		// On a client, the step that changes the files is the present one: each
		// file can be as before it or as after it. So the text says how to
		// make the one or the other, and a file that the move removes can be
		// gone already.
		present := kind == "client"
		things, gone := map[string]content{}, map[string]bool{}
		for _, c := range st.Changes {
			gone[c.Path] = present && c.After.Kind == isNothing
			if things[c.Path] = c.Before; back {
				things[c.Path] = c.After
			}
		}
		if broker {
			things[oldUnitPath+".d/more.conf"] = content{}
		}
		if broker && back {
			things[unitPath+".d/more.conf"] = content{}
			things[oldEtc] = content{Kind: isLink}
			things[oldState] = content{Kind: isLink}
		}
		maps.DeleteFunc(things, func(path string, _ content) bool { return !ref.isDir(filepath.Dir(path)) })
		ref.mustMove(MoveOptions{Back: back})
		end := ref.tree()
		for path, c := range things {
			for name := range ref.changedWays(c) {
				if gone[path] && name == "removed" {
					continue
				}
				t.Run(kind+path+"/"+name, func(t *testing.T) {
					t.Parallel()
					m := host(t)
					want := m.tree()
					m.changedWays(c)[name](path)
					m.refused(MoveOptions{Back: back}, path)
					m.runs(running)

					// The person does what it says, one refusal after the other.
					for range 4 {
						_, refused := (&mover{h: m.Host, st: st}).look(back)
						if len(refused) == 0 {
							break
						}
						m.repair(refused[0])
					}
					m.remove("/srv") // what the person kept
					if d := diff(want, m.tree()); len(d) > 0 && !present {
						t.Errorf("after the repair: %q", d)
					}
					m.mustMove(MoveOptions{Back: back})
					if d := diff(end, m.tree()); len(d) > 0 {
						t.Errorf("at the end: %q", d)
					}
				})
			}
		}
	}
}

// TestMoveChangedInBetween (R2): a person writes a file after the look at the
// start of the run, and before the move comes to it. The move stops, and the
// file stays.
func TestMoveChangedInBetween(t *testing.T) {
	ref := newMoveHost(t)
	ref.userUnit()
	ref.stopAt(MoveOptions{}, "mark move stop")
	st, err := ref.readMove()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range st.Changes {
		for _, back := range []bool{false, true} {
			from, to, way := c.Before, c.After, "move"
			if back {
				from, to, way = to, from, "back"
			}
			if from == to || from.Kind == isFolder || to.Kind == isFolder {
				continue // rmdir and rename(2) take no folder with a file in it
			}
			t.Run(way+c.Path, func(t *testing.T) {
				t.Parallel()
				m := newMoveHost(t)
				m.userUnit()
				if back {
					m.mustMove(MoveOptions{})
				}
				m.alone = false
				err := m.during(MoveOptions{Back: back}, "mark "+way+" "+c.Step, func() {
					m.remove(c.Path)
					m.write(c.Path, "# mine\n", 0o600)
				})
				if err == nil || !strings.Contains(err.Error(), c.Path+" is new, or it changed") {
					t.Errorf("Move: %v", err)
				}
				if !m.isPlain(c.Path) || m.read(c.Path) != "# mine\n" {
					t.Error("the file of the person is gone")
				}
			})
		}
	}
}

// TestMoveOtherChanges (R2): what a person can change besides the files that
// the move writes.
func TestMoveOtherChanges(t *testing.T) {
	config := func(from, to string) func(m *moveHost) {
		return func(m *moveHost) { m.write(oldConfig, strings.Replace(m.read(oldConfig), from, to, 1), 0o644) }
	}
	tests := map[string]struct {
		set  func(m *moveHost)
		want string
		back bool // only for the way back
	}{
		"another audit log":                 {config("nodkey/audit.jsonl", "nodkey/audit2.jsonl"), `the config names another audit log than before the move: "/var/lib/nodkey/audit2.jsonl"`, false},
		"a config that does not load":       {config("listen =", "listen2 ="), "the config does not load", false},
		"a config that is not there":        {func(m *moveHost) { m.remove(oldEtc + "/broker.toml") }, "cannot read the config", false},
		"no known_hosts":                    {func(m *moveHost) { m.remove(oldEtc + "/known_hosts") }, "known_hosts", false},
		"a store that is not there":         {func(m *moveHost) { m.remove("/usr/local/bin/bws") }, "a file of the config does not pass the checks", false},
		"no audit log":                      {func(m *moveHost) { m.rename(oldAuditLog, "/var/lib/audit-away") }, "cannot read the audit log", true},
		"an audit log that nobody can read": {func(m *moveHost) { m.remove(oldAuditLog); m.write(oldAuditLog+"/x", "", 0o600) }, "cannot read the audit log", true},
		"a mount on the state folder":       {func(m *moveHost) { m.mounts += "21 20 0:2 / /var/lib/sealtap rw - ext4 /dev/sdb rw\n" }, "there is a mount at /var/lib/sealtap", true},
		"a mount in the config folder":      {func(m *moveHost) { m.mounts += "21 20 0:2 / /etc/sealtap/credentials rw - ext4 /dev/sdb rw\n" }, "there is a mount at /etc/sealtap/credentials", true},
		"an open state folder":              {func(m *moveHost) { m.chmod(stateDir, 0o755) }, stateDir + " has mode 0755", true},
		"another unit wants it": {func(m *moveHost) {
			m.write(unitsDir+"/backup.target.wants/x", "", 0o644)
			m.link("../"+doctor.Unit, unitsDir+"/backup.target.wants/"+doctor.Unit)
		}, unitsDir + "/backup.target.wants/sealtap.service is there, and " + unitPath + " does not name backup.target under [Install]: nodkey.service would not get this link", true},
		"units that it wants": {func(m *moveHost) { m.write(unitsDir+"/"+doctor.Unit+".wants/x", "", 0o644) }, "sealtap.service.wants is there: sealtap.service starts the units in it", true},
		"a drop-in in /run":   {func(m *moveHost) { m.write("/run/systemd/system/"+oldUnit+".d/x.conf", "", 0o644) }, "/run/systemd/system/nodkey.service.d is there already: it would change nodkey.service", true},
		"a drop-in for all services": {func(m *moveHost) {
			m.write("/etc/systemd/system/service.d/x.conf", "[Service]\nTimeoutStopSec=5\n", 0o644)
			m.reload()
		}, "systemd reads other drop-ins for", false},
		"another home directory": {func(m *moveHost) { _ = m.edit("/etc/passwd", 5, "/srv") }, "do not have the user and the group of the broker as the move left them", true},
		"an entry of the old name": {func(m *moveHost) { m.write("/etc/gshadow", m.read("/etc/gshadow")+"nodkey:!::\n", 0o600) },
			"do not have the user and the group of the broker as the move left them", true},
	}
	for name, tt := range tests {
		for _, back := range []bool{false, true} {
			if tt.back && !back {
				continue
			}
			t.Run(fmt.Sprintf("%s/%t", name, back), func(t *testing.T) {
				t.Parallel()
				m := newMoveHost(t)
				unit := oldUnit
				if back {
					m.mustMove(MoveOptions{})
					unit = doctor.Unit
				} else {
					m.stopAt(MoveOptions{}, "mark move stop")
				}
				m.alone = false
				tt.set(m)
				m.refused(MoveOptions{Back: back}, tt.want)
				m.runs(unit)
			})
		}
	}
	// The new broker runs already, and its step is not done.
	m := newMoveHost(t)
	m.stopAt(MoveOptions{}, "started "+doctor.Unit)
	m.alone = false
	m.write("/etc/systemd/system/service.d/x.conf", "[Service]\nTimeoutStopSec=5\n", 0o644)
	m.reload()
	m.refused(MoveOptions{Back: true}, "systemd reads other drop-ins for "+doctor.Unit)
	m.runs(doctor.Unit)
	// Without a broker too: the config names another audit log.
	m = newMoveHost(t)
	m.stopAt(MoveOptions{}, "mark move folders")
	config("nodkey/audit.jsonl", "nodkey/audit2.jsonl")(m)
	m.refused(MoveOptions{}, "the config names another audit log")
	m.refused(MoveOptions{Back: true}, "the config names another audit log")
}

// TestMoveSettings (R4): systemd shows another value for one setting of the
// unit that is to start, in the run that wrote it. No broker starts, also
// not after a restart of the machine, and the unit stays for the person.
func TestMoveSettings(t *testing.T) {
	for _, key := range []string{"ExecStartEx", "ExecStartPreEx", "LogLevelMax", "LogFilterPatterns", "ProtectSystem", "MemorySwapMax", "LimitCORE", "User",
		"SystemCallFilter", "Environment", "UMask", "StateDirectoryMode", "LogRateLimitIntervalUSec"} {
		if !slices.Contains(sandboxSettings, key) {
			t.Errorf("the move does not compare %s", key)
		}
	}
	for _, s := range []side{oldSide, newSide} {
		// The look before the start, with each setting.
		m, when := newMoveHost(t), "mark move start"
		if s.old {
			m.mustMove(MoveOptions{})
			when = "mark back stop"
		}
		m.stopAt(MoveOptions{Back: s.old}, when)
		st, err := m.readMove()
		if err != nil {
			t.Fatal(err)
		}
		look := func(began int) []Refusal {
			_, no := (&mover{h: m.Host, st: st, began: began}).mayStart(s)
			return no
		}
		began := map[bool]int{false: stepKeep, true: stepProgram}[s.old] // of a run that wrote the unit
		if no := look(began); len(no) > 0 {
			t.Fatalf("%s: %q", s.unit, no)
		}
		for _, key := range sandboxSettings {
			if slices.Contains(fromFiles, key) {
				continue // TestMoveRepairIsWeaker has them
			}
			m.show[s.unit+" "+key] = "other"
			if no := look(began); len(no) != 1 || !strings.Contains(no[0].What, "other values for these settings of "+s.unit+" than nodkey.service had before the move: "+key) {
				t.Errorf("%s %s: %q", s.unit, key, no)
			}
			delete(m.show, s.unit+" "+key)
		}
	}
	for _, s := range []side{oldSide, newSide} {
		m := newMoveHost(t)
		if s.old {
			m.mustMove(MoveOptions{})
		}
		m.show[s.unit+" ProtectSystem"] = "other"
		_, err := m.move(MoveOptions{Back: s.old}, -1)
		if err == nil || !strings.Contains(err.Error(), "than nodkey.service had before the move: ProtectSystem; fix: ") {
			t.Fatalf("Move: %v", err)
		}
		if !m.isPlain(s.path()) || m.enabled(s.unit) {
			t.Error("the unit is not there any more, or it is enabled")
		}
		m.runs("")
		m.reboot()
		m.runs("")
		delete(m.show, s.unit+" ProtectSystem")
		m.mustMove(MoveOptions{Back: s.old})
		m.runs(s.unit)
	}
}

// brokenHost returns a machine where the broker of a side did not start: a
// drop-in names a file that is gone.
func brokenHost(t *testing.T, s side) *moveHost {
	t.Helper()
	m := newMoveHost(t)
	m.write(oldUnitPath+".d/env.conf", "[Service]\nEnvironmentFile=/srv/env\nSupplementaryGroups=tss\nLoadCredential=plain:/srv/a\n", 0o644)
	m.write("/srv/env", "A=b\n", 0o600)
	m.reload()
	when := "wrote " + unitPath
	if s.old {
		m.mustMove(MoveOptions{})
		when = "wrote " + oldUnitPath
	}
	m.alone = false
	err := m.during(MoveOptions{Back: s.old}, when, func() { m.remove("/srv/env") })
	if err == nil || !strings.Contains(err.Error(), s.unit+" did not get ready") || !strings.Contains(err.Error(), "No broker runs now") {
		t.Fatalf("Move: %v", err)
	}
	if m.loops[s.unit] || m.enabled(s.unit) {
		t.Fatal("systemd starts it again, also with files that nobody has looked at")
	}
	return m
}

// TestMoveRepair (R3): the broker of a side did not start, and a person
// repairs its unit. The same command goes on with the repair.
func TestMoveRepair(t *testing.T) {
	const other = "[Service]\nSupplementaryGroups=tss\n"
	repairs := map[string]func(m *moveHost, s side){
		"the drop-in is removed": func(m *moveHost, s side) { m.remove(s.path() + ".d/env.conf") },
		"the line is removed":    func(m *moveHost, s side) { m.write(s.path()+".d/env.conf", other, 0o644) },
		"fewer groups":           func(m *moveHost, s side) { m.write(s.path()+".d/env.conf", "[Service]\nMemoryMax=3G\n", 0o600) },
		"another file": func(m *moveHost, s side) {
			m.write("/srv/env2", "A=b\n", 0o600)
			m.write(s.path()+".d/env.conf", "[Service]\nEnvironmentFile=/srv/env2\nSupplementaryGroups=tss\n", 0o644)
		},
		"another path of a plain credential": func(m *moveHost, s side) {
			m.write(s.path()+".d/env.conf", other+"LoadCredential=plain:/srv/b\n", 0o644)
		},
		"a new drop-in": func(m *moveHost, s side) {
			m.remove(s.path() + ".d/env.conf")
			m.write(s.path()+".d/mine.conf", other+"Restart=always\n", 0o644)
		},
		"a drop-in in another folder": func(m *moveHost, s side) {
			m.write(s.path()+".d/env.conf", other, 0o644)
			m.write("/run/systemd/system/"+s.unit+".d/mine.conf", "[Service]\nRestartSec=1\n", 0o644)
		},
		"the file is there again": func(m *moveHost, _ side) { m.write("/srv/env", "", 0o600) },
	}
	for name, repair := range repairs {
		for _, s := range []side{oldSide, newSide} {
			for _, started := range []bool{false, true} { // also by the person
				t.Run(fmt.Sprintf("%s/%s/%t", name, s.unit, started), func(t *testing.T) {
					t.Parallel()
					m := brokenHost(t, s)
					repair(m, s)
					if name != "the file is there again" {
						m.refused(MoveOptions{Back: s.old}, "as root: systemctl daemon-reload")
						m.reload()
					}
					if started {
						m.mustStart(s.unit)
					}
					files := m.tree()
					m.mustMove(MoveOptions{Back: s.old})
					m.current(s.unit)
					// The repair stays as it is.
					for path, now := range m.tree() {
						if strings.HasPrefix(path, s.path()) && files[path] != now {
							t.Errorf("%s changed", path)
						}
					}
					if exact := name == "the file is there again"; exact == strings.Contains(strings.Join(m.said, "\n"), "They stay as they are now") {
						t.Errorf("said %q", m.said)
					}
					if !s.old && name != "the file is there again" {
						// The way back does not lose the repair: the person puts it aside.
						m.refused(MoveOptions{Back: true}, s.path()+".d/")
						m.runs(s.unit)
					}
				})
			}
		}
	}
}

// TestMoveRepairIsWeaker (R3, R4): no repair can take protection away, and
// nobody else may write it.
func TestMoveRepairIsWeaker(t *testing.T) {
	const same = "[Service]\nSupplementaryGroups=tss\n"
	for _, s := range []side{oldSide, newSide} {
		m := brokenHost(t, s)
		m.write(s.path()+".d/env.conf", same, 0o644)
		m.reload()
		for i, key := range sandboxSettings {
			if slices.Contains(fromFiles, key) {
				continue
			}
			if m.show[s.unit+" "+key] = "weaker"; !slices.Contains(mayDiffer, key) {
				m.refused(MoveOptions{Back: s.old}, "other values for these settings of "+s.unit+" than nodkey.service had before the move: "+key)
				m.runs("")
			}
			if i == 0 {
				// Also when the person starts it.
				m.mustStart(s.unit)
				m.refused(MoveOptions{Back: s.old}, "other values for these settings of "+s.unit)
				m.kill(s.unit)
			}
			if !slices.Contains(mayDiffer, key) {
				delete(m.show, s.unit+" "+key)
			}
		}
		m.mustMove(MoveOptions{Back: s.old}) // each of mayDiffer has another value now
		for name, set := range map[string]func(m *moveHost) string{
			"others can write the unit": func(m *moveHost) string {
				m.write(s.path(), m.read(s.path())+"# x\n", 0o666)
				return "systemd reads " + s.path() + " for " + s.unit + ", and it is not a plain file that only root can change"
			},
			"others can write a drop-in": func(m *moveHost) string {
				m.chmod(s.path()+".d/env.conf", 0o666)
				return "not a plain file that only root can change"
			},
			"a drop-in that is a link": func(m *moveHost) string {
				m.rename(s.path()+".d/env.conf", "/srv/x.conf")
				m.link(m.Root+"/srv/x.conf", s.path()+".d/env.conf")
				return "not a plain file that only root can change"
			},
			"others can write a drop-in in /run": func(m *moveHost) string {
				m.write("/run/systemd/system/"+s.unit+".d/x.conf", "[Unit]\nDescription=x\n", 0o666)
				return "systemd reads /run/systemd/system/" + s.unit + ".d/x.conf for " + s.unit + ", and it is not a plain file that only root can change"
			},
			"a program of root": func(m *moveHost) string {
				m.write(s.path()+".d/env.conf", same+"ExecStart=\nExecStart=+"+s.program+" broker --config "+m.configNow()+"\n", 0o644)
				return "these settings of " + s.unit + " than nodkey.service had before the move: ExecStartEx;"
			},
			"a program without the user": func(m *moveHost) string {
				m.write(s.path()+".d/env.conf", same+"ExecStart=\nExecStart=!"+s.program+" broker --config "+m.configNow()+"\n", 0o644)
				return "these settings of " + s.unit + " than nodkey.service had before the move: ExecStartEx;"
			},
			"a plain credential": func(m *moveHost) string {
				m.write(s.path()+".d/env.conf", same+"LoadCredentialEncrypted=\nLoadCredential=telegram-token:/srv/token\n", 0o644)
				return "these settings of " + s.unit + " than nodkey.service had before the move: LoadCredential;"
			},
			"a credential in the unit": func(m *moveHost) string {
				m.write(s.path()+".d/env.conf", same+"SetCredential=telegram-token:made-up\n", 0o644)
				return "these settings of " + s.unit + " than nodkey.service had before the move: SetCredential;"
			},
			"credentials from a folder": func(m *moveHost) string {
				m.write("/run/systemd/system/"+s.unit+".d/x.conf", "[Service]\nImportCredential=*\n", 0o644)
				return "these settings of " + s.unit + " than nodkey.service had before the move: ImportCredential;"
			},
			"the namespaces of another unit": func(m *moveHost) string {
				m.write(s.path()+".d/env.conf", same+"[Unit]\nJoinsNamespaceOf=backup.service\n", 0o644)
				return "these settings of " + s.unit + " than nodkey.service had before the move: JoinsNamespaceOf;"
			},
			"another audit log": func(m *moveHost) string {
				m.write(oldConfig, strings.Replace(m.read(oldConfig), "audit.jsonl", "audit2.jsonl", 1), 0o644)
				return "the config names another audit log"
			},
			"another systemd too": func(m *moveHost) string {
				m.version = "systemd 259 (259.1-1)\n"
				return "systemd was updated since the move began, and the files of " + s.unit + " changed too"
			},
		} {
			t.Run(s.unit+"/"+name, func(t *testing.T) {
				t.Parallel()
				m := brokenHost(t, s)
				m.write(s.path()+".d/env.conf", same, 0o644)
				want := set(m)
				m.reload()
				m.refused(MoveOptions{Back: s.old}, want)
				m.runs("")
			})
		}
	}
	// The way out that the text names, when the old unit needs a repair that
	// the move does not take.
	m := brokenHost(t, oldSide)
	m.write(oldUnitPath+".d/env.conf", "[Service]\nProtectSystem=full\n", 0o644)
	m.reload()
	m.refused(MoveOptions{Back: true}, "systemctl enable --now nodkey.service. When it runs well, remove "+moveDir)
	m.mustStart(oldUnit)
	m.remove(moveDir)
	if s := m.MoveStep(); s == nil || !strings.Contains(s.Detail, "this machine has a broker of nodkey") {
		t.Errorf("MoveStep = %+v", s)
	}
	m.current(oldUnit)
}

// TestMoveBeforeEachStart (R4): something changes between the last step and
// the start, or between the two commands that enable and start a unit.
func TestMoveBeforeEachStart(t *testing.T) {
	for _, s := range []side{oldSide, newSide} {
		for _, when := range []string{"reloaded", "enabled " + s.unit} {
			for name, tt := range map[string]struct {
				set  func(m *moveHost)
				want string
			}{
				"the unit":      {func(m *moveHost) { m.write(s.path(), m.read(s.path())+"# x\n", 0o644) }, s.path() + " is new, or it changed"},
				"a new drop-in": {func(m *moveHost) { m.write(s.path()+".d/x.conf", "[Unit]\n", 0o644) }, s.path() + ".d/x.conf is new"},
				"the mode":      {func(m *moveHost) { m.chmod(s.path()+".d/local.conf", 0o640) }, s.path() + ".d/local.conf is new, or it changed"},
				"the audit log": {func(m *moveHost) {
					m.write(oldConfig, strings.Replace(m.read(oldConfig), "audit.jsonl", "audit2.jsonl", 1), 0o644)
				}, "the config names another audit log"},
				"the config":     {func(m *moveHost) { m.write(oldConfig, "x", 0o644) }, "the config does not load"},
				"no reload":      {func(m *moveHost) { m.show[s.unit+" NeedDaemonReload"] = "yes" }, "systemd did not read the newest text"},
				"another folder": {func(m *moveHost) { m.write("/run/systemd/system/service.d/x.conf", "[Unit]\n", 0o644) }, "systemd reads other drop-ins for " + s.unit},
				"the other unit": {func(m *moveHost) {
					if s.old {
						m.show[doctor.Unit+" ActiveState"] = "active"
					} else {
						m.show[oldUnit+" LoadState"] = "loaded"
					}
				}, "two brokers must never run"},
			} {
				t.Run(s.unit+"/"+when+"/"+name, func(t *testing.T) {
					t.Parallel()
					m := newMoveHost(t)
					if s.old {
						m.mustMove(MoveOptions{})
					}
					m.alone, m.calls = false, nil
					_, err := m.moveUntil(MoveOptions{Back: s.old}, when, func() {
						tt.set(m)
						if name != "no reload" {
							m.reload()
						}
					})
					if err == nil || !strings.Contains(err.Error(), tt.want) {
						t.Errorf("Move: %v, want %q", err, tt.want)
					}
					m.runs("")
					if m.enabled(s.unit) {
						t.Error("a restart of the machine starts it")
					}
					if when == "reloaded" && slices.Contains(m.calls, "systemctl enable -- "+s.unit) {
						t.Error("it was enabled before the look")
					}
					if name == "the unit" && !strings.HasSuffix(m.read(s.path()), "# x\n") {
						t.Error("the edit of the person is gone")
					}
				})
			}
		}
	}
}

// moveUntil calls do after the last change that is what.
func (m *moveHost) moveUntil(opts MoveOptions, what string, do func()) ([]string, error) {
	m.t.Helper()
	ref := newMoveHost(m.t)
	if opts.Back {
		ref.mustMove(MoveOptions{})
	}
	last := 0
	for i, c := range ref.mustMove(opts) {
		if c == what {
			last = i
		}
	}
	var changes []string
	m.after = func(now string) {
		if changes = append(changes, now); len(changes)-1 == last {
			do()
		}
	}
	defer func() { m.after = nil }()
	return changes, m.Move(opts, func(s string) { m.said = append(m.said, s) })
}

// TestMoveReady (R4): the unit is active, but the broker that answers is not
// the one that the move started with its config.
func TestMoveReady(t *testing.T) {
	for name, tt := range map[string]struct {
		set  func(m *moveHost, b *fakeBroker)
		want string
	}{
		"another program":    {func(_ *moveHost, b *fakeBroker) { b.exe = "/opt/sealtap" }, "did not get ready"},
		"the old program":    {func(_ *moveHost, b *fakeBroker) { b.exe = oldBinary }, "did not get ready"},
		"another process ID": {func(m *moveHost, _ *fakeBroker) { m.statusPID = 7 }, "did not get ready"},
		"another config":     {func(m *moveHost, _ *fakeBroker) { m.statusConfig = "0123" }, "started with another config than " + etcDir + "/broker.toml had right before the start"},
		"a refused reload":   {func(m *moveHost, _ *fakeBroker) { m.statusResult = "refused" }, ""}, // it still has this config
	} {
		m := newMoveHost(t)
		err := m.during(MoveOptions{}, "started "+doctor.Unit, func() { tt.set(m, m.brokers[doctor.Unit]) })
		if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), doctor.Unit+" "+tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// It runs since an earlier try, and the config is another one now. It
	// starts again.
	for _, s := range []side{oldSide, newSide} {
		m := newMoveHost(t)
		if s.old {
			m.mustMove(MoveOptions{})
		}
		m.stopAt(MoveOptions{Back: s.old}, "started "+s.unit)
		m.tick()
		m.tick()
		m.write(oldConfig, m.read(oldConfig)+"# more\n", 0o644)
		m.mustMove(MoveOptions{Back: s.old})
		if m.runs(s.unit); m.brokers[s.unit].config != sumOf([]byte(m.read(oldConfig))) {
			t.Errorf("%s has the old config", s.unit)
		}
	}
}

// TestMoveSystemdUpdate (R1): the machine gets another systemd while the move
// waits, and starts again with it. It knows other settings, and has a new
// drop-in for all services.
func TestMoveSystemdUpdate(t *testing.T) {
	steps := []string{"stop", "mask", "audit", "folders", "user", "unit", "start", "program"}
	for _, step := range append(steps, "moved") {
		for _, undo := range []bool{false, true} {
			for _, next := range []bool{false, true} {
				if undo && step == "moved" || !undo && step == "moved" && !next {
					continue
				}
				t.Run(fmt.Sprintf("%s/%t/%t", step, undo, next), func(t *testing.T) {
					t.Parallel()
					m := newMoveHost(t)
					m.version = "systemd 252 (252.39-1)\n"
					switch {
					case step == "moved":
						m.mustMove(MoveOptions{})
					case undo:
						m.mustMove(MoveOptions{})
						m.stopAt(MoveOptions{Back: true}, "mark back "+step)
					default:
						m.stopAt(MoveOptions{}, "mark move "+step)
					}
					m.version = "systemd 257 (257.9-1)\n"
					m.write("/usr/lib/systemd/system/service.d/10-new.conf", "[Service]\nTimeoutStopSec=1min\n", 0o644)
					m.reboot()
					m.mustMove(MoveOptions{Back: next})
					if next {
						m.current(oldUnit)
					} else {
						m.current(doctor.Unit)
					}
				})
			}
		}
	}
}

// TestMoveOddHosts: machines with something that the docs do not have, and
// that the move must take.
func TestMoveOddHosts(t *testing.T) {
	for name, set := range map[string]func(m *moveHost){
		"the config is a link": func(m *moveHost) { m.rename(oldConfig, oldEtc+"/real.toml"); m.link("real.toml", oldConfig) },
		"a file whose name begins like the folder": func(m *moveHost) {
			m.write("/etc/nodkey+proxy", "X=1\n", 0o600)
			m.write(oldUnitPath+".d/env.conf", "[Service]\nEnvironmentFile=/etc/nodkey+proxy\n", 0o600)
		},
		"the group of the broker is named": func(m *moveHost) {
			m.write(oldUnitPath+".d/group.conf", "[Service]\nSupplementaryGroups=tss nodkey\n", 0o644)
		},
		"a set of addresses": func(m *moveHost) {
			m.write(oldUnitPath+".d/ip.conf", "[Service]\nIPAddressDeny=any\nIPAddressAllow=192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4 192.0.2.5\n", 0o600)
		},
		"a copy of an editor":     func(m *moveHost) { m.write(oldUnitPath+".d/local.conf~", "User=nodkey\n", 0o600) },
		"no drop-ins":             func(m *moveHost) { m.remove(oldUnitPath + ".d") },
		"an empty drop-in folder": func(m *moveHost) { m.remove(oldUnitPath + ".d/local.conf"); m.chmod(oldUnitPath+".d", 0o750) },
		"no gshadow":              func(m *moveHost) { m.remove("/etc/gshadow"); m.remove("/etc/shadow"); m.noShadow = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMoveHost(t)
			set(m)
			m.reload()
			m.kill(oldUnit)
			m.mustStart(oldUnit)
			m.alone = false
			before := m.tree()
			m.mustMove(MoveOptions{})
			m.current(doctor.Unit)
			m.mustMove(MoveOptions{Back: true})
			m.current(oldUnit)
			if d := diff(before, m.tree()); len(d) > 0 {
				t.Errorf("after --back: %q", d)
			}
		})
	}
}

// TestMoveTooLarge: the mark file has a limit. The move finds before the stop
// that it would pass it.
func TestMoveTooLarge(t *testing.T) {
	m := newMoveHost(t)
	for i := range 600 { // more than half of the limit
		m.write(oldUnitPath+".d/"+strconv.Itoa(i)+strings.Repeat("x", 180)+"~", "", 0o600)
	}
	m.refused(MoveOptions{}, "there are too many files in "+oldUnitPath+".d for the move")
	m.runs(oldUnit)
	if m.exists(moveDir) {
		t.Error("the refused move made its folder")
	}
}

// TestMoveKeepsStrangers: files with a name that looks like one of the setup
// stay, also when the move is refused.
func TestMoveKeepsStrangers(t *testing.T) {
	m := newMoveHost(t)
	names := []string{"/usr/local/bin/" + tempPrefix + "backup", "/usr/local/bin/" + tempName + "backup", "/var/lib/" + tempName + "backup"}
	for _, path := range names {
		m.write(path, "x", 0o600)
	}
	m.chmod(oldState, 0o755)
	m.refused(MoveOptions{}, "mode 0755")
	m.chmod(oldState, 0o700)
	m.mustMove(MoveOptions{})
	m.mustMove(MoveOptions{Back: true})
	for _, path := range names {
		if m.read(path) != "x" {
			t.Errorf("%s changed", path)
		}
	}
}

// TestMoveGuard: something puts the old unit back on a moved machine whose
// systemd follows the link of its state folder. The guard keeps it off.
func TestMoveGuard(t *testing.T) {
	for _, guard := range []bool{true, false} {
		m := newMovedHost(t)
		m.follows, m.alone = true, false
		if !guard {
			m.remove(guardPath)
		}
		m.kill(doctor.Unit)
		m.remove(oldBinary)
		m.write(oldBinary, "nodkey 0.15.0\n", 0o755)
		m.role()
		// systemd gives the state folder to the new user nodkey before it
		// starts the program.
		if given := m.stateOf == 991; given == guard {
			t.Errorf("guard %t: the live files have the user ID %d", guard, m.stateOf)
		}
		m.runs("")
	}
}

// TestMoveBackNotEnabled (R1): the old broker ran, and was not enabled. A
// restart of the machine at the end of the way back stops it, and the next
// run starts it again before it removes the copies.
func TestMoveBackNotEnabled(t *testing.T) {
	for _, when := range []string{"mark back stop", "started " + oldUnit, "mark back keep", "removed " + keptDir} {
		m := newMoveHost(t)
		m.remove(multiUser + "/" + oldUnit)
		before := m.tree()
		m.mustMove(MoveOptions{})
		if m.enabled(doctor.Unit) {
			t.Error("the new unit is enabled")
		}
		m.stopAt(MoveOptions{Back: true}, when)
		m.reboot()
		m.runs("")
		m.mustMove(MoveOptions{Back: true})
		m.runs(oldUnit)
		if d := diff(before, m.tree()); len(d) > 0 {
			t.Errorf("%s: %q", when, d)
		}
	}
}

// TestMoveStartsAgain (R4): the broker of a side runs already, with settings
// that nobody checked: a person started it with a weaker drop-in, and removed
// the drop-in then. No file shows that. The next run starts it again, so
// that what runs has the files that it checked.
func TestMoveStartsAgain(t *testing.T) {
	for _, tt := range []struct {
		s    side
		when string
	}{
		{newSide, "mark move start"}, {newSide, "started " + doctor.Unit}, {newSide, "mark move program"}, {newSide, "linked " + oldBinary},
		{oldSide, "mark back stop"}, {oldSide, "started " + oldUnit}, {oldSide, "mark back keep"}, {oldSide, "removed " + keptDir},
	} {
		for _, was := range []bool{true, false} { // nodkey ran before the move
			t.Run(fmt.Sprintf("%s/%s/%t", tt.s.unit, tt.when, was), func(t *testing.T) {
				t.Parallel()
				if !was && strings.HasPrefix(tt.when, "started") {
					t.Skip("the move does not start it")
				}
				m, s := newMoveHost(t), tt.s
				if !was {
					m.kill(oldUnit)
				}
				if s.old {
					m.mustMove(MoveOptions{})
				}
				m.stopAt(MoveOptions{Back: s.old}, tt.when)
				m.alone = false
				weak := s.path() + ".d/weak.conf"
				m.write(weak, "[Service]\nProtectSystem=no\nNoNewPrivileges=no\n", 0o644)
				m.reload()
				m.kill(s.unit)
				m.mustStart(s.unit)
				m.refused(MoveOptions{Back: s.old}, "other values for these settings of "+s.unit)
				m.remove(weak)
				m.reload()
				if !was {
					// A kill between the stop of this broker and its start does
					// not leave it off.
					m.onStop = func(string) { panic(stopped{}) }
					_, _ = m.move(MoveOptions{Back: s.old}, -1)
					m.onStop = nil
					m.tick()
					m.tick()
					m.runs("")
				}
				m.mustMove(MoveOptions{Back: s.old})
				if strings.Contains(strings.Join(m.said, "\n"), "did not run before the move") {
					t.Errorf("the broker runs, and the move said %q", m.said)
				}
				m.current(s.unit)
				m.audited()
			})
		}
	}
}

// TestMoveNewProgram (R1): sealtap is installed again while the new broker
// runs, so the process runs a program that is gone.
func TestMoveNewProgram(t *testing.T) {
	for _, s := range []side{oldSide, newSide} {
		m := newMoveHost(t)
		if s.old {
			m.mustMove(MoveOptions{})
		}
		m.stopAt(MoveOptions{Back: s.old}, "started "+s.unit)
		m.tick()
		m.tick()
		m.brokers[s.unit].exe += " (deleted)"
		m.mustMove(MoveOptions{Back: s.old})
		m.runs(s.unit)
	}
}

// TestMoveDropInsElsewhere (R4): a drop-in outside of the folder of the unit
// changes, and systemd is another one, so its settings show nothing.
func TestMoveDropInsElsewhere(t *testing.T) {
	const all, weak = unitsDir + "/service.d/all.conf", "[Service]\nProtectSystem=no\n"
	for _, s := range []side{oldSide, newSide} {
		// With the same systemd, its settings show what a change does.
		for text, want := range map[string]string{weak: "ProtectSystem", "[Service]\nTimeoutStopSec=2min\n": ""} {
			m := newMoveHost(t)
			m.write(all, "[Service]\nTimeoutStopSec=1min\n", 0o644)
			m.reload()
			if s.old {
				m.mustMove(MoveOptions{})
			}
			m.write(all, text, 0o644)
			m.reload()
			if want == "" {
				m.mustMove(MoveOptions{Back: s.old})
			} else if s.old {
				m.refused(MoveOptions{Back: s.old}, want)
			}
		}
		way := map[bool]string{false: "mark move ", true: "mark back "}[s.old]
		for _, step := range []string{"folders", moveSteps()[s.step].name, map[bool]string{false: "start", true: "stop"}[s.old]} {
			for name, change := range map[string]func(m *moveHost) string{
				"changed": func(m *moveHost) string { m.write(all, weak, 0o644); return all },
				"removed": func(m *moveHost) string { m.remove(all); return all },
				"new for all services": func(m *moveHost) string {
					m.write("/usr/local/lib/systemd/system/service.d/x.conf", weak, 0o644)
					return "/usr/local/lib/systemd/system/service.d/x.conf"
				},
				"new for the unit": func(m *moveHost) string {
					m.write("/usr/lib/systemd/system/"+s.unit+".d/x.conf", weak, 0o644)
					return "/usr/lib/systemd/system/" + s.unit + ".d"
				},
			} {
				t.Run(s.unit+"/"+step+"/"+name, func(t *testing.T) {
					t.Parallel()
					m := newMoveHost(t)
					m.write(all, "[Service]\nTimeoutStopSec=1min\n", 0o644)
					m.reload()
					if s.old {
						m.mustMove(MoveOptions{})
					}
					m.stopAt(MoveOptions{Back: s.old}, way+step)
					m.alone = false
					m.version = "systemd 259 (259.1-1)\n"
					want := change(m)
					m.reload()
					if _, err := m.move(MoveOptions{Back: s.old}, -1); err == nil || !strings.Contains(err.Error(), want) {
						t.Errorf("Move: %v, want %q", err, want)
					}
					m.runs("")
					m.remove("/usr/local/lib")
					m.remove("/usr/lib/systemd/system/" + s.unit + ".d")
					m.write(all, "[Service]\nTimeoutStopSec=1min\n", 0o644)
					m.reload()
					m.mustMove(MoveOptions{Back: s.old})
					m.current(s.unit)
				})
			}
		}
	}
}

// acl is an access control list for another user, as the kernel stores it.
func acl() []byte {
	out := []byte{2, 0, 0, 0}
	for _, e := range [][3]uint32{{1, 7, 1<<32 - 1}, {2, 7, 1}, {4, 5, 1<<32 - 1}, {16, 7, 1<<32 - 1}, {32, 5, 1<<32 - 1}} {
		out = binary.LittleEndian.AppendUint16(out, uint16(e[0])) //nolint:gosec // G115: a small number.
		out = binary.LittleEndian.AppendUint16(out, uint16(e[1])) //nolint:gosec // G115: a small number.
		out = binary.LittleEndian.AppendUint32(out, e[2])
	}
	return out
}

func (m *moveHost) setACL(path, name string) {
	m.t.Helper()
	if err := syscall.Setxattr(m.Root+path, "system.posix_acl_"+name, acl(), 0); errors.Is(err, syscall.ENOTSUP) {
		m.t.Skip("the file system has no access control lists")
	} else if err != nil {
		m.t.Fatal(err)
	}
}

// TestMoveMakes (R2): what the move makes has the owner, the group and the
// mode that it compares later, on each machine, and lets nobody else in. The
// way back makes everything as it was.
func TestMoveMakes(t *testing.T) {
	groups, err := os.Getgroups()
	i := slices.IndexFunc(groups, func(g int) bool { return g != os.Getgid() })
	if err != nil || i < 0 {
		t.Skip("this user has no second group")
	}
	chgrp := func(m *moveHost, paths ...string) {
		for _, path := range paths {
			if err := os.Chown(m.Root+path, -1, groups[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	above := []string{"/etc", "/var/lib", unitsDir, userUnitDir, userWantsDir, "/usr/local/bin"}
	for name, set := range map[string]func(m *moveHost){
		"as the docs have it":         func(*moveHost) {},
		"another group of the folder": func(m *moveHost) { chgrp(m, oldUnitPath+".d") },
		"another group of the files": func(m *moveHost) {
			chgrp(m, oldUnitPath, oldUnitPath+".d/local.conf", oldBinary, userUnitDir+"/"+oldUserUnit)
		},
		"another group of the folders of nodkey": func(m *moveHost) { chgrp(m, oldEtc, oldState, oldConfig) },
		"other modes": func(m *moveHost) {
			m.chmod(oldUnitPath, 0o440)
			m.chmod(oldUnitPath+".d", 0o711)
			m.chmod(oldBinary, 0o555)
		},
		"another group, and more bits of the mode": func(m *moveHost) {
			chgrp(m, oldUnitPath+".d")
			m.chmod(oldUnitPath+".d", 0o750|fs.ModeSetgid|fs.ModeSticky)
		},
		"folders that give their group": func(m *moveHost) {
			chgrp(m, above...)
			for _, dir := range above {
				m.chmod(dir, 0o755|fs.ModeSetgid)
			}
		},
		"folders that give an access control list": func(m *moveHost) {
			m.write(oldUnitPath+".d/token.conf", "[Service]\nEnvironment=A=b\n", 0o640)
			m.reload()
			m.kill(oldUnit)
			m.mustStart(oldUnit)
			m.chmod(oldUnitPath+".d", 0o750)
			for _, dir := range above {
				m.setACL(dir, "default")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMoveHost(t)
			m.userUnit()
			m.alone = false
			set(m)
			before := m.tree()
			m.mustMove(MoveOptions{})
			m.current(doctor.Unit)
			st, err := m.readMove()
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range st.Changes {
				if !m.is(c.Path, c.After) {
					t.Errorf("%s is not as the move means it", c.Path)
				}
				if c.Before.Kind != isNothing && c.Before.Kind == c.After.Kind && c.Before.Mode != c.After.Mode {
					t.Errorf("%s has another mode", c.Path)
				}
			}
			for _, link := range []string{oldEtc, oldState} {
				if !m.isLink(link, userName) {
					t.Errorf("%s is not a link to %s", link, userName)
				}
			}
			for path, now := range m.tree() {
				// In the folder of the move, only root can open something.
				if _, old := before[path]; !old && strings.Contains(now, "posix_acl") && !strings.HasPrefix(path, moveDir) {
					t.Errorf("%s has an access control list: %.60s", path, now)
				}
			}
			if m.mode(moveDir) != 0o700 && m.mode(moveDir) != 0o700|fs.ModeSetgid || m.mode(keptDir).Perm() != 0o700 {
				t.Errorf("others can open %s", moveDir)
			}
			m.mustMove(MoveOptions{Back: true})
			m.current(oldUnit)
			if d := diff(before, m.tree()); len(d) > 0 {
				t.Errorf("after --back: %q", d)
			}
		})
	}
	// The move does not copy an access control list, so it does not begin.
	for _, path := range []string{oldUnitPath, oldUnitPath + ".d", oldUnitPath + ".d/local.conf", oldBinary, userUnitDir + "/" + oldUserUnit} {
		for _, name := range []string{"access", "default"} {
			m := newMoveHost(t)
			if name == "default" && !m.isDir(path) {
				continue
			}
			m.userUnit()
			m.setACL(path, name)
			m.chmod(path, m.mode(path)&^0o022)
			m.refused(MoveOptions{}, path+" has an access control list")
			m.runs(oldUnit)
		}
	}
}

// TestMoveLostJournal (R1): a power cut right after the start of the new
// broker takes its last lines out of the journal. The move says how to go
// on.
func TestMoveLostJournal(t *testing.T) {
	m := newMoveHost(t)
	m.stopAt(MoveOptions{}, "started "+doctor.Unit)
	head := m.cut(doctor.Unit)
	r, err := m.MoveCheck(nil)
	if err != nil || !strings.Contains(MoveRefused(r.Refusals).Error(), "--accept-open") {
		t.Errorf("--check: %+v, %v", r, err)
	}
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "--accept-open") {
		t.Fatalf("Move: %v", err)
	}
	m.runs(doctor.Unit)
	if r, err := m.MoveCheck([]audit.Anchor{head}); err != nil || len(r.Refusals) > 0 {
		t.Errorf("--check --accept-open: %+v, %v", r, err)
	}
	m.mustMove(MoveOptions{Accept: []audit.Anchor{head}})
	m.runs(doctor.Unit)

	// The same with the old broker, before the stop.
	m = newMoveHost(t)
	m.stopAt(MoveOptions{}, "mark move stop")
	head = m.cut(oldUnit)
	m.refused(MoveOptions{}, "--accept-open")
	m.mustMove(MoveOptions{Accept: []audit.Anchor{head}})
	m.runs(doctor.Unit)

	// And while the move starts it.
	m = newMoveHost(t)
	err = m.during(MoveOptions{}, "started "+doctor.Unit, func() { m.order = m.order[:len(m.order)-1]; m.kill(doctor.Unit); m.mustStart(doctor.Unit) })
	if err == nil || !strings.Contains(err.Error(), "--accept-open SEQ:HASH") {
		t.Fatalf("Move: %v", err)
	}
	m.mustMove(MoveOptions{Accept: []audit.Anchor{m.openHead()}})
	m.runs(doctor.Unit)
}

// TestMoveTwoGaps (R1): the journal has a second gap when the move goes on. The
// first one stays accepted. A head that is wrong does not get into the mark
// file, where each later run would find it again.
func TestMoveTwoGaps(t *testing.T) {
	for _, tt := range []struct{ when, unit string }{
		{"kept 0-old-nodkey", oldUnit}, {"mark move stop", oldUnit}, {"started " + doctor.Unit, doctor.Unit}, {"mark move program", doctor.Unit},
	} {
		m := newMoveHost(t)
		one := []audit.Anchor{m.cut(oldUnit)}
		m.stopAt(MoveOptions{Accept: one}, tt.when)
		two := []audit.Anchor{m.cut(tt.unit)}
		m.refused(MoveOptions{}, "--accept-open")
		if r, err := m.MoveCheck(two); err != nil || len(r.Refusals) > 0 {
			t.Errorf("%s: --check: %+v, %v", tt.when, r, err)
		}
		m.stopAt(MoveOptions{Accept: two}, "mark move program")
		m.mustMove(MoveOptions{Accept: two}) // the same command again
		m.runs(doctor.Unit)
	}
	ref := newMoveHost(t)
	ref.cut(oldUnit)
	changes := ref.mustMove(MoveOptions{Accept: []audit.Anchor{ref.openHead()}})
	for i, what := range changes[:len(changes)-1] {
		t.Run(strconv.Itoa(i)+" "+what, func(t *testing.T) {
			t.Parallel()
			m := newMoveHost(t)
			m.kill(oldUnit)
			m.mustStart(oldUnit)
			good := m.openHead() // this line does not fail, so nobody can accept it
			head := []audit.Anchor{m.cut(oldUnit)}
			_, _ = m.move(MoveOptions{Accept: head}, i)
			tree := m.tree()
			wrong := MoveOptions{Accept: []audit.Anchor{good}}
			r, err := m.MoveCheck(wrong.Accept)
			if err != nil || !strings.Contains(MoveRefused(r.Refusals).Error(), "no open line of this log with that head can be accepted") {
				t.Errorf("--check: %+v, %v", r, err)
			}
			var refused MoveRefused
			if _, err := m.move(wrong, -1); !errors.As(err, &refused) || !strings.Contains(err.Error(), "no open line of this log with that head can be accepted") {
				t.Errorf("Move: %v", err)
			}
			if d := diff(tree, m.tree()); len(d) > 0 {
				t.Errorf("the refused move changed %q", d)
			}
			m.mustMove(MoveOptions{Accept: head})
			m.runs(doctor.Unit)
		})
	}
}

// TestMoveStartYourself (R3): the text says that a person can start nodkey
// only when nothing but the check of its unit stands in the way.
func TestMoveStartYourself(t *testing.T) {
	const hint = "you can also start it yourself"
	m := brokenHost(t, newSide)
	m.write(unitPath+".d/env.conf", "[Service]\nProtectSystem=full\n", 0o644)
	m.reload()
	if _, err := m.move(MoveOptions{}, -1); err == nil || strings.Contains(err.Error(), hint) {
		t.Errorf("Move: %v", err)
	}
	m = brokenHost(t, oldSide)
	m.write(oldUnitPath+".d/env.conf", "[Service]\nProtectSystem=full\n", 0o644)
	m.reload()
	m.refused(MoveOptions{Back: true}, hint)
	for name, set := range map[string]func(m *moveHost){
		"another audit log": func(m *moveHost) {
			m.write(oldConfig, strings.Replace(m.read(oldConfig), "audit.jsonl", "audit2.jsonl", 1), 0o644)
		},
		"two brokers": func(m *moveHost) { m.show[doctor.Unit+" ActiveState"] = "active" },
	} {
		for _, weaker := range []bool{false, true} {
			m := brokenHost(t, oldSide)
			if weaker {
				m.write(oldUnitPath+".d/env.conf", "[Service]\nProtectSystem=full\n", 0o644)
			}
			m.reload()
			set(m)
			if _, err := m.move(MoveOptions{Back: true}, -1); err == nil || strings.Contains(err.Error(), hint) {
				t.Errorf("%s, %t: %v", name, weaker, err)
			}
		}
	}
}

// TestMoveFolderByHand (R2): a person renamed a folder by hand. The text
// names the folder and the link that must be there, and it works.
func TestMoveFolderByHand(t *testing.T) {
	for _, p := range movedFolders {
		for _, back := range []bool{false, true} {
			for _, tt := range []struct {
				back bool
				when string
				do   func(m *moveHost)
			}{
				{false, "mark move start", func(m *moveHost) { m.remove(p[0]); m.rename(p[1], p[0]) }},
				{false, "", func(m *moveHost) { m.remove(p[0]); m.rename(p[1], p[0]) }},
				{true, "mark back user", func(m *moveHost) { m.remove(p[0]); m.rename(p[1], p[0]) }},
				{false, "mark move audit", func(m *moveHost) { m.rename(p[0], p[1]) }},
				{false, "mark move audit", func(m *moveHost) { m.rename(p[0], p[1]); m.link(userName, p[0]) }},
				{true, "mark back mask", func(m *moveHost) { m.rename(p[0], p[1]); m.link(userName, p[0]) }},
			} {
				if tt.when == "" && !back {
					continue // it is done
				}
				t.Run(fmt.Sprintf("%s/%s/%t", p[0], tt.when, back), func(t *testing.T) {
					t.Parallel()
					m := newMoveHost(t)
					if tt.back || tt.when == "" {
						m.mustMove(MoveOptions{})
					}
					if tt.when != "" {
						m.stopAt(MoveOptions{Back: tt.back}, tt.when)
					}
					m.alone = false
					want := m.tree()
					tt.do(m)
					m.refused(MoveOptions{Back: back}, p[0]+" and "+p[1]+foldersMixed)
					var refused MoveRefused
					if _, err := m.move(MoveOptions{Back: back}, -1); errors.As(err, &refused) {
						m.repair(refused[0])
					}
					if d := diff(want, m.tree()); len(d) > 0 {
						t.Fatalf("after the repair: %q", d)
					}
					m.mustMove(MoveOptions{Back: back})
				})
			}
		}
	}
}
