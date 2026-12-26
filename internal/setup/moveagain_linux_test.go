package setup

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
)

// These tests change the machine while the move stands still, or between two
// of its changes: a power cut, an old Ansible role, a person.

// during runs the move, and calls do after the change what.
func (m *moveHost) during(opts MoveOptions, what string, do func()) error {
	m.t.Helper()
	m.said = nil
	done := false
	m.changes = nil
	m.after = func(now string) {
		m.changes = append(m.changes, now)
		m.rules(now)
		if now == what && !done {
			done = true
			do()
		}
	}
	defer func() { m.after = nil }()
	err := m.Move(opts, func(s string) { m.said = append(m.said, s) })
	if !done {
		m.t.Fatalf("Move(%+v) did not do %q: %v", opts, what, err)
	}
	return err
}

// refused checks that the move is refused with want, that --check says the
// same, and that nothing changed.
func (m *moveHost) refused(opts MoveOptions, want string) {
	m.t.Helper()
	before, running := m.tree(), len(m.brokers)
	r, err := m.MoveCheck(nil)
	said := MoveRefused(r.Refusals).Error()
	if opts.Back {
		said += strings.Join(r.Notes, "\n")
	}
	if err != nil || !strings.Contains(said, want) {
		// After the move, --check does not look at the way back.
		if st, rerr := m.readMove(); rerr != nil || st.Phase != phaseMoved {
			m.t.Errorf("--check: %+v, %v, want %q", r, err, want)
		}
	}
	var refused MoveRefused
	if _, err := m.move(opts, -1); !errors.As(err, &refused) || !strings.Contains(err.Error(), want) {
		m.t.Errorf("Move(%+v): %v, want %q", opts, err, want)
	}
	for _, x := range refused {
		checkFix(m.t, x)
	}
	if d := diff(before, m.tree()); len(d) > 0 || len(m.brokers) != running {
		m.t.Errorf("the refused Move(%+v) changed %q, and %d brokers run, not %d", opts, d, len(m.brokers), running)
	}
}

// checkStep is checkFix for the step "nodkey", which sealtap setup broker
// and sealtap doctor broker print too.
func checkStep(t *testing.T, s *Step) {
	t.Helper()
	if s == nil {
		t.Fatal("no step")
	}
	checkFix(t, Refusal{s.Detail, s.Fix})
	if max(utf8.RuneCountInString(s.Detail), utf8.RuneCountInString(s.Fix)) > maxText {
		t.Errorf("sealtap setup broker cuts this step: %+v", s)
	}
}

// removesLive matches a text that takes the live folders away.
var removesLive = regexp.MustCompile(`(?i)\b(remove|delete|rm|move)\b[^.;]*(/etc/sealtap|/var/lib/sealtap)($|[ ,.;)])`)

// checkFix checks the rules for each fix: it is there, and it can do no harm
// in another state.
func checkFix(t *testing.T, x Refusal) {
	t.Helper()
	if max(utf8.RuneCountInString(x.What), utf8.RuneCountInString(x.Fix)) > 2*maxText {
		t.Errorf("the command cuts this refusal: %s", x)
	}
	if x.Fix == "" || strings.Contains(x.Fix, "sudo") || strings.Contains(x.Fix, "rm -r") ||
		removesLive.MatchString(x.Fix) {
		t.Errorf("the refusal %q has the fix %q", x.What, x.Fix)
	}
	if strings.Contains(x.Fix, "userdel") && !strings.Contains(x.Fix, "without -r") && !strings.Contains(x.Fix, "never with -r") {
		t.Errorf("the fix %q can remove a home directory", x.Fix)
	}
}

// TestMovePowerCut cuts the power after each single change, both ways. The
// disk loses every change that has no sync, but never the mark file. With
// late, it also loses the whole step before the mark: a disk that lies.
func TestMovePowerCut(t *testing.T) {
	ref := newMoveHost(t)
	before := ref.tree()
	forth := ref.mustMove(MoveOptions{})
	moved := ref.tree()
	back := ref.mustMove(MoveOptions{Back: true})
	for _, undo := range []bool{false, true} { // cut on the way back
		changes := forth
		if undo {
			changes = back
		}
		for i, what := range changes {
			for _, late := range []bool{false, true} {
				if late && (!strings.HasPrefix(what, "mark ") || what == "mark moved ") {
					continue
				}
				for _, opts := range []MoveOptions{{}, {Back: true}} { // the next run
					if undo && !opts.Back {
						continue
					}
					t.Run(strconv.FormatBool(undo)+"/"+strconv.Itoa(i)+" "+what+"/"+strconv.FormatBool(late)+"/"+strconv.FormatBool(opts.Back), func(t *testing.T) {
						t.Parallel()
						m := newMoveHost(t)
						if undo {
							m.mustMove(MoveOptions{})
							m.synced = m.synced[len(m.synced)-1:]
						} else {
							m.synced = []*disk{m.disk()}
						}
						_, _ = m.move(MoveOptions{Back: undo}, i)
						lost := 1
						if late {
							lost = 2
						}
						m.powerCut(m.synced[max(len(m.synced)-lost, 0)])
						m.rules("the power cut")
						want, unit := moved, doctor.Unit
						if opts.Back {
							want, unit = before, oldUnit
						}
						if !opts.Back || m.exists(moveDir) {
							m.mustMove(opts)
						}
						m.runs(unit)
						m.audited()
						if d := diff(want, m.tree()); len(d) > 0 {
							t.Errorf("after the power cut: %q", d)
						}
					})
				}
			}
		}
	}
}

// TestMoveSyncBeforeForget: --back syncs once more right before it removes
// the mark file, also if a step after the last mark changes something one day.
func TestMoveSyncBeforeForget(t *testing.T) {
	m := newMovedHost(t)
	marked := 0
	if err := m.during(MoveOptions{Back: true}, "mark back keep", func() { marked = len(m.synced) }); err != nil {
		t.Fatal(err)
	}
	if len(m.synced) != marked+1 {
		t.Errorf("%d syncs after the last mark, not 1", len(m.synced)-marked)
	}
}

// follow does what the refusals after an old Ansible role say.
func (m *moveHost) follow(said string) {
	m.t.Helper()
	if strings.Contains(said, "systemctl disable --now "+oldUnit) {
		m.kill(oldUnit)
		m.remove(multiUser + "/" + oldUnit)
	}
	for _, p := range [][3]string{{oldEtc, etcDir, "broker.toml"}, {oldState, stateDir, "stores"}} {
		if m.isDir(p[0]) && m.isDir(p[1]) {
			m.kill(oldUnit) // it runs with the wrong folder
			if err := os.MkdirAll(m.Root+"/srv", 0o700); err != nil {
				m.t.Fatal(err)
			}
			for i, dir := range p[:2] {
				if !m.exists(dir + "/" + p[2]) {
					m.rename(dir, "/srv/other-"+strconv.Itoa(i))
				}
			}
		}
	}
	if u, found, _ := m.passwd(oldName); found && u.UID != m.RootUID {
		m.write("/etc/passwd", regexp.MustCompile(`(?m)^nodkey:.*\n`).ReplaceAllString(m.read("/etc/passwd"), ""), 0o644)
	}
	if g, found, _ := m.Host.group(oldName); found && g == 990 {
		m.write("/etc/group", strings.Replace(m.read("/etc/group"), "nodkey:x:990:\n", "", 1), 0o644)
	}
}

// TestMoveRole runs the old Ansible role after each single change, both
// ways. Then the move, or the way back, goes on, or it says what to do
// before it changes anything.
func TestMoveRole(t *testing.T) {
	ref := newMoveHost(t)
	before := ref.tree()
	forth := ref.mustMove(MoveOptions{})
	moved := ref.tree()
	back := ref.mustMove(MoveOptions{Back: true})
	for _, undo := range []bool{false, true} {
		changes := forth
		if undo {
			changes = back
		}
		for i := range 2 * len(changes) {
			what, follows := changes[i/2], i%2 == 1
			i /= 2
			for _, opts := range []MoveOptions{{}, {Back: true}} {
				if undo && !opts.Back {
					continue
				}
				t.Run(fmt.Sprintf("%t/%d %s/%t/%t", undo, i, what, opts.Back, follows), func(t *testing.T) {
					t.Parallel()
					m := newMoveHost(t)
					m.follows = follows
					if undo {
						m.mustMove(MoveOptions{})
					}
					_, _ = m.move(MoveOptions{Back: undo}, i)
					m.alone = false
					m.role()
					if len(m.brokers) > 1 {
						t.Fatal("the role made a second broker")
					}
					tree, running := m.tree(), len(m.brokers)
					if !m.exists(moveDir) && opts.Back {
						return // it is at nodkey
					}
					for round := 0; ; round++ {
						_, err := m.move(opts, -1)
						if err == nil {
							break
						}
						var refused MoveRefused
						if !errors.As(err, &refused) || round > 2 {
							t.Fatalf("Move(%+v): %v", opts, err)
						}
						for _, x := range refused {
							checkFix(t, x)
							if !slices.ContainsFunc([]string{"there is a user nodkey with the user ID 991", "there is a group nodkey with the group ID 990",
								oldEtc + " and " + etcDir + notAsLeft, oldState + " and " + stateDir + notAsLeft, "the unit of nodkey or a drop-in" + changedText,
								oldUnit + " runs, and the step "},
								func(s string) bool { return strings.HasPrefix(x.What, s) }) {
								t.Errorf("Move(%+v): %s", opts, x)
							}
						}
						if d := diff(tree, m.tree()); len(d) > 0 || len(m.brokers) != running {
							t.Fatalf("the refused move changed %q, and %d brokers run, not %d", d, len(m.brokers), running)
						}
						m.follow(err.Error())
						if strings.Contains(err.Error(), changedText) {
							m.mustMove(MoveOptions{Back: true}) // as it says
							m.current(oldUnit)
						}
						tree, running = m.tree(), len(m.brokers)
					}
					want, unit := moved, doctor.Unit
					if opts.Back {
						want, unit = before, oldUnit
					}
					m.current(unit)
					m.audited()
					if m.stateOf != m.RootUID {
						t.Errorf("the state folder belongs to the user ID %d", m.stateOf)
					}
					m.follow("") // a user that does not stand in the way
					m.remove("/srv")
					if d := diff(want, m.tree()); len(d) > 0 {
						t.Errorf("at the end: %q", d)
					}
				})
			}
		}
	}
}

// TestMoveLinkIsGone: the links with the old names are not there any more.
// The config still names the old paths, so the move makes them again.
func TestMoveLinkIsGone(t *testing.T) {
	want := newMovedHost(t).tree()
	for _, path := range []string{oldEtc, oldState} {
		m := newMoveHost(t)
		_, _ = m.move(MoveOptions{}, at(t, "mark move start"))
		m.remove(path)
		m.mustMove(MoveOptions{})
		m.runs(doctor.Unit)
		if d := diff(want, m.tree()); len(d) > 0 {
			t.Errorf("%s: %q", path, d)
		}
	}
}

// TestMoveCheckOnTheWayBack: --check names the way back, and only --back goes
// on from there.
func TestMoveCheckOnTheWayBack(t *testing.T) {
	m := newMovedHost(t)
	_, _ = m.move(MoveOptions{Back: true}, at(t, "mark move user")) // some change in the middle
	st, err := m.readMove()
	if err != nil || st.Phase != phaseBack {
		t.Fatalf("the mark is %+v, %v", st, err)
	}
	r, err := m.MoveCheck(nil)
	if err != nil || r.State != "A way back to nodkey stopped at the step "+st.Step+"." || len(r.Refusals) > 0 ||
		!strings.Contains(r.Next, "sealtap setup move --back goes on") {
		t.Errorf("--check: %+v, %v", r, err)
	}
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "--back") {
		t.Errorf("Move: %v", err)
	}
	m.mustMove(MoveOptions{Back: true})
}

// TestMoveOwnerNote: something gave the live files to another user, such as
// systemd 255 when it starts the old unit for a new user nodkey. The next
// start gives them back, and the move says so.
func TestMoveOwnerNote(t *testing.T) {
	m := newMovedHost(t)
	r, err := m.MoveCheck(nil)
	if all := strings.Join(append(r.Notes, m.said...), "\n"); err != nil || strings.Contains(all, "do not belong to") {
		t.Errorf("notes %q, %v", all, err)
	}
	uid := `"uid": ` + strconv.Itoa(os.Getuid())
	mark := m.read(moveMark)
	if !strings.Contains(mark, uid) {
		t.Fatalf("no %s in the mark file", uid)
	}
	m.write(moveMark, strings.Replace(mark, uid, `"uid": 4711`, 1), 0o600)
	r, err = m.MoveCheck(nil)
	if all := strings.Join(r.Notes, "\n"); err != nil || !strings.Contains(all, "the files in "+stateDir+" do not belong to the user of the broker") ||
		!strings.Contains(all, "systemctl restart "+doctor.Unit) {
		t.Errorf("notes %q, %v", all, err)
	}
}

// TestMoveRoleSaysAll: the old role ran, and systemd starts its unit again
// and again. --back names everything that stands in its way at once.
func TestMoveRoleSaysAll(t *testing.T) {
	m := newMoveHost(t)
	_, _ = m.move(MoveOptions{}, at(t, "mark move start"))
	m.alone = false
	m.role()
	for _, want := range []string{oldUnit + " runs, and the step folders", "there is a user nodkey with the user ID 991"} {
		m.refused(MoveOptions{Back: true}, want)
	}
}

// TestMoveKeepsEdits: a person changes a file of nodkey while the move waits
// for the old broker. The move stops, and --back keeps the change.
func TestMoveKeepsEdits(t *testing.T) {
	unit, dropIn := oldStockUnit(t)+"# edited\n", oldUnitPath+".d/local.conf"
	for name, edit := range map[string]struct{ path, text string }{
		"the unit": {oldUnitPath, unit}, "a drop-in": {dropIn, "[Service]\nMemoryMax=2G\n"}, "a new drop-in": {oldUnitPath + ".d/new.conf", "[Service]\nMemoryMax=3G\n"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveHost(t)
			m.onStop = func(string) { m.write(edit.path, edit.text, 0o600) }
			_, err := m.move(MoveOptions{}, -1)
			if err == nil || !strings.Contains(err.Error(), edit.path+changedText) || !strings.Contains(err.Error(), "No broker runs now") {
				t.Fatalf("Move: %v", err)
			}
			m.onStop = nil
			m.refused(MoveOptions{}, "changed after the move began")
			m.mustMove(MoveOptions{Back: true})
			m.runs(oldUnit)
			if got := m.read(edit.path); got != edit.text {
				t.Errorf("%s is %q", edit.path, got)
			}
		})
	}
	// Before the stop: then the broker goes on.
	m := newMoveHost(t)
	if err := m.during(MoveOptions{}, "mark move stop", func() { m.write(oldUnitPath, unit, 0o644) }); err == nil ||
		!strings.Contains(err.Error(), oldUnitPath+changedText) || strings.Contains(err.Error(), "No broker runs now") {
		t.Errorf("a change before the stop: %v", err)
	}
	m.runs(oldUnit)
	// systemd does not take the mask.
	m = newMoveHost(t)
	if err := m.during(MoveOptions{}, "masked "+oldUnit, func() { m.show[oldUnit+" LoadState"] = "loaded" }); err == nil ||
		!strings.Contains(err.Error(), "does not show nodkey.service as masked") || !m.isDir(oldState) {
		t.Errorf("no mask: %v", err)
	}
	// A drop-in that is removed in this time stays removed.
	m = newMoveHost(t)
	m.alone = false
	m.onStop = func(string) { m.remove(dropIn) }
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), dropIn+changedText) {
		t.Errorf("a removed drop-in: %v", err)
	}
	// A drop-in that becomes a link stays one.
	m = newMoveHost(t)
	m.alone = false
	m.onStop = func(string) { m.remove(dropIn); m.link("/dev/null", dropIn) }
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), dropIn+changedText) {
		t.Errorf("a drop-in that is a link: %v", err)
	}
	m.onStop = nil
	m.mustMove(MoveOptions{Back: true})
	if !m.isLink(dropIn, "/dev/null") {
		t.Error("--back replaced a link that a person made")
	}
	// Between the mask and the end of the step.
	m = newMoveHost(t)
	err := m.during(MoveOptions{}, "masked "+oldUnit, func() { m.write(dropIn, "x", 0o600) })
	if err == nil || !strings.Contains(err.Error(), dropIn+changedText) || m.read(dropIn) != "x" {
		t.Errorf("a drop-in after the mask: %v", err)
	}
}

// TestMoveKeepsNewEdits: a person changes the unit of sealtap while --back
// runs.
func TestMoveKeepsNewEdits(t *testing.T) {
	for _, path := range []string{unitPath, unitPath + ".d/local.conf", unitPath + ".d/new.conf"} {
		m := newMovedHost(t)
		m.alone = false
		marks := 0
		var err error
		m.after = func(what string) {
			if what == "mark back unit" {
				if marks++; marks == 2 { // --back has read the unit
					m.write(path, "[Service]\nMemoryMax=5G\n", 0o600)
				}
			}
		}
		err = m.Move(MoveOptions{Back: true}, func(string) {})
		m.after = nil
		if err == nil || !strings.Contains(err.Error(), path+" changed, or is new, since --back read the unit") {
			t.Fatalf("%s: %v", path, err)
		}
		if got := m.read(path); got != "[Service]\nMemoryMax=5G\n" {
			t.Errorf("%s is %q", path, got)
		}
		m.refused(MoveOptions{Back: true}, path+" changed, or is new, since --back read the unit")
		m.remove(path)
		m.mustMove(MoveOptions{Back: true})
		m.runs(oldUnit)
	}
	// A unit that a person masked has nothing to keep; another link has.
	m := newMovedHost(t)
	m.alone = false
	m.remove(unitPath)
	m.link("/opt/x", unitPath)
	m.refused(MoveOptions{Back: true}, unitPath+" is not a plain file")
	m.remove(unitPath)
	m.link("/dev/null", unitPath)
	m.kill(doctor.Unit)
	m.mustMove(MoveOptions{Back: true})
	if m.runs(oldUnit); m.read(oldUnitPath) != oldStockUnit(t) {
		t.Error("the old unit is not as before the move")
	}
}

// TestMoveKeepsUserUnit: the unit of sealtap ssh-agent, both ways, and the
// programs.
func TestMoveKeepsUserUnit(t *testing.T) {
	old, now := userUnitDir+"/"+oldUserUnit, userUnitDir+"/"+newUserUnit
	m := newClient(t)
	m.userUnit()
	for _, what := range []string{"mark move program", "wrote " + now} {
		if err := m.during(MoveOptions{}, what, func() { m.write(old, "edited", 0o644) }); err == nil || !strings.Contains(err.Error(), old+changedText) {
			t.Errorf("after %q: %v", what, err)
		}
		if m.read(old) != "edited" {
			t.Error("the change is lost")
		}
		m.refused(MoveOptions{}, old+" is new, or it changed")
		m.refused(MoveOptions{Back: true}, old+" is new, or it changed")
		m.write(old, oldUserUnitText, 0o644)
		m.mustMove(MoveOptions{Back: true})
	}
	m.mustMove(MoveOptions{})
	m.write(now, "edited", 0o644)
	m.refused(MoveOptions{Back: true}, now+" is new, or it changed")
	m.write(now, newUserUnitText, 0o644)
	m.write(old, "new", 0o644)
	m.refused(MoveOptions{Back: true}, old+" is new, or it changed")

	// The link that enables it.
	m = newClient(t)
	m.userUnit()
	link := userWantsDir + "/" + oldUserUnit
	if err := m.during(MoveOptions{}, "wrote "+now, func() { m.remove(link); m.link("/opt/x", link) }); err == nil || !strings.Contains(err.Error(), link+changedText) {
		t.Errorf("another link: %v", err)
	}
	m.refused(MoveOptions{}, link+" is not the link that was there")

	// The program of nodkey.
	m = newClient(t)
	err := m.during(MoveOptions{}, "mark move program", func() { m.write(oldBinary, "nodkey 0.13.0\n", 0o755) })
	if err == nil || !strings.Contains(err.Error(), oldBinary+" changed after the move began") || m.read(oldBinary) != "nodkey 0.13.0\n" {
		t.Errorf("another program: %v", err)
	}
}

// TestMoveForeignUnit: a file at the place of the new unit is never
// replaced.
func TestMoveForeignUnit(t *testing.T) {
	for _, path := range []string{unitPath, unitPath + ".d/local.conf", unitPath + ".d/new.conf"} {
		m := newMoveHost(t)
		m.alone = false
		err := m.during(MoveOptions{}, "renamed the group", func() { m.write(path, "[Service]\nMemoryMax=9G\n", 0o600) })
		if err == nil {
			t.Errorf("%s: the move goes on", path)
		}
		if m.read(path) != "[Service]\nMemoryMax=9G\n" {
			t.Errorf("%s was replaced", path)
		}
		m.runs("")
		m.refused(MoveOptions{}, path+" is ")
		m.refused(MoveOptions{Back: true}, path+" is ")
		m.remove(path)
		m.mustMove(MoveOptions{})
		m.runs(doctor.Unit)
	}
}

// TestMoveSettings: systemd shows another value for one setting of the new
// unit. No broker starts, whichever it is.
func TestMoveSettings(t *testing.T) {
	for _, key := range []string{"ExecStart", "ExecStartPre", "LoadCredential", "LoadCredentialEncrypted", "SetCredential", "LogLevelMax", "LogFilterPatterns",
		"ProtectSystem", "MemoryMax", "MemorySwapMax", "LimitCORE", "User", "SystemCallFilter", "Environment", "UMask", "StateDirectoryMode", "LogRateLimitIntervalUSec"} {
		if !slices.Contains(sandboxSettings, key) {
			t.Errorf("the move does not compare %s", key)
		}
	}
	for _, key := range sandboxSettings {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			m := newMoveHost(t)
			m.show[doctor.Unit+" "+key] = "other"
			_, err := m.move(MoveOptions{}, -1)
			if err == nil || !strings.Contains(err.Error(), "for these settings of sealtap.service than for nodkey.service: "+key) || strings.Contains(err.Error(), "other;") {
				t.Fatalf("Move: %v", err)
			}
			if m.exists(unitPath) {
				t.Error("the unit stays")
			}
			m.runs("")
		})
	}
}

// TestMoveDropIns: systemd has other drop-ins for the new unit than those
// that the move made.
func TestMoveDropIns(t *testing.T) {
	const text = "[Unit]\nDescription=x\n" // it changes no setting that the move compares
	for _, dir := range []string{"/run/systemd/system", "/usr/lib/systemd/system"} {
		path := dir + "/" + doctor.Unit + ".d/x.conf"
		m := newMoveHost(t)
		m.write(path, text, 0o644)
		m.reload()
		m.refused(MoveOptions{}, dir+"/"+doctor.Unit+".d is there already")
		m.runs(oldUnit)
		m.remove(dir + "/" + doctor.Unit + ".d")
		m.reload()
		err := m.during(MoveOptions{}, "renamed the group", func() { m.write(path, text, 0o644) })
		if err == nil || !strings.Contains(err.Error(), "other drop-ins for sealtap.service than the move made") || m.exists(unitPath) {
			t.Errorf("%s: %v", path, err)
		}
		m.runs("")
		m.remove(dir + "/" + doctor.Unit + ".d")
		m.mustMove(MoveOptions{})
	}
	// One that does not get loaded.
	m := newMoveHost(t)
	m.show[doctor.Unit+" DropInPaths"] = ""
	if _, err := m.move(MoveOptions{}, -1); err == nil || !strings.Contains(err.Error(), "other drop-ins") {
		t.Errorf("a lost drop-in: %v", err)
	}
	// A drop-in for every service is the same for both.
	m = newMoveHost(t)
	m.write("/usr/lib/systemd/system/service.d/10-all.conf", text, 0o644)
	m.reload()
	m.mustMove(MoveOptions{})
	m.runs(doctor.Unit)
}

// TestMoveReady: the unit is active, but the broker that answers is not the
// one that the move started with its config.
func TestMoveReady(t *testing.T) {
	for name, set := range map[string]func(m *moveHost, b *fakeBroker){
		"another program":    func(_ *moveHost, b *fakeBroker) { b.exe = "/opt/sealtap" },
		"the old program":    func(_ *moveHost, b *fakeBroker) { b.exe = oldBinary },
		"another config":     func(m *moveHost, _ *fakeBroker) { m.statusConfig = "listen other\n" },
		"another process ID": func(m *moveHost, _ *fakeBroker) { m.statusPID = 7 },
		"a refused reload":   func(m *moveHost, _ *fakeBroker) { m.statusResult = "refused" },
	} {
		m := newMoveHost(t)
		err := m.during(MoveOptions{}, "started "+doctor.Unit, func() { set(m, m.brokers[doctor.Unit]) })
		if err == nil || !strings.Contains(err.Error(), doctor.Unit+" did not get ready") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestMoveAuditAtTheEnd: the log or the journal is broken after the start of
// the new broker. The move says so, and is not done.
func TestMoveAuditAtTheEnd(t *testing.T) {
	for name, change := range map[string]func(m *moveHost){
		"the log changed": func(m *moveHost) {
			m.write(oldAuditLog, strings.Replace(m.read(oldAuditLog), "0.15.0", "0.15.1", 1), 0o600)
		},
		"an anchor changed": func(m *moveHost) {
			i := slices.IndexFunc(m.order, func(l string) bool { return strings.Contains(l, "audit anchor 1:") })
			m.order[i] = strings.Replace(m.order[i], "anchor 1:", "anchor 1:0", 1)
			m.order[i] = regexp.MustCompile(`(1:[0-9a-f]{64})[0-9a-f]`).ReplaceAllString(m.order[i], "$1")
		},
	} {
		m := newMoveHost(t)
		err := m.during(MoveOptions{}, "started "+doctor.Unit, func() { change(m) })
		if err == nil || !strings.Contains(err.Error(), "does not pass its check") || !strings.Contains(err.Error(), "stopped at the step start") {
			t.Errorf("%s: %v", name, err)
		}
		if st, rerr := m.readMove(); rerr != nil || st.Phase != phaseMove {
			t.Errorf("%s: the mark is %+v, %v", name, st, rerr)
		}
	}
}

// TestMoveCopiesChanged: no copy is used without a check of its hash.
func TestMoveCopiesChanged(t *testing.T) {
	kept := func(m *moveHost, name string) string {
		m.t.Helper()
		names, err := m.dirNames(keptDir)
		i := slices.IndexFunc(names, func(n string) bool { return strings.HasSuffix(n, "-"+name) })
		if err != nil || i < 0 {
			m.t.Fatalf("no copy of %s in %q, %v", name, names, err)
		}
		return keptDir + "/" + names[i]
	}
	for _, tt := range []struct {
		name, copy, after string
		back              bool
	}{
		{"the new unit", oldUnit, "renamed the group", false},
		{"a new drop-in", "local.conf", "renamed the group", false},
		{"the old unit", oldUnit, "mark back stop", true},
		{"an old drop-in", "local.conf", "mark back stop", true},
		{"the old program", oldName, "mark back program", true},
	} {
		m := newMoveHost(t)
		if tt.back {
			m.mustMove(MoveOptions{})
		}
		var path, was string
		err := m.during(MoveOptions{Back: tt.back}, tt.after, func() {
			path = kept(m, tt.copy)
			was = m.read(path)
			m.write(path, was+"# changed\n", 0o600)
		})
		if err == nil || !strings.Contains(err.Error(), "the copy "+path+" of ") {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		m.refused(MoveOptions{Back: tt.back}, "the copy "+path+" of ")
		m.write(path, was, 0o600)
		m.mustMove(MoveOptions{Back: tt.back})
	}
}

// TestMoveKeepReadsAgain: a file that changes between the check of the move
// and its copy stops the move while nodkey still runs.
func TestMoveKeepReadsAgain(t *testing.T) {
	for _, path := range []string{oldBinary, oldUnitPath, oldUnitPath + ".d/local.conf"} {
		m := newMoveHost(t)
		was := m.read(path)
		fi, err := os.Stat(m.Root + path)
		if err != nil {
			t.Fatal(err)
		}
		mode := fi.Mode().Perm()
		err = m.during(MoveOptions{}, "made "+keptDir, func() { m.write(path, was+"# changed\n", mode) })
		if err == nil || !strings.Contains(err.Error(), "the copy of "+path+" is not the file") || strings.Contains(err.Error(), "No broker runs now") {
			t.Errorf("%s: %v", path, err)
		}
		m.runs(oldUnit)
		m.write(path, was, mode)
		m.mustMove(MoveOptions{})
	}
}

// TestMoveAccountsAtTheEnd: the move reads the user and the group again after
// usermod and groupmod, and stops when they are not those of the files.
func TestMoveAccountsAtTheEnd(t *testing.T) {
	for name, change := range map[string]func(m *moveHost) error{
		"user ID":  func(m *moveHost) error { return m.account("/etc/passwd", userName, func(f []string) { f[2] = "4711" }) },
		"group":    func(m *moveHost) error { return m.account("/etc/passwd", userName, func(f []string) { f[3] = "4711" }) },
		"home":     func(m *moveHost) error { return m.account("/etc/passwd", userName, func(f []string) { f[5] = "/" }) },
		"group ID": func(m *moveHost) error { return m.account("/etc/group", userName, func(f []string) { f[2] = "4711" }) },
	} {
		m := newMoveHost(t)
		err := m.during(MoveOptions{}, "renamed the group", func() {
			if err := change(m); err != nil {
				t.Fatal(err)
			}
		})
		if err == nil || !strings.Contains(err.Error(), "the user or the group sealtap does not have the user ID") || m.exists(unitPath) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestMoveCopiesLost: the copies are gone after the program became a link.
// Then the move does not begin again: it would call this machine done, and
// nobody could go back.
func TestMoveCopiesLost(t *testing.T) {
	m := newClient(t)
	if _, err := m.move(MoveOptions{}, slices.Index(newClient(t).mustMove(MoveOptions{}), "linked "+oldBinary)); err != nil {
		t.Fatal(err)
	}
	m.remove(keptDir)
	for _, opts := range []MoveOptions{{}, {Back: true}} {
		m.refused(opts, "the copy "+keptDir+"/0-nodkey of "+oldBinary+" is not there")
	}
}

// TestMoveLeftProcess: a process of the user is left when its broker is off.
// Nothing gets a new name while it can write.
func TestMoveLeftProcess(t *testing.T) {
	left := func(m *moveHost) {
		m.procs = []Process{{PID: 88, UID: m.RootUID, Exe: "/opt/bws", Cgroup: "0::/system.slice/nodkey.service"}}
	}
	m := newMoveHost(t)
	for _, step := range []string{"masked " + oldUnit, "mark move folders", "mark move user"} {
		m.procs = nil
		err := m.during(MoveOptions{}, step, func() { left(m) })
		if err == nil || !strings.Contains(err.Error(), "processes of the broker's user still run: 88") {
			t.Errorf("after %q: %v", step, err)
		}
		if last := m.changes[len(m.changes)-1]; last != step && last != "reloaded" {
			t.Errorf("after %q, the move did %q", step, last)
		}
		m.procs = nil
		m.mustMove(MoveOptions{Back: true})
	}
	for _, step := range []string{"stopping " + doctor.Unit, "mark back user", "mark back folders"} {
		m.mustMove(MoveOptions{})
		err := m.during(MoveOptions{Back: true}, step, func() { left(m) })
		if err == nil || !strings.Contains(err.Error(), "processes of the broker's user still run: 88") {
			t.Errorf("--back, after %q: %v", step, err)
		}
		if last := m.changes[len(m.changes)-1]; last != step && last != "disabled "+doctor.Unit {
			t.Errorf("after %q, --back did %q", step, last)
		}
		m.procs = nil
		m.mustMove(MoveOptions{Back: true})
	}
}

// TestMoveMarkNotWritten: the mark cannot be written while no broker runs.
// The error says that no request is answered.
func TestMoveMarkNotWritten(t *testing.T) {
	m := newMoveHost(t)
	m.alone = false
	err := m.during(MoveOptions{}, "masked "+oldUnit, func() { m.chmod(moveDir, 0o500) })
	m.chmod(moveDir, 0o700)
	if err == nil || !strings.Contains(err.Error(), "cannot write "+moveMark) || !strings.Contains(err.Error(), "the move stopped at the step stop") ||
		!strings.Contains(err.Error(), "No broker runs now: every request is refused until then") {
		t.Errorf("Move: %v", err)
	}
	m.mustMove(MoveOptions{})
	err = m.during(MoveOptions{Back: true}, "stopping "+doctor.Unit, func() { m.chmod(moveDir, 0o500) })
	m.chmod(moveDir, 0o700)
	if err == nil || !strings.Contains(err.Error(), "the move stopped at the step start") || !strings.Contains(err.Error(), "No broker runs now") {
		t.Errorf("--back: %v", err)
	}
	m.mustMove(MoveOptions{Back: true})
}

// inTheWay are things that stand in the way of a move that goes on, and of
// the way back. All of them must be found before anything changes.
func inTheWay() map[string]struct {
	set  func(m *moveHost)
	want string
} {
	type way = struct {
		set  func(m *moveHost)
		want string
	}
	return map[string]way{
		"another sealtap": {func(m *moveHost) { m.write(binaryPath, "sealtap 0.17.0\n", 0o755) }, "is not the sealtap 0.16.0 that runs now"},
		"pullgate": {func(m *moveHost) {
			m.write("/etc/pullgate/broker.toml", "[commands]\napply = [\"/etc/pullgate-recipes/nodkey-broker/apply.sh\"]\n", 0o644)
		}, "the pullgate instance broker is active"},
		"a process of the user": {func(m *moveHost) { m.procs = []Process{{PID: 77, UID: m.RootUID, Cgroup: "0::/user.slice"}} }, "the process 77 runs as the user of the broker"},
		"processes that cannot be read": {func(m *moveHost) {
			m.MoveEnv.Processes = func() ([]Process, error) { return nil, errors.New("no") }
		}, "cannot read the processes"},
		"a config that does not load": {func(m *moveHost) {
			m.Doctor.ReadConfig = func(string) (*config.Broker, error) { return nil, errors.New("made-up error") }
		}, "the config does not load, so no broker would start: made-up error"},
		"no usermod":            {func(m *moveHost) { m.fail["usermod --help"] = true }, "the program usermod is not there"},
		"no systemd":            {func(m *moveHost) { m.remove("/run/systemd") }, "systemd does not run"},
		"another account tool":  {func(m *moveHost) { m.write("/etc/passwd.lock", "1", 0o600) }, "/etc/passwd.lock is there"},
		"a copy that changed":   {func(m *moveHost) { m.write(keptDir+"/1-nodkey.service", "x", 0o600) }, "the copy " + keptDir + "/1-nodkey.service of "},
		"a program of a person": {func(m *moveHost) { m.remove(oldBinary); m.write(oldBinary, "nodkey 9\n", 0o755) }, oldBinary + " is another program"},
	}
}

func TestMoveGoOnRefuses(t *testing.T) {
	more := map[string]struct {
		set  func(m *moveHost)
		want string
	}{
		"a new user nodkey": {func(m *moveHost) {
			m.write("/etc/passwd", regexp.MustCompile(`(?m)^nodkey:x:[0-9]+`).ReplaceAllString(m.read("/etc/passwd"), "nodkey:x:991"), 0o644)
		}, "/etc/passwd has no user nodkey or sealtap with the user ID"},
		"a new group nodkey": {func(m *moveHost) { m.write("/etc/group", "nodkey:x:990:\n", 0o644) }, "/etc/group has no group nodkey or sealtap with the group ID"},
		"a user sealtap":     {func(m *moveHost) { m.write("/etc/passwd", m.read("/etc/passwd")+"sealtap:x:5:5::/:/x\n", 0o644) }, "there is a user sealtap with the user ID 5"},
		"a group sealtap":    {func(m *moveHost) { m.write("/etc/group", m.read("/etc/group")+"sealtap:x:5:\n", 0o644) }, "there is a group sealtap with the group ID 5"},
		"both config folders": {func(m *moveHost) {
			m.remove(oldEtc) // the link
			m.write(oldEtc+"/broker.toml", brokerConfig, 0o644)
		}, oldEtc + " and " + etcDir + notAsLeft},
		"the unit of a person":    {func(m *moveHost) { m.write(unitPath, "x", 0o644) }, unitPath + " is there, and the move did not write it so"},
		"a drop-in of a person":   {func(m *moveHost) { m.write(unitPath+".d/x.conf", "x", 0o644) }, unitPath + ".d/x.conf is new, or it changed"},
		"a unit in another place": {func(m *moveHost) { m.write("/run/systemd/system/"+doctor.Unit, "x", 0o644) }, "/run/systemd/system/sealtap.service is there already"},
		"a new old drop-in":       {func(m *moveHost) { m.write(oldUnitPath+".d/x.conf", "x", 0o644) }, oldUnitPath + ".d/x.conf"},
	}
	for name, tt := range inTheWay() {
		more[name] = tt
	}
	for name, tt := range more {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMoveHost(t)
			_, _ = m.move(MoveOptions{}, at(t, "linked "+oldEtc))
			m.alone = false
			tt.set(m)
			m.refused(MoveOptions{}, tt.want)
			m.runs("")
		})
	}
}

// TestMoveBackRefusesFirst: --back finds what stands in its way while
// sealtap still runs.
func TestMoveBackRefusesFirst(t *testing.T) {
	more := map[string]struct {
		set  func(m *moveHost)
		want string
	}{
		"a new user nodkey": {func(m *moveHost) {
			m.write("/etc/passwd", m.read("/etc/passwd")+"nodkey:x:991:990::/var/lib/nodkey:/x\n", 0o644)
		}, "there is a user nodkey with the user ID 991, and the files of the broker belong to the user ID "},
		"a new group nodkey": {func(m *moveHost) { m.write("/etc/group", m.read("/etc/group")+"nodkey:x:990:\n", 0o644) }, "there is a group nodkey with the group ID 990"},
		"the user is gone": {func(m *moveHost) {
			m.write("/etc/passwd", regexp.MustCompile(`(?m)^sealtap:.*\n`).ReplaceAllString(m.read("/etc/passwd"), ""), 0o644)
		}, "/etc/passwd has no user sealtap or nodkey"},
		"a new state folder": {func(m *moveHost) {
			m.remove(oldState)
			m.write(oldState+"/x", "x", 0o600)
		}, oldState + " and " + stateDir + notAsLeft},
		"a unit of nodkey": {func(m *moveHost) {
			m.remove(oldUnitPath)
			m.write(oldUnitPath, oldStockUnit(m.t)+"# x\n", 0o644)
		}, "something put " + oldUnitPath + " there"},
		"a drop-in of nodkey":        {func(m *moveHost) { m.write(oldUnitPath+".d/x.conf", "x", 0o644) }, oldUnitPath + ".d/x.conf is new"},
		"a drop-in that is a folder": {func(m *moveHost) { m.write(unitPath+".d/x.old/y", "x", 0o644) }, unitPath + ".d/x.old is not a plain file"},
	}
	for name, tt := range inTheWay() {
		if name != "another sealtap" { // the way back does not start it
			more[name] = tt
		}
	}
	for name, tt := range more {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMovedHost(t)
			m.alone = false
			tt.set(m)
			m.refused(MoveOptions{Back: true}, tt.want)
			m.runs(doctor.Unit)
		})
	}
}

// TestMoveAcceptedAgain: a move that stopped in its first step goes on with
// the gaps that the person accepted.
func TestMoveAcceptedAgain(t *testing.T) {
	m := newMoveHost(t)
	head := m.cut()
	_, _ = m.move(MoveOptions{Accept: []audit.Anchor{head}}, at(t, "kept "+oldBinary))
	if r, err := m.MoveCheck(nil); err != nil || len(r.Refusals) > 0 {
		t.Errorf("MoveCheck: %+v, %v", r, err)
	}
	m.mustMove(MoveOptions{})
	m.runs(doctor.Unit)
}

// TestMoveLeavesFiles: --back does not remove a file in the folder of the
// move that is not its own.
func TestMoveLeavesFiles(t *testing.T) {
	m := newMovedHost(t)
	m.write(moveDir+"/notes.txt", "x", 0o600)
	m.mustMove(MoveOptions{Back: true})
	if m.read(moveDir+"/notes.txt") != "x" || m.exists(moveMark) || !strings.Contains(strings.Join(m.said, "\n"), moveDir+" stays") {
		t.Errorf("said %q", m.said)
	}
	m.runs(oldUnit)
}

// TestMarkNotReadable: without root, nobody can say whether a move is
// finished. No text names --back, which would undo a finished one.
func TestMarkNotReadable(t *testing.T) {
	m := newMovedHost(t)
	m.chmod(moveDir, 0)
	defer m.chmod(moveDir, 0o700)
	s := m.MoveStep()
	if s == nil || s.Fix != "run this as root" || !strings.Contains(s.Detail, "cannot read "+moveMark) || strings.Contains(s.Detail+s.Fix, "back") {
		t.Errorf("MoveStep = %+v", s)
	}
	if p := m.MoveProblem(); p == nil || p.Fix != "run this as root" {
		t.Errorf("MoveProblem = %+v", p)
	}
	if _, err := m.MoveCheck(nil); err == nil || !strings.Contains(err.Error(), "run this as root") {
		t.Errorf("MoveCheck: %v", err)
	}
	m.chmod(moveDir, 0o700)
	m.write(moveMark, "{", 0o600)
	if s := m.MoveStep(); s == nil || !strings.HasPrefix(s.Fix, "use the sealtap that began the move") || strings.Contains(s.Fix, "back") {
		t.Errorf("a broken mark: %+v", s)
	}
}

// TestOldFolderIsBack: a folder of nodkey is there again, or the live one is
// not where it should be.
func TestOldFolderIsBack(t *testing.T) {
	m := newMovedHost(t)
	m.remove(oldEtc)
	m.write(oldEtc+"/broker.toml", "x", 0o644)
	s := m.MoveStep()
	checkStep(t, s)
	if !strings.Contains(s.Fix, "ln -s sealtap "+oldEtc) || strings.Contains(s.Fix, "systemctl mask") {
		t.Errorf("MoveStep = %+v", s)
	}
	m.rename(etcDir, "/etc/elsewhere")
	s = m.MoveStep()
	checkStep(t, s)
	if !strings.Contains(s.Fix, oldEtc+" can have the live files") || strings.Contains(s.Fix, "away") {
		t.Errorf("MoveStep = %+v", s)
	}
	// All three are there again.
	m = newMovedHost(t)
	for _, path := range []string{oldEtc, oldState, oldUnitPath} {
		m.remove(path)
	}
	m.write(oldEtc+"/x", "x", 0o644)
	m.write(oldState+"/x", "x", 0o644)
	m.write(oldUnitPath, "x", 0o644)
	checkStep(t, m.MoveStep())
}

// TestMoveBothBrokers: a broker of sealtap ran next to the one of nodkey. No
// fix takes one of them away.
func TestMoveBothBrokers(t *testing.T) {
	m := newMoveHost(t)
	m.write(etcDir+"/broker.toml", "x", 0o644)
	m.write(stateDir+"/audit.jsonl", "x", 0o600)
	m.write("/etc/passwd", m.read("/etc/passwd")+"sealtap:x:9:9::/:/bin/sh\n", 0o644)
	r, err := m.MoveCheck(nil)
	if err != nil || len(r.Refusals) != 3 {
		t.Fatalf("MoveCheck: %+v, %v", r, err)
	}
	for _, x := range r.Refusals {
		if !strings.Contains(x.Fix, "Remove nothing") || strings.Contains(x.Fix, "userdel") {
			t.Errorf("%q has the fix %q", x.What, x.Fix)
		}
	}
}

// TestMoveNoteNewUser: the user that an old role made is named at the end.
func TestMoveNoteNewUser(t *testing.T) {
	m := newMovedHost(t)
	if all := strings.Join(m.said, "\n"); strings.Contains(all, "userdel") {
		t.Errorf("said %q", all)
	}
	m.write("/etc/passwd", m.read("/etc/passwd")+"nodkey:x:991:990::/var/lib/nodkey:/x\n", 0o644)
	r, err := m.MoveCheck(nil)
	if all := strings.Join(r.Notes, "\n"); err != nil || !strings.Contains(all, "there is a user nodkey again") || !strings.Contains(all, "never with -r") {
		t.Errorf("notes %q, %v", all, err)
	}
}
