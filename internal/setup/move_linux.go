package setup

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/doctor"
)

// maxProgram is the most bytes of a program that the move copies.
const maxProgram = 1 << 30

// moveStepDef is one step of the move. Each of do and undo looks at what is
// there and does only what is left, so it can run again after a stop.
type moveStepDef struct {
	name     string
	broker   bool // only a broker host has it
	do, undo func(*mover) error
}

// The numbers of the steps in moveSteps.
const (
	stepKeep = iota
	stepStop
	stepMask
	stepAudit
	stepFolders
	stepUser
	stepUnit
	stepStart
	stepProgram
	stepsDone // the mark is behind the last step
)

// moveSteps returns the steps of the move (DESIGN.md section 15). --back
// goes through them in the reverse order.
func moveSteps() []moveStepDef {
	return []moveStepDef{
		stepKeep:    {name: "keep", do: (*mover).keep, undo: (*mover).forget},
		stepStop:    {name: "stop", broker: true, do: (*mover).stopOld, undo: (*mover).startOld},
		stepMask:    {name: "mask", broker: true, do: (*mover).maskOld, undo: (*mover).unmaskOld},
		stepAudit:   {name: "audit", broker: true, do: (*mover).checkAudit, undo: func(*mover) error { return nil }},
		stepFolders: {name: "folders", broker: true, do: (*mover).moveFolders, undo: (*mover).moveFoldersBack},
		stepUser:    {name: "user", broker: true, do: (*mover).renameUser, undo: (*mover).renameUserBack},
		stepUnit:    {name: "unit", broker: true, do: (*mover).writeUnit, undo: (*mover).removeUnit},
		stepStart:   {name: "start", broker: true, do: (*mover).startNew, undo: (*mover).stopNew},
		stepProgram: {name: "program", do: (*mover).linkProgram, undo: (*mover).putProgramBack},
	}
}

// stepNumber returns the number of a step, or -1.
func stepNumber(name string) int {
	return slices.IndexFunc(moveSteps(), func(s moveStepDef) bool { return s.name == name })
}

// mover is one run of the move, or of the way back.
type mover struct {
	h     *Host
	st    *moveState
	say   func(string)
	lock  *os.File // the lock of the setup, for usermod and groupmod
	disks []*os.File
	began int  // the step with which this run began
	heads bool // this run has --accept-open
}

// did is called after each change, so that a test can stop the move there.
func (h *Host) did(what string) {
	if h.changed != nil {
		h.changed(what)
	}
}

// Move makes the move, or with opts.Back the way back, or goes on with one
// that stopped. It calls say for each thing that it did, and for what the
// person must do. When something stands in the way, the error is a
// MoveRefused, and nothing changed.
func (h *Host) Move(opts MoveOptions, say func(string)) error {
	lock, err := h.lock()
	if err != nil {
		return err
	}
	defer closeAll([]*os.File{lock}) // also when usermod still has it
	// Nobody else changes the broker while the move runs.
	locks, refused := h.takeLocks(true)
	defer func() { closeAll(locks) }()
	if len(refused) > 0 {
		return MoveRefused(refused)
	}
	st, err := h.readMove()
	if err != nil && !errors.Is(err, errNoMove) {
		return err
	}
	m := &mover{h: h, st: st, say: say, lock: lock}
	defer func() { closeAll(m.disks) }()
	if err := m.openDisks(); err != nil {
		return err
	}
	if opts.Back {
		return m.back()
	}
	return m.forward(opts.Accept)
}

func closeAll(files []*os.File) {
	for _, f := range files {
		// A close alone frees a lock later, when another program looks at the
		// files of this one in /proc just now, such as fuser.
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}

func (m *mover) forward(accept []audit.Anchor) error {
	at := stepKeep
	switch {
	case m.st == nil, m.nothingChanged():
		// Nothing changed yet: begin, and look at everything again.
		if m.st != nil {
			m.st.accept(accept)
			accept = m.accepted()
		}
		st, report := m.h.lookAtMove(accept)
		if len(report.Refusals) > 0 {
			return MoveRefused(report.Refusals)
		}
		if st == nil {
			m.say(report.State)
			return nil
		}
		if m.st != nil {
			st.Temp = m.st.Temp // to remove what that try left
		}
		m.st = st
	case m.st.Phase == phaseMoved:
		if s := m.h.MoveStep(); s != nil {
			return errors.New(s.Detail + "; fix: " + s.Fix)
		}
		m.say("There is nothing to do: this machine was moved from nodkey to sealtap already")
		return nil
	default:
		m.st.accept(accept)
		m.heads = len(accept) > 0
		var refused []Refusal
		if at, refused = m.look(false); len(refused) > 0 {
			return MoveRefused(refused)
		}
		m.say("The move stopped at the step " + m.st.Step + ". It goes on from there.")
	}
	m.removeTemps()
	for i, s := range moveSteps() {
		if i < at || s.broker && m.st.Kind != kindBroker {
			continue
		}
		if err := m.run(i, false); err != nil {
			return err
		}
	}
	m.st.Phase, m.st.Step = phaseMoved, ""
	if err := m.save(); err != nil {
		m.st.Phase, m.st.Step = phaseMove, moveSteps()[stepProgram].name
		return m.stopped(err)
	}
	m.say("The move is done. " + goBackText)
	for _, n := range m.h.moveNotes(m.st) {
		m.say("Note: " + n)
	}
	return nil
}

// nothingChanged reports whether a move stopped before it changed anything
// but its own folder.
func (m *mover) nothingChanged() bool {
	return m.st.Phase == phaseMove && m.st.Step == moveSteps()[stepKeep].name
}

func (m *mover) back() error {
	if m.st == nil {
		if m.h.isDir(moveDir) && (len(m.h.nodkeyTraces()) > 0 || m.h.isPlain(oldBinary)) {
			// It stopped before its first mark, or after its last one.
			if err := m.forget(); err != nil {
				return err
			}
			m.say("This machine is at nodkey: the move did not change anything, or it was undone")
			return nil
		}
		return errors.New("there is no move to undo on this machine: " + moveMark + " is not there")
	}
	at, refused := m.look(true)
	if len(refused) > 0 {
		return MoveRefused(refused)
	}
	m.removeTemps()
	for i, s := range slices.Backward(moveSteps()) {
		if i > at || s.broker && m.st.Kind != kindBroker {
			continue
		}
		if err := m.run(i, true); err != nil {
			return err
		}
	}
	m.say("This machine is back at nodkey, as before the move. sealtap stays next to it, at " + binaryPath)
	if m.st.Kind == kindBroker {
		m.say("The audit log has entries of both now. To check it: journalctl -u nodkey -u sealtap -o cat | " +
			"nodkey audit verify FILE --anchors -")
		if note := m.h.firewallNote(oldName); note != "" {
			m.say("Note: " + note)
		}
	}
	return nil
}

// run writes the mark, and makes the step i, or undoes it. A run that goes on
// can begin with a step before the one of the mark, to start the broker again.
// The mark stays then: it says which files changed, and they are as they were.
func (m *mover) run(i int, back bool) error {
	s := moveSteps()[i]
	was := *m.st
	do := s.do
	m.st.Phase = phaseMove
	if back {
		do, m.st.Phase = s.undo, phaseBack
	}
	if pos := stepNumber(m.st.Step); pos < 0 || back && i < pos || !back && i > pos {
		m.st.Step = s.name
	}
	if err := m.save(); err != nil {
		m.st.Phase, m.st.Step = was.Phase, was.Step
		return m.stopped(err)
	}
	if err := do(m); err != nil {
		return m.stopped(err)
	}
	return nil
}

// goBackText says how long the way back is open.
const goBackText = "To undo it, as root: sealtap setup move --back. When you are sure that you will not go back, remove " +
	moveDir + " as root: it holds the copies of the old files."

// stopped is the error of a step that failed after the move began.
func (m *mover) stopped(err error) error {
	where := "; the move stopped at the step " + m.st.Step + ". Run the same command again to go on, or sealtap setup move --back to undo it"
	if m.st.Phase == phaseBack {
		where = "; the way back stopped at the step " + m.st.Step + ". Run the same command again to go on, or sealtap setup move to go to sealtap"
	}
	if m.st.Step == "" { // --back changed nothing yet
		where = ". Nothing was changed"
	}
	if m.st.Kind == kindBroker && !m.h.hasBroker(oldUnit) && !m.h.hasBroker(doctor.Unit) {
		where += ". No broker runs now: every request is refused until then"
	}
	return fmt.Errorf("%w%s", err, where)
}

// The disks. The mark stands for all the steps before it, so their changes
// must be on the disk first: programs such as usermod and systemctl do not
// sync every folder that they change, and /var can be another file system
// than /etc.

// syncfs is the number of the system call, which the package syscall does not
// have for amd64.
var syncfs = map[string]uintptr{"amd64": 306, "arm64": 267}

// openDisks opens a folder of each file system that the move changes. syncfs
// reports an error of the disk only from the time when its file was opened.
func (m *mover) openDisks() error {
	for _, dir := range []string{"/etc", filepath.Dir(unitPath), userUnitDir, filepath.Dir(oldBinary), filepath.Dir(moveDir)} {
		f, err := os.Open(m.h.Root + dir) //nolint:gosec // G304: a fixed path.
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.New("cannot open the folder " + dir + "; run this as root")
		}
		m.disks = append(m.disks, f)
	}
	return nil
}

// sync writes every change of the files to the disks, and fails when one of
// them could not be written.
func (m *mover) sync() error {
	for _, f := range m.disks {
		err := errors.New("this program does not know how to sync the disks on " + runtime.GOARCH)
		if number := syncfs[runtime.GOARCH]; number != 0 {
			_, _, errno := syscall.Syscall(number, f.Fd(), 0, 0)
			if err = nil; errno != 0 {
				err = errno
			}
		}
		if err == nil && m.h.synced != nil {
			err = m.h.synced(strings.TrimPrefix(f.Name(), m.h.Root))
		}
		if err != nil {
			return errors.New("the disk of " + strings.TrimPrefix(f.Name(), m.h.Root) + " did not take a change: " + err.Error() +
				"; as root, see dmesg and the free space, and restart the machine before you go on, so that you see what is on the disk")
		}
	}
	return nil
}

// save writes the mark file, before each step.
func (m *mover) save() error {
	if err := m.sync(); err != nil {
		return err
	}
	if !m.h.exists(moveDir) {
		if err := os.Mkdir(m.h.Root+moveDir, 0o700); err != nil || syncDir(filepath.Dir(m.h.Root+moveDir)) != nil {
			return errors.New("cannot make " + moveDir + "; check /var/lib and the free space as root")
		}
		m.h.did("made " + moveDir)
	}
	data, err := markOf(m.st)
	if err != nil {
		return err
	}
	if _, err := m.put(moveMark, strings.NewReader(string(data)), 0o600, ownGroup()); err != nil {
		return err
	}
	m.h.did("mark " + m.st.Phase + " " + m.st.Step)
	return nil
}

// markOf returns the content of the mark file. It must not be larger than
// what readMove reads.
func markOf(st *moveState) ([]byte, error) {
	data, err := json.MarshalIndent(st, "", " ")
	if err == nil && len(data) > maxConfig {
		err = errors.New("the mark file would be too large")
	}
	return append(data, '\n'), err
}

func newTemp() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // it never fails
	return tempName + hex.EncodeToString(b)
}

// temp returns the name of the file in dir that the move writes before it
// gives it its name. A killed run can have left one.
func (m *mover) temp(dir string) string {
	path := m.h.Root + dir + "/" + m.st.Temp
	_ = os.Remove(path)
	return path
}

// removeTemps removes what a killed run left half written. Only this move
// knows the name.
func (m *mover) removeTemps() {
	for _, dir := range []string{"/etc", filepath.Dir(stateDir), filepath.Dir(unitPath), oldUnitPath + ".d", unitPath + ".d",
		filepath.Dir(oldBinary), userUnitDir, userWantsDir, moveDir, keptDir} {
		if m.h.isDir(dir) {
			_ = m.temp(dir)
		}
	}
}

// keep copies what the move replaces and what it writes, and reads each copy
// again.
func (m *mover) keep() error {
	h := m.h
	if err := os.RemoveAll(h.Root + keptDir); err != nil {
		return errors.New("cannot remove " + keptDir + ", which an earlier try left; remove it as root")
	}
	if err := os.Mkdir(h.Root+keptDir, 0o700); err != nil {
		return errors.New("cannot make " + keptDir + "; check /var/lib and the free space as root")
	}
	h.did("made " + keptDir)
	for _, c := range m.st.Changes {
		for _, f := range []content{c.Before, c.After} {
			to := keptDir + "/" + f.Kept
			if text, made := m.st.texts[f.Kept]; made {
				if _, err := m.put(to, strings.NewReader(text), f.Mode, f.GID); err != nil {
					return err
				}
			} else if f.Kind != isFile || h.is(to, f) { // also the copy of a file that moves as it is
				continue
			} else if err := m.copyFile(c.Path, to, f); err != nil {
				return err
			}
			if !h.is(to, f) {
				return errors.New("the copy of " + c.Path + " is not the file: it changed, or the disk has a problem")
			}
			h.did("kept " + f.Kept)
		}
	}
	m.say("Kept a copy of each file that the move replaces or writes in " + keptDir)
	return nil
}

// forget removes the folder of the move. save has synced everything before.
// A folder without the mark file is only a rest.
func (m *mover) forget() error {
	h := m.h
	rest, _ := filepath.Glob(h.Root + moveDir + "/" + tempName + "*")
	for _, path := range append([]string{h.Root + keptDir, h.Root + moveMark}, rest...) {
		if err := os.RemoveAll(path); err != nil {
			return errors.New("cannot remove " + strings.TrimPrefix(path, h.Root) + "; remove " + moveDir + " as root")
		}
		h.did("removed " + strings.TrimPrefix(path, h.Root))
	}
	if err := os.Remove(h.Root + moveDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.say("Note: " + moveDir + " stays, because something is in it that the move did not make")
		return nil
	}
	h.did("removed " + moveDir)
	return syncDir(filepath.Dir(h.Root + moveDir))
}

// change makes the changes of a step, or undoes them in the reverse order. It
// replaces and removes only what is exactly as the move left it.
func (m *mover) change(step int, back bool) error {
	list := m.changesOf(step)
	if back {
		slices.Reverse(list)
	}
	for _, c := range list {
		from, to := c.Before, c.After
		if back {
			from, to = to, from
		}
		if m.h.is(c.Path, to) {
			continue
		}
		if !m.h.is(c.Path, from) {
			return errors.New(m.notAsLeft(c.Path, from).String())
		}
		if err := m.make(c.Path, to); err != nil {
			return err
		}
	}
	return nil
}

func (m *mover) changesOf(step int) []change {
	var out []change
	for _, c := range m.st.Changes {
		if stepNumber(c.Step) == step {
			out = append(out, c)
		}
	}
	return out
}

// make puts c at path, in one step.
func (m *mover) make(path string, c content) error {
	h := m.h
	dir := filepath.Dir(path)
	fail := errors.New("cannot make " + path + "; check the folder and the free space as root")
	what := "wrote "
	switch c.Kind {
	case isNothing:
		if err := os.Remove(h.Root + path); err != nil {
			return errors.New("cannot remove " + path + "; if it is a folder, something new is in it: look at it, and move it away as root")
		}
		what = "removed "
	case isLink:
		tmp := m.temp(dir)
		if os.Symlink(c.Target, tmp) != nil || os.Rename(tmp, h.Root+path) != nil {
			return fail
		}
		what = "linked "
	case isFolder:
		tmp := m.temp(dir)
		// The kernel renames a folder only over an empty folder.
		if os.Mkdir(tmp, 0o700) != nil || giveMode(tmp, c.GID, c.Mode) != nil || os.Rename(tmp, h.Root+path) != nil {
			return fail
		}
		what = "made "
	case isFile:
		kept := keptDir + "/" + c.Kept
		if !h.is(kept, c) {
			return errors.New(badCopy(path, c).String())
		}
		return m.copyFile(kept, path, c)
	}
	if err := syncDir(h.Root + dir); err != nil {
		return fail
	}
	h.did(what + path)
	return nil
}

// stopOld stops the old broker. A stop here leaves its unit as it is: the
// next start of the machine would start it, if it is still enabled.
func (m *mover) stopOld() error {
	m.say("Stopping the old broker. From now on, no request is answered until the new one runs")
	if err := m.h.stopUnit(oldUnit); err != nil {
		return err
	}
	return m.h.disable(oldUnit)
}

// maskOld makes sure that nothing starts the old broker again: its unit
// becomes a link to /dev/null, as systemctl mask makes it, with a guard next
// to it.
func (m *mover) maskOld() error {
	h := m.h
	// Someone can have enabled it again since the step before.
	if err := h.disable(oldUnit); err != nil {
		return err
	}
	if err := m.swapUnit(stepMask, oldUnit, false); err != nil {
		return err
	}
	p, err := h.show(oldUnit, "LoadState")
	if err != nil {
		return err
	}
	if p.first("LoadState") != "masked" {
		return errors.New("systemd does not show " + oldUnit + " as masked, so something could still start the old broker; see systemctl status " + oldUnit)
	}
	if err := h.noProcesses(m.st.UID); err != nil {
		return err
	}
	m.say("Stopped " + oldUnit + ", and masked it: nothing can start it now, also not a restart of the machine")
	return nil
}

func (m *mover) unmaskOld() error {
	if err := m.swapUnit(stepMask, oldUnit, true); err != nil {
		return err
	}
	m.say("Put " + oldUnitPath + " and its drop-ins back")
	return nil
}

// swapUnit changes the files of a unit. After it, the unit is off: what
// something started before has the settings of that time.
func (m *mover) swapUnit(step int, unit string, back bool) error {
	if err := m.change(step, back); err != nil {
		return err
	}
	if err := m.h.reloadSystemd(); err != nil {
		return err
	}
	m.h.did("reloaded")
	return m.h.stopUnit(unit)
}

// startOld starts the unit of nodkey, if it ran before.
func (m *mover) startOld() error { return m.start(oldSide) }

// checkAudit checks the audit log again, now that nothing writes to it.
func (m *mover) checkAudit() error {
	// journald can still have the last lines of the broker.
	if err := m.syncJournal(); err != nil {
		return err
	}
	what, err := m.h.verifyAudit(m.st.AuditLog, m.accepted(), true)
	if err != nil {
		return fmt.Errorf("%w. After a power cut, the journal can lack the last lines of the old broker. Then, as root: sealtap setup move --back, "+
			"which starts it again; sealtap setup move --check, which says that its open line does not match, and how to see it; "+
			"and with the head of that line: sealtap setup move --accept-open SEQ:HASH", err)
	}
	m.say("Checked the audit log: " + what)
	return nil
}

func (m *mover) syncJournal() error {
	if _, err := m.h.Run("journalctl", []string{"--sync"}, nil); err != nil {
		return errors.New("journalctl --sync failed; run it as root, and see what it says")
	}
	return nil
}

func (m *mover) accepted() []audit.Anchor {
	var out []audit.Anchor
	for _, s := range m.st.Accept {
		if a, err := audit.ParseAnchor(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func (m *mover) moveFolders() error {
	if err := m.h.noProcesses(m.st.UID); err != nil {
		return err
	}
	for _, p := range movedFolders {
		if err := m.moveFolder(p[0], p[1]); err != nil {
			return err
		}
		m.say("Renamed " + p[0] + " to " + p[1] + ", and left a link there")
	}
	return nil
}

func (m *mover) moveFoldersBack() error {
	if err := m.h.noProcesses(m.st.UID); err != nil {
		return err
	}
	for _, p := range slices.Backward(movedFolders) {
		if err := m.moveFolderBack(p[0], p[1]); err != nil {
			return err
		}
	}
	m.say("Renamed " + etcDir + " and " + stateDir + " back")
	return nil
}

// moveFolder renames a folder in one step, and leaves a link in its place.
func (m *mover) moveFolder(from, to string) error {
	h := m.h
	if h.isDir(from) && !h.exists(to) {
		if err := h.renameFolder(from, to); err != nil {
			return err
		}
	}
	if !h.isDir(to) || h.exists(from) && !h.isLink(from, userName) {
		return errors.New(from + " and " + to + foldersMixed)
	}
	if h.exists(from) {
		return nil
	}
	return m.make(from, content{Kind: isLink, Target: userName})
}

// moveFolderBack undoes moveFolder. It removes only the link that
// moveFolder made.
func (m *mover) moveFolderBack(from, to string) error {
	h := m.h
	if h.isDir(from) && !h.exists(to) {
		return nil
	}
	if h.isLink(from, userName) && h.isDir(to) {
		if err := m.make(from, content{}); err != nil {
			return err
		}
	}
	if !h.isDir(to) || h.exists(from) {
		return errors.New(from + " and " + to + foldersMixed)
	}
	return h.renameFolder(to, from)
}

func (h *Host) renameFolder(from, to string) error {
	if os.Rename(h.Root+from, h.Root+to) != nil || syncDir(filepath.Dir(h.Root+to)) != nil {
		return errors.New("cannot rename " + from + " to " + to + "; check both as root")
	}
	h.did("renamed " + from)
	return nil
}

func (m *mover) renameUser() error {
	if err := m.changeUser(oldName, userName, m.st.Home, stateDir); err != nil {
		return err
	}
	m.say("Renamed the user and the group " + oldName + " to " + userName + "; the user ID stays " + strconv.FormatUint(uint64(m.st.UID), 10))
	return nil
}

func (m *mover) renameUserBack() error {
	if err := m.changeUser(userName, oldName, stateDir, m.st.Home); err != nil {
		return err
	}
	m.say("Renamed the user and the group back to " + oldName)
	return nil
}

// changeUser renames the user and the group of the broker. The IDs stay, so
// each file keeps its owner.
//
// usermod writes passwd, shadow, group and gshadow, and groupmod group and
// gshadow, one after the other. When one of them stops in between, such as at
// a power cut or on a full disk, it does not go on: it finds the name only in
// the first file, and that one has the new name. So this first gives the
// first file its old name back, with the same program: then all of them have
// it, and the rename can begin again (measured on Debian 12 and 13, and on
// Ubuntu 24.04 and 26.04).
func (m *mover) changeUser(from, to, home, newHome string) error {
	if err := m.h.noProcesses(m.st.UID); err != nil { // usermod would refuse
		return err
	}
	if err := m.h.freeAccounts(); err != nil {
		return err
	}
	for range 6 { // each program at most two times, and the last look
		a, err := m.h.account(from)
		b, berr := m.h.account(to)
		switch {
		case err != nil || berr != nil:
			return errors.Join(err, berr)
		case m.isUser(b, a, newHome):
			return nil
		case a.passwd:
			err = m.runHeld("renamed the user", "usermod", "--login", to, "--home", newHome, from)
		case a.shadow || a.member:
			err = m.runHeld("took the user back", "usermod", "--login", from, "--home", home, to)
		case a.group:
			err = m.runHeld("renamed the group", "groupmod", "--new-name", to, from)
		case a.gshadow:
			err = m.runHeld("took the group back", "groupmod", "--new-name", from, to)
		default:
			return errors.New(m.wrongUser(to, newHome).String())
		}
		if err != nil {
			return err
		}
	}
	return errors.New(m.wrongUser(to, newHome).String())
}

// runHeld runs a program that goes on when the move is killed. It has a
// copy of the lock, so the next run waits for it (see makeUser).
func (m *mover) runHeld(did, name string, args ...string) error {
	held, err := syscall.Dup(int(m.lock.Fd()))
	if err != nil {
		return errors.New("cannot give the lock " + lockPath + " to " + name)
	}
	_, err = m.h.Run(name, args, nil)
	_ = syscall.Close(held)
	if err != nil {
		return errors.New(name + " failed; see the free space, and as root, run it to see why: " + name + " " + strings.Join(args, " "))
	}
	m.h.did(did)
	return nil
}

// writeUnit writes the unit of sealtap: the drop-ins first, the unit last, so
// systemd never sees it without them. start looks at what systemd makes of
// it.
func (m *mover) writeUnit() error {
	if err := m.swapUnit(stepUnit, doctor.Unit, false); err != nil {
		return err
	}
	m.say("Wrote " + unitPath + " and its drop-ins, with the new names")
	return nil
}

func (m *mover) removeUnit() error {
	// Someone can have started or enabled it by hand, before the move did.
	if err := m.stopNew(); err != nil {
		return err
	}
	if err := m.swapUnit(stepUnit, doctor.Unit, true); err != nil {
		return err
	}
	m.say("Removed " + unitPath + " and its drop-ins")
	return nil
}

// startNew starts the unit of sealtap, if the old one ran before.
func (m *mover) startNew() error {
	if err := m.start(newSide); err != nil {
		return err
	}
	if err := m.syncJournal(); err != nil {
		return err
	}
	what, err := m.h.verifyAudit(m.st.AuditLog, m.accepted(), false)
	if err != nil {
		return errors.New(Refusal{err.Error(), acceptFix}.String())
	}
	m.say("Checked the audit log with the journal of both units: " + what)
	return nil
}

func (m *mover) stopNew() error {
	h := m.h
	if err := h.stopUnit(doctor.Unit); err != nil {
		return err
	}
	if err := h.disable(doctor.Unit); err != nil {
		return err
	}
	if err := h.noProcesses(m.st.UID); err != nil {
		return err
	}
	m.say("Stopped " + doctor.Unit)
	return nil
}

// linkProgram puts a link to sealtap in place of the old program, and moves
// the unit of the Ansible role for sealtap ssh-agent.
func (m *mover) linkProgram() error {
	if err := m.change(stepProgram, false); err != nil {
		return err
	}
	for _, c := range m.changesOf(stepProgram) {
		if c.Before.Kind == isFile {
			m.say("Replaced " + c.Path + ": what it was is in " + keptDir + "/" + c.Before.Kept)
		}
	}
	return nil
}

func (m *mover) putProgramBack() error {
	if err := m.change(stepProgram, true); err != nil {
		return err
	}
	for _, c := range m.changesOf(stepProgram) {
		if c.Before.Kind == isFile {
			m.say("Put " + c.Path + " back")
		}
	}
	return nil
}

// The files.

func sumOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// openPlain opens a file for reading: not a link, and not a pipe that
// would wait for its writer. The folder can belong to the broker's user.
func (h *Host) openPlain(path string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(h.Root+path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: a path of the setup, or of the config of root.
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errors.New(path + " is not a plain file")
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// hashFile returns the SHA-256 of a plain file.
func (h *Host) hashFile(path string) (string, error) {
	f, _, err := h.openPlain(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// copyFile copies the plain file from, which is c, to the path to.
func (m *mover) copyFile(from, to string, c content) error {
	f, _, err := m.h.openPlain(from)
	if err != nil {
		return errors.New("cannot read " + from + "; check it as root")
	}
	defer func() { _ = f.Close() }()
	sum, err := m.put(to, f, c.Mode, c.GID)
	if err == nil && filepath.Dir(to) != keptDir {
		if m.h.did("wrote " + to); sum != c.SHA256 {
			err = errors.New(badCopy(to, c).String())
		}
	}
	return err
}

// put writes a file of root under another name, syncs it, and gives it its
// name at the end, in place of what is there. Before that, only root can
// read it. It returns the SHA-256 of the content.
func (m *mover) put(path string, r io.Reader, mode fs.FileMode, gid uint32) (string, error) {
	dir := filepath.Dir(path)
	fail := errors.New("cannot write " + path + "; check the folder and the free space as root")
	tmp := m.temp(dir)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a new file of the move.
	if err != nil {
		return "", fail
	}
	defer func() { _ = os.Remove(tmp) }()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(r, maxProgram+1))
	if err == nil && n > maxProgram {
		err = fail
	}
	if err == nil {
		err = giveMode(tmp, gid, mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, m.h.Root+path)
	}
	if err == nil {
		err = syncDir(m.h.Root + dir)
	}
	if err != nil {
		return "", fail
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// aclNames are the names of the access control lists in the file system.
var aclNames = []string{"system.posix_acl_access", "system.posix_acl_default"}

// giveMode gives a new file or folder its group and its mode. The folder
// around it can have given it another group, and an access control list that
// lets others in: this takes the list away.
func giveMode(path string, gid uint32, mode fs.FileMode) error {
	for _, name := range aclNames {
		if err := syscall.Removexattr(path, name); err != nil && !errors.Is(err, syscall.ENODATA) && !errors.Is(err, syscall.ENOTSUP) {
			return err
		}
	}
	if err := os.Chown(path, -1, int(gid)); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// dirNames returns the names in a folder, and none when it is not there.
func (h *Host) dirNames(path string) ([]string, error) {
	entries, err := os.ReadDir(h.Root + path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("cannot read the folder " + path + "; check it as root")
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

// ownGroup is the group of a new file: root on a real host.
func ownGroup() uint32 {
	return uint32(os.Getgid()) //nolint:gosec // G115: it is never negative on Linux.
}

func (h *Host) exists(path string) bool {
	_, err := os.Lstat(h.Root + path)
	return !errors.Is(err, fs.ErrNotExist)
}

func (h *Host) isDir(path string) bool {
	fi, err := os.Lstat(h.Root + path)
	return err == nil && fi.IsDir()
}

func (h *Host) isPlain(path string) bool {
	fi, err := os.Lstat(h.Root + path)
	return err == nil && fi.Mode().IsRegular()
}
