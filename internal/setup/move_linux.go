package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/doctor"
)

// How long the move waits, in looks of pollEvery.
const (
	pollEvery = 500 * time.Millisecond
	offPolls  = 300 // 150 seconds: the unit has TimeoutStopSec=90s
	upPolls   = 240 // 120 seconds: a start of the broker starts its stores first, at most 70 seconds
	endPolls  = 20  // 10 seconds: the last processes of the user end
)

// maxProgram is the most bytes of a program that the move copies.
const maxProgram = 1 << 30

// moveStepDef is one step of the move. Each of do and undo looks at what is
// there and does only what is left, so it can run again after a stop.
type moveStepDef struct {
	name     string
	do, undo func(*mover) error
	// canDo and canUndo find what would stop do and undo. They change
	// nothing, and run for every step that is left before the first change:
	// what stands in the way must be found while a broker still runs.
	canDo, canUndo func(*mover, *refusals)
	// done and undone report whether the step has nothing left to do, or to
	// undo. nil is a step that changes nothing.
	done, undone func(*mover) bool
}

// The steps of the move (DESIGN.md section 15). --back goes through them
// in the reverse order. movestate_linux.go has what they look at.
var (
	brokerSteps = []moveStepDef{
		{name: "keep", do: (*mover).keep, undo: (*mover).forget},
		{name: "stop", do: (*mover).stopOld, undo: (*mover).startOld,
			canDo: (*mover).canStopOld, canUndo: (*mover).canStartOld, done: (*mover).oldIsOff, undone: (*mover).oldIsBack},
		{name: "audit", do: (*mover).checkAudit, undo: func(*mover) error { return nil }},
		{name: "folders", do: (*mover).moveFolders, undo: (*mover).moveFoldersBack,
			canDo: (*mover).canMoveFolders, canUndo: (*mover).canMoveFolders, done: (*mover).foldersMoved, undone: (*mover).foldersBack},
		{name: "user", do: (*mover).renameUser, undo: (*mover).renameUserBack,
			canDo: (*mover).canRenameUser, canUndo: (*mover).canRenameUserBack, done: (*mover).userRenamed, undone: (*mover).userBack},
		{name: "unit", do: (*mover).writeUnit, undo: (*mover).removeUnit,
			canDo: (*mover).canWriteUnit, canUndo: (*mover).canRemoveUnit, done: (*mover).unitWritten, undone: (*mover).unitGone},
		{name: "start", do: (*mover).startNew, undo: (*mover).stopNew,
			done: (*mover).newRuns, undone: (*mover).newIsOff},
		{name: "program", do: (*mover).linkProgram, undo: (*mover).putProgramBack,
			canDo: (*mover).canLinkProgram, canUndo: (*mover).canPutProgramBack, undone: (*mover).programBack},
	}
	clientSteps = []moveStepDef{
		{name: "keep", do: (*mover).keep, undo: (*mover).forget},
		{name: "program", do: (*mover).linkProgram, undo: (*mover).putProgramBack,
			canDo: (*mover).canLinkProgram, canUndo: (*mover).canPutProgramBack, undone: (*mover).programBack},
	}
)

func stepsOf(kind string) []moveStepDef {
	if kind == kindBroker {
		return brokerSteps
	}
	return clientSteps
}

func stepIndex(steps []moveStepDef, name string) int {
	return slices.IndexFunc(steps, func(s moveStepDef) bool { return s.name == name })
}

// mover is one run of the move, or of the way back.
type mover struct {
	h    *Host
	st   *moveState
	say  func(string)
	lock *os.File // the lock of the setup, for usermod and groupmod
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
	defer func() { // as Make does
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
	}()
	// Nobody else changes the broker while the move runs.
	locks, refused := h.takeLocks(true)
	defer func() {
		for _, f := range locks {
			_ = f.Close()
		}
	}()
	if len(refused) > 0 {
		return MoveRefused(refused)
	}
	st, err := h.readMove()
	if err != nil && !errors.Is(err, errNoMove) {
		return err
	}
	m := &mover{h: h, st: st, say: say, lock: lock}
	if err := m.removeTemps(); err != nil {
		return err
	}
	if opts.Back {
		return m.back()
	}
	return m.forward(opts.Accept)
}

func (m *mover) forward(accept []audit.Anchor) error {
	at := 0
	switch {
	case m.st == nil, m.nothingChanged():
		// Nothing changed yet: begin, and look at everything again.
		if m.st != nil && len(accept) == 0 {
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
		m.st = st
	case m.st.Phase == phaseBack:
		return errors.New("a way back to nodkey stopped at the step " + m.st.Step +
			"; as root, finish it first: sealtap setup move --back")
	case m.st.Phase == phaseMoved:
		if s := m.h.MoveStep(); s != nil {
			return errors.New(s.Detail + "; fix: " + s.Fix)
		}
		m.say("There is nothing to do: this machine was moved from nodkey to sealtap already")
		return nil
	default:
		var refused []Refusal
		if at, refused = m.goOn(); len(refused) > 0 {
			return MoveRefused(refused)
		}
		if len(accept) > 0 {
			m.st.Accept = nil
			for _, a := range accept {
				m.st.Accept = append(m.st.Accept, a.String())
			}
		}
		steps := stepsOf(m.st.Kind)
		if step := steps[at].name; step == m.st.Step {
			m.say("The move stopped at the step " + step + ". It goes on from there.")
		} else {
			m.say("The move stopped at the step " + m.st.Step + ", but the step " + step + " is not done any more, such as after a power cut, " +
				"or because something put the old unit back. The move goes on from the step " + step + ".")
		}
	}
	steps := stepsOf(m.st.Kind)
	for i, s := range steps[at:] {
		before := m.st.Step
		if err := m.stillOff(s.name, i > 0); err != nil {
			return m.stopped(before, err)
		}
		m.st.Phase, m.st.Step = phaseMove, s.name
		if stepIndex(steps, m.st.Reached) < stepIndex(steps, s.name) {
			m.st.Reached = s.name
		}
		if err := m.save(); err != nil {
			return m.stopped(before, err)
		}
		if err := s.do(m); err != nil {
			return m.stopped(s.name, err)
		}
	}
	m.st.Phase, m.st.Step = phaseMoved, ""
	if err := m.save(); err != nil {
		m.st.Phase = phaseMove
		return m.stopped(steps[len(steps)-1].name, err)
	}
	m.say("The move is done. " + goBackText)
	for _, n := range m.h.moveNotes(m.st) {
		m.say("Note: " + n)
	}
	return nil
}

// stillOff checks, before each step in which no broker may run, that nothing
// put the unit of nodkey back after the step "stop" of this run.
func (m *mover) stillOff(step string, inThisRun bool) error {
	if !inThisRun || !slices.Contains([]string{"audit", "folders", "user", "unit", "start"}, step) || m.oldIsOff() {
		return nil
	}
	return errors.New(oldUnit + " is not stopped and masked any more: something put it back, such as an old Ansible role; stop that first")
}

// goBackText says how long the way back is open.
const goBackText = "To undo it, as root: sealtap setup move --back. When you are sure that you will not go back, remove " +
	moveDir + " as root: it holds the copies of the old files."

// stopped is the error of a step that failed after the move began.
func (m *mover) stopped(step string, err error) error {
	where := "; the move stopped at the step " + step + ". Run the same command again to go on"
	if m.st.Phase == phaseMove {
		where += ", or sealtap setup move --back to undo it"
	}
	if m.st.Kind == kindBroker && !m.h.hasBroker(oldUnit) && !m.h.hasBroker(doctor.Unit) {
		where += ". No broker runs now: every request is refused until then"
	}
	return fmt.Errorf("%w%s", err, where)
}

// hasBroker reports whether a broker of the unit runs now.
func (h *Host) hasBroker(unit string) bool {
	p, err := h.show(unit, "MainPID")
	return err == nil && !slices.Contains([]string{"", "0"}, p.first("MainPID"))
}

// runs reports whether systemd has started the unit, and not stopped it. A
// unit that fails, and that systemd starts again and again, runs too.
func (h *Host) runs(unit string) bool {
	p, err := h.show(unit, "ActiveState")
	return err == nil && !off(p.first("ActiveState"))
}

func (m *mover) back() error {
	if m.st == nil {
		if m.h.isDir(moveDir) && len(m.h.nodkeyTraces()) > 0 || m.h.isDir(moveDir) && m.h.isPlain(oldBinary) {
			// It stopped before its first mark, or after its last one.
			m.st = &moveState{Kind: kindClient}
			if err := m.forget(); err != nil {
				return err
			}
			m.say("This machine is at nodkey: the move did not change anything, or it was undone")
			return nil
		}
		return errors.New("there is no move to undo on this machine: " + moveMark + " is not there")
	}
	at, refused := m.goBack()
	if len(refused) > 0 {
		return MoveRefused(refused)
	}
	steps := stepsOf(m.st.Kind)
	kind, active := m.st.Kind, m.st.Active
	for ; at >= 0; at-- {
		before := m.st.Step
		m.st.Phase, m.st.Step = phaseBack, steps[at].name
		if err := m.save(); err != nil {
			return m.stopped(before, err)
		}
		if err := steps[at].undo(m); err != nil {
			return m.stopped(steps[at].name, err)
		}
	}
	m.say("This machine is back at nodkey, as before the move. sealtap stays next to it, at " + binaryPath)
	if kind == kindBroker {
		if !active {
			m.say(oldUnit + " did not run before the move, so it was not started")
		}
		m.say("The audit log has entries of both now. To check it: journalctl -u nodkey -u sealtap -o cat | " +
			"nodkey audit verify FILE --anchors -")
	}
	return nil
}

// save writes the mark file, before each step. The mark stands for all the
// steps before it, so their changes must be on the disk first: programs such
// as usermod and systemctl do not sync every folder that they change, and
// /var can be another file system than /etc.
func (m *mover) save() error {
	m.h.MoveEnv.Sync()
	if _, err := os.Lstat(m.h.Root + moveDir); errors.Is(err, fs.ErrNotExist) {
		if err := m.h.makeFolder(folder{moveDir, 0o700}); err != nil {
			return errors.New("cannot make " + moveDir + "; check /var/lib and the free space as root")
		}
		m.h.did("made " + moveDir)
	}
	data, err := json.MarshalIndent(m.st, "", "  ")
	if err != nil {
		return err
	}
	if err := m.h.writeFile(moveMark, append(data, '\n'), 0o600, true); err != nil {
		return err
	}
	m.h.did("mark " + m.st.Phase + " " + m.st.Step)
	return nil
}

// removeTemps removes what a killed run left half written.
func (m *mover) removeTemps() error {
	for _, dir := range []string{"/var/lib", "/etc/systemd/system", filepath.Dir(oldBinary), userUnitDir, userWantsDir, moveDir, keptDir,
		oldUnitPath + ".d", unitPath + ".d"} {
		if fi, err := os.Lstat(m.h.Root + dir); err != nil || !fi.IsDir() {
			continue
		}
		if err := m.h.removeTemps(dir); err != nil {
			return err
		}
	}
	return nil
}

// keep copies what the move replaces, and reads each copy again.
func (m *mover) keep() error {
	h := m.h
	if err := os.RemoveAll(h.Root + keptDir); err != nil {
		return errors.New("cannot remove " + keptDir + ", which an earlier try left; remove it as root")
	}
	if err := h.makeFolder(folder{keptDir, 0o700}); err != nil {
		return errors.New("cannot make " + keptDir + "; check /var/lib and the free space as root")
	}
	h.did("made " + keptDir)
	for i, f := range m.st.Files {
		sum, err := h.copyFile(f.Path, keptDir+"/"+f.Kept, 0o600, f.GID)
		if err != nil {
			return err
		}
		if again, err := h.hashFile(keptDir + "/" + f.Kept); err != nil || again != sum || sum != f.SHA256 {
			return errors.New("the copy of " + f.Path + " is not the file: it changed, or the disk has a problem")
		}
		h.did("kept " + f.Path)
		if f.New == "" {
			continue
		}
		text, err := m.newText(f)
		if err != nil {
			return err
		}
		m.st.Files[i].NewSHA256 = sumOf(text)
	}
	if m.st.Kind == kindBroker {
		sandbox, err := h.sandbox(oldUnit)
		if err != nil {
			return err
		}
		m.st.Sandbox = sandbox
		if m.st.DropInPaths, err = h.dropIns(oldUnit); err != nil {
			return err
		}
	}
	m.say("Kept a copy of each file that the move replaces in " + keptDir)
	return nil
}

// forget removes the folder of the move. The mark file goes only when
// everything before it is on the disk. A folder without it is only a rest.
func (m *mover) forget() error {
	m.h.MoveEnv.Sync()
	for _, path := range []string{keptDir, moveMark} {
		if err := os.RemoveAll(m.h.Root + path); err != nil {
			return errors.New("cannot remove " + path + "; remove " + moveDir + " as root")
		}
		m.h.did("removed " + path)
	}
	if err := m.removeTemps(); err != nil {
		return err
	}
	if err := os.Remove(m.h.Root + moveDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.say("Note: " + moveDir + " stays, because something is in it that the move did not make")
		return nil
	}
	m.h.did("removed " + moveDir)
	return syncDir(m.h.Root + filepath.Dir(moveDir))
}

// keptText returns the content of the copy of f, after a check of its hash.
func (m *mover) keptText(f keptFile) ([]byte, error) {
	data, err := readCapped(m.h.Root + keptDir + "/" + f.Kept)
	if err != nil || sumOf(data) != f.SHA256 {
		return nil, errors.New("the copy " + keptDir + "/" + f.Kept + " of " + f.Path + " is not there, or it changed; put the file back by hand")
	}
	return data, nil
}

// newText returns what the move writes to f.New.
func (m *mover) newText(f keptFile) ([]byte, error) {
	data, err := m.keptText(f)
	if err != nil {
		return nil, err
	}
	switch {
	case f.Path == oldUnitPath:
		return []byte(newUnitText(string(data))), nil
	case isUnitText(f.Path):
		return []byte(toSealtap.renameUnit(string(data))), nil
	}
	return data, nil // such as a copy that an editor left next to a drop-in
}

func isUnitText(path string) bool {
	return strings.HasSuffix(path, ".conf") || strings.HasSuffix(path, ".service")
}

// unitFiles returns the unit and its drop-ins of files, the unit last: with
// this order, systemd never sees the unit without its drop-ins.
func unitFiles(files []keptFile) []keptFile {
	var out []keptFile
	for _, f := range files {
		if strings.HasPrefix(f.Path, oldUnitPath+".d/") {
			out = append(out, f)
		}
	}
	for _, f := range files {
		if f.Path == oldUnitPath {
			out = append(out, f)
		}
	}
	return out
}

// file returns the kept file with the old path.
func (m *mover) file(path string) (keptFile, bool) {
	i := slices.IndexFunc(m.st.Files, func(f keptFile) bool { return f.Path == path })
	if i < 0 {
		return keptFile{}, false
	}
	return m.st.Files[i], true
}

// stopOld stops the old broker, and makes sure that nothing starts it again:
// the unit becomes a link to /dev/null, as systemctl mask makes it.
func (m *mover) stopOld() error {
	h := m.h
	m.say("Stopping the old broker. From now on, no request is answered until the new one runs")
	if !h.isLink(oldUnitPath, "/dev/null") {
		if err := m.oldUnitChanged(); err != nil {
			return err
		}
		if err := h.stopUnit(oldUnit); err != nil {
			return err
		}
		if err := h.disable(oldUnit); err != nil {
			return err
		}
		// The stop can take minutes, and a person can have changed the unit in
		// this time. The mask would lose that.
		if err := m.oldUnitChanged(); err != nil {
			return err
		}
		if err := h.putLink("/dev/null", oldUnitPath); err != nil {
			return err
		}
		h.did("masked " + oldUnit)
	}
	// The links of "systemctl enable" can be there again after a power cut.
	links, err := h.wantedBy(oldUnit)
	if err != nil {
		return err
	}
	for _, path := range links {
		if err := os.Remove(h.Root + path); err != nil {
			return errors.New("cannot remove " + path + "; check it as root")
		}
		h.did("removed " + path)
	}
	for _, f := range unitFiles(m.st.Files) {
		if f.Path == oldUnitPath {
			continue
		}
		sum, err := h.hashFile(f.Path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || sum != f.SHA256 {
			return errors.New(f.Path + changedText)
		}
		if err := os.Remove(h.Root + f.Path); err != nil {
			return errors.New("cannot remove " + f.Path + "; check it as root")
		}
		h.did("removed " + f.Path)
	}
	if err := h.removeEmpty(oldUnitPath + ".d"); err != nil {
		return err
	}
	if err := h.reloadSystemd(); err != nil {
		return err
	}
	h.did("reloaded")
	// Someone could have started it between the stop and the mask.
	if err := h.stopUnit(oldUnit); err != nil {
		return err
	}
	p, err := h.show(oldUnit, "LoadState")
	if err != nil {
		return err
	}
	if p.first("LoadState") != "masked" {
		return errors.New("systemd does not show " + oldUnit + " as masked, so something could still start the old broker; see systemctl cat " + oldUnit)
	}
	if err := h.noProcesses(m.st.UID); err != nil {
		return err
	}
	m.say("Stopped " + oldUnit + ", and masked it: nothing can start it now, also not a restart of the machine")
	return nil
}

// changedText is the end of the error for a file of the old unit that is not
// the one that the move keeps a copy of.
const changedText = " changed after the move began, and the move would lose the change. Undo the move, which keeps the change, " +
	"with sealtap setup move --back; then begin again"

// oldUnitChanged compares the unit of nodkey and its drop-ins with what the
// move keeps a copy of.
func (m *mover) oldUnitChanged() error {
	for _, f := range unitFiles(m.st.Files) {
		sum, err := m.h.hashFile(f.Path)
		if errors.Is(err, fs.ErrNotExist) && f.Path != oldUnitPath && m.st.Reached != "stop" {
			continue // the move removed it already, and only the unit is back
		}
		if err != nil || sum != f.SHA256 {
			return errors.New(f.Path + changedText)
		}
	}
	names, err := m.h.dirNames(oldUnitPath + ".d")
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, known := m.file(oldUnitPath + ".d/" + name); !known {
			return errors.New(oldUnitPath + ".d/" + name + changedText)
		}
	}
	return nil
}

// isGone reports whether the way back must write the old file f: it is not
// there, or what the move put in its place is.
func (m *mover) isGone(f keptFile) bool {
	return !m.h.exists(f.Path) || f.Path == oldUnitPath && m.h.isLink(f.Path, "/dev/null") ||
		f.Path == oldBinary && m.h.isLink(f.Path, filepath.Base(binaryPath))
}

// startOld puts the unit of nodkey back, and starts it if it ran before.
func (m *mover) startOld() error {
	h := m.h
	if len(m.st.Restore) == 0 {
		m.st.Restore = unitFiles(m.st.Files)
	}
	if m.st.DropIns != 0 {
		if err := h.makeDir(oldUnitPath+".d", m.st.DropIns); err != nil {
			return err
		}
	}
	changed := false
	for _, f := range m.st.Restore {
		if !m.isGone(f) {
			if sum, err := h.hashFile(f.Path); err != nil || sum != f.SHA256 {
				m.say(f.Path + " changed after the move began: it stays as it is now")
			}
			continue
		}
		data, err := m.keptText(f)
		if err != nil {
			return err
		}
		changed = true
		if _, err := h.put(f.Path, strings.NewReader(string(data)), f.Mode, f.GID); err != nil {
			return err
		}
		h.did("put back " + f.Path)
		m.say("Put " + f.Path + " back")
	}
	if err := h.reloadSystemd(); err != nil {
		return err
	}
	h.did("reloaded")
	if changed {
		// A broker that something started before has the settings without
		// this file.
		if err := h.stopUnit(oldUnit); err != nil {
			return err
		}
	}
	if m.st.Enabled {
		if _, err := h.Run("systemctl", []string{"enable", "--", oldUnit}, nil); err != nil {
			return errors.New("systemctl enable " + oldUnit + " failed; run it as root, and see what it says")
		}
		h.did("enabled " + oldUnit)
	}
	if m.st.Active {
		m.say("Starting " + oldUnit)
		if err := h.startUnit(oldUnit, oldBinary, m.st.AuditLog); err != nil {
			return err
		}
		m.say(oldUnit + " runs again, with its data")
	}
	return nil
}

// checkAudit checks the audit log again, now that nothing writes to it.
func (m *mover) checkAudit() error {
	// journald can still have the last lines of the broker.
	if _, err := m.h.Run("journalctl", []string{"--sync"}, nil); err != nil {
		return errors.New("journalctl --sync failed; run it as root, and see what it says")
	}
	path := m.st.AuditLog
	if rest, ok := strings.CutPrefix(path, oldState+"/"); ok && !m.h.exists(oldState) {
		path = stateDir + "/" + rest // a kill between the rename and the link
	}
	what, err := m.h.verifyAudit(path, m.accepted(), true)
	if err != nil {
		return fmt.Errorf("%w. After a power cut, the journal can lack the last lines of the old broker. Then, as root: sealtap setup move --back, "+
			"which starts it again; sealtap setup move --check, which says that its open line does not match, and how to see it; "+
			"and with the head of that line: sealtap setup move --accept-open SEQ:HASH", err)
	}
	m.say("Checked the audit log: " + what)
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
	for _, p := range [][2]string{{oldState, stateDir}, {oldEtc, etcDir}} {
		if err := m.h.moveFolder(p[0], p[1]); err != nil {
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
	for _, p := range [][2]string{{oldEtc, etcDir}, {oldState, stateDir}} {
		if err := m.h.moveFolderBack(p[0], p[1]); err != nil {
			return err
		}
	}
	m.say("Renamed " + etcDir + " and " + stateDir + " back")
	return nil
}

const notAsLeft = " are not as the move left them; look at both as root, and remove neither: one of them has the files of the broker"

// findLive says how to go on after notAsLeft.
const findLive = "find out which one has the files from before the move: its broker.toml is yours, and its audit.jsonl begins with the oldest entry. " +
	"The other one can have a record too, so do not remove it: move it to another place as root, and run this again"

// moveFolder renames a folder in one step, and leaves a link in its place.
func (h *Host) moveFolder(from, to string) error {
	link := filepath.Base(to)
	if h.isLink(from, link) && h.isDir(to) {
		return nil
	}
	if h.isDir(from) && !h.exists(to) {
		if err := os.Rename(h.Root+from, h.Root+to); err != nil {
			return errors.New("cannot rename " + from + " to " + to + "; check both as root")
		}
		if err := syncDir(filepath.Dir(h.Root + to)); err != nil {
			return errors.New("cannot sync " + filepath.Dir(to))
		}
		h.did("renamed " + from)
	}
	if !h.isDir(to) || h.exists(from) {
		return errors.New(from + " and " + to + notAsLeft)
	}
	if err := h.putLink(link, from); err != nil {
		return err
	}
	h.did("linked " + from)
	return nil
}

// moveFolderBack undoes moveFolder. It removes only the link that
// moveFolder made.
func (h *Host) moveFolderBack(from, to string) error {
	if h.isDir(from) && !h.exists(to) {
		return nil
	}
	if h.isLink(from, filepath.Base(to)) && h.isDir(to) {
		if err := os.Remove(h.Root + from); err != nil {
			return errors.New("cannot remove the link " + from + "; check it as root")
		}
		h.did("removed the link " + from)
	}
	if !h.isDir(to) || h.exists(from) {
		return errors.New(from + " and " + to + notAsLeft)
	}
	if err := os.Rename(h.Root+to, h.Root+from); err != nil {
		return errors.New("cannot rename " + to + " to " + from + "; check both as root")
	}
	if err := syncDir(filepath.Dir(h.Root + to)); err != nil {
		return errors.New("cannot sync " + filepath.Dir(to))
	}
	h.did("renamed " + to)
	return nil
}

func (m *mover) renameUser() error {
	if err := m.changeUser(oldName, userName, stateDir); err != nil {
		return err
	}
	m.say("Renamed the user and the group " + oldName + " to " + userName + "; the user ID stays " + strconv.FormatUint(uint64(m.st.UID), 10))
	return nil
}

func (m *mover) renameUserBack() error {
	if err := m.changeUser(userName, oldName, m.st.Home); err != nil {
		return err
	}
	m.say("Renamed the user and the group back to " + oldName)
	return nil
}

// changeUser renames the user and the group of the broker. The IDs stay, so
// each file keeps its owner.
func (m *mover) changeUser(from, to, home string) error {
	h := m.h
	u, found, err := h.passwd(to)
	if err != nil {
		return err
	}
	if !found {
		if err := h.noProcesses(m.st.UID); err != nil { // usermod would refuse
			return err
		}
		if u, found, err = h.passwd(from); err != nil {
			return err
		}
		if !found || u.UID != m.st.UID {
			return errors.New("/etc/passwd has no user " + from + " with the user ID " + strconv.FormatUint(uint64(m.st.UID), 10) + "; check it as root")
		}
		if err := m.runHeld("usermod", "--login", to, "--home", home, from); err != nil {
			return err
		}
		h.did("renamed the user")
	}
	if _, found, err = h.group(to); err != nil {
		return err
	}
	if !found {
		gid, found, err := h.group(from)
		if err != nil {
			return err
		}
		if !found || gid != m.st.GID {
			return errors.New("/etc/group has no group " + from + " with the group ID " + strconv.FormatUint(uint64(m.st.GID), 10) + "; check it as root")
		}
		if err := m.runHeld("groupmod", "--new-name", to, from); err != nil {
			return err
		}
		h.did("renamed the group")
	}
	// Read what is there now.
	u, found, err = h.passwd(to)
	gid, foundGroup, gerr := h.group(to)
	if err != nil || gerr != nil || !found || !foundGroup || u.UID != m.st.UID || u.GID != m.st.GID || gid != m.st.GID || u.Home != home {
		return errors.New("the user or the group " + to + " does not have the user ID " + strconv.FormatUint(uint64(m.st.UID), 10) + ", the group ID " +
			strconv.FormatUint(uint64(m.st.GID), 10) + " and the home directory " + home + "; check /etc/passwd and /etc/group as root")
	}
	return nil
}

// runHeld runs a program that goes on when the move is killed. It has a
// copy of the lock, so the next run waits for it (see makeUser).
func (m *mover) runHeld(name string, args ...string) error {
	held, err := syscall.Dup(int(m.lock.Fd()))
	if err != nil {
		return errors.New("cannot give the lock " + lockPath + " to " + name)
	}
	_, err = m.h.Run(name, args, nil)
	_ = syscall.Close(held)
	if err != nil {
		return errors.New(name + " failed; as root, run it to see why: " + name + " " + strings.Join(args, " "))
	}
	return nil
}

// writeUnit writes the unit of sealtap: the drop-ins first, the unit last.
func (m *mover) writeUnit() error {
	h := m.h
	if m.st.DropIns != 0 {
		if err := h.makeDir(unitPath+".d", m.st.DropIns); err != nil {
			return err
		}
	}
	for _, f := range unitFiles(m.st.Files) {
		text, err := m.newText(f)
		if err != nil {
			return err
		}
		sum, err := h.hashFile(f.New)
		switch {
		case err == nil && sum == f.NewSHA256:
			continue // it is there
		case !errors.Is(err, fs.ErrNotExist):
			return errors.New(f.New + " is there, and the move did not write it; look at it, move it away as root")
		case sumOf(text) != f.NewSHA256:
			return errors.New("this version of sealtap would write another " + f.New + " than the one that began the move; use that version, or run sealtap setup move --back")
		}
		if _, err := h.put(f.New, strings.NewReader(string(text)), f.Mode, f.GID); err != nil {
			return err
		}
		h.did("wrote " + f.New)
	}
	if err := h.reloadSystemd(); err != nil {
		return err
	}
	h.did("reloaded")
	if err := h.sameSandbox(m.st); err != nil {
		// Nobody may start a unit with less protection.
		if rerr := os.Remove(h.Root + unitPath); rerr != nil {
			return fmt.Errorf("%w; and %s cannot be removed: remove it as root", err, unitPath)
		}
		_ = h.reloadSystemd()
		return err
	}
	m.say("Wrote " + unitPath + " and its drop-ins, with the new names; each sandbox setting is as before")
	return nil
}

// removeUnit removes the unit of sealtap. When a file of it changed after
// the move, startOld gets the changed text with the old names.
func (m *mover) removeUnit() error {
	h := m.h
	// Someone can have started it by hand, before the move did.
	if err := h.stopUnit(doctor.Unit); err != nil {
		return err
	}
	if err := h.disable(doctor.Unit); err != nil {
		return err
	}
	if len(m.st.Restore) == 0 {
		restore := unitFiles(m.st.Files)
		if m.unitWasComplete() { // so what is there now counts
			var err error
			if restore, err = m.changedUnit(); err != nil {
				return err
			}
		}
		m.st.Restore = restore
		if err := m.save(); err != nil {
			return err
		}
	}
	names, err := h.dirNames(unitPath + ".d")
	if err != nil {
		return err
	}
	// The unit first: without it, systemd ignores its drop-ins.
	paths := []string{unitPath}
	for _, name := range names {
		paths = append(paths, unitPath+".d/"+name)
	}
	for _, path := range paths {
		if !h.exists(path) {
			continue
		}
		if !m.isRestored(path) {
			return errors.New(path + " changed, or is new, since --back read the unit, and --back would lose it; keep what you need of it, " +
				"move it away as root, then run sealtap setup move --back again")
		}
		if err := os.Remove(h.Root + path); err != nil {
			return errors.New("cannot remove " + path + "; check it as root")
		}
		h.did("removed " + path)
	}
	if err := h.removeEmpty(unitPath + ".d"); err != nil {
		return err
	}
	if err := h.reloadSystemd(); err != nil {
		return err
	}
	h.did("reloaded")
	return nil
}

// unitWasComplete reports whether the move wrote the whole unit, so that a
// person could change it.
func (m *mover) unitWasComplete() bool { return m.st.Reached == "start" || m.st.Reached == "program" }

// isRestored reports whether the file at path of the new unit is one that
// --back has read, and that did not change since.
func (m *mover) isRestored(path string) bool {
	if path == unitPath && m.h.isLink(path, "/dev/null") {
		return true // a mask that a person made has nothing to keep
	}
	sum, err := m.h.hashFile(path)
	return err == nil && slices.ContainsFunc(m.st.Restore, func(f keptFile) bool { return f.New == path && f.NewSHA256 == sum })
}

// changedUnit returns the unit and the drop-ins as they are now, with the
// old paths: the kept file for each one that did not change, and a new
// copy, with the old names, for each other one.
func (m *mover) changedUnit() ([]keptFile, error) {
	h := m.h
	paths := []string{}
	names, err := h.dirNames(unitPath + ".d")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		paths = append(paths, unitPath+".d/"+name)
	}
	paths = append(paths, unitPath)
	var out []keptFile
	for i, path := range paths {
		old := oldUnitPath + strings.TrimPrefix(path, unitPath)
		was, known := m.file(old)
		fi, err := os.Lstat(h.Root + path)
		if err != nil || !fi.Mode().IsRegular() {
			if path == unitPath && known {
				m.say(path + " is not there any more, or it is a link: the old unit comes back as it was before the move")
				out = append(out, was)
				continue
			}
			return nil, errors.New(path + " is not a plain file; look at it, move it away as root")
		}
		data, err := readCapped(h.Root + path)
		if err != nil {
			return nil, errors.New("cannot read " + path + "; check it as root")
		}
		if known && sumOf(data) == was.NewSHA256 {
			out = append(out, was)
			continue
		}
		text := string(data)
		switch {
		case path == unitPath:
			text = oldUnitText(text)
		case isUnitText(path):
			text = toNodkey.renameUnit(text)
		}
		f := keptFile{Path: old, Kept: "changed-" + strconv.Itoa(i) + "-" + filepath.Base(old), Mode: fi.Mode().Perm(), GID: fileGroup(fi),
			SHA256: sumOf([]byte(text)), New: path, NewSHA256: sumOf(data)}
		if _, err := h.put(keptDir+"/"+f.Kept, strings.NewReader(text), 0o600, f.GID); err != nil {
			return nil, err
		}
		h.did("kept the changed " + path)
		m.say(path + " changed after the move: " + old + " gets the change, with the old names")
		out = append(out, f)
	}
	if len(names) > 0 && m.st.DropIns == 0 {
		m.st.DropIns = 0o755
	}
	if !h.exists(unitPath) {
		// The whole unit is gone, such as after a power cut: its drop-ins
		// that are gone too come back with it.
		for _, f := range unitFiles(m.st.Files) {
			if !slices.ContainsFunc(out, func(o keptFile) bool { return o.Path == f.Path }) {
				out = slices.Insert(out, 0, f)
			}
		}
	}
	return out, nil
}

// startNew enables and starts the unit of sealtap, if the old one was so.
func (m *mover) startNew() error {
	h := m.h
	if m.st.Enabled {
		if _, err := h.Run("systemctl", []string{"enable", "--", doctor.Unit}, nil); err != nil {
			return errors.New("systemctl enable " + doctor.Unit + " failed; run it as root, and see what it says")
		}
		h.did("enabled " + doctor.Unit)
	}
	if !m.st.Active {
		m.say(oldUnit + " did not run before the move, so " + doctor.Unit + " was not started")
	} else {
		m.say("Starting " + doctor.Unit)
		if err := h.startUnit(doctor.Unit, binaryPath, m.st.AuditLog); err != nil {
			return err
		}
		m.say(doctor.Unit + " runs and is ready: requests are answered again")
	}
	if _, err := h.Run("journalctl", []string{"--sync"}, nil); err != nil {
		return errors.New("journalctl --sync failed; run it as root, and see what it says")
	}
	what, err := h.verifyAudit(m.st.AuditLog, m.accepted(), false)
	if err != nil {
		return err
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
	h := m.h
	if f, ok := m.file(userUnitDir + "/" + oldUserUnit); ok {
		if err := m.moveUserUnit(f); err != nil {
			return err
		}
	}
	f, ok := m.file(oldBinary)
	if !ok || h.isLink(oldBinary, filepath.Base(binaryPath)) {
		return nil
	}
	if sum, err := h.hashFile(oldBinary); !errors.Is(err, fs.ErrNotExist) && (err != nil || sum != f.SHA256) {
		return errors.New(oldBinary + " changed after the move began; look at it as root. To keep the program that is there now, " +
			"move it away, and run the same command again")
	}
	if err := h.putLink(filepath.Base(binaryPath), oldBinary); err != nil {
		return err
	}
	h.did("linked " + oldBinary)
	m.say("Put a link to sealtap in place of " + oldBinary + ": commands with the old name go on")
	return nil
}

func (m *mover) moveUserUnit(f keptFile) error {
	h := m.h
	changed := func() error {
		if sum, err := h.hashFile(f.Path); !errors.Is(err, fs.ErrNotExist) && (err != nil || sum != f.SHA256) {
			return errors.New(f.Path + changedText)
		}
		return nil
	}
	if err := changed(); err != nil {
		return err
	}
	switch sum, err := h.hashFile(f.New); {
	case err == nil && sum == f.NewSHA256: // it is there
	case !errors.Is(err, fs.ErrNotExist):
		return errors.New(f.New + " is there, and the move did not write it; look at it, move it away as root")
	default:
		text, err := m.newText(f)
		if err != nil {
			return err
		}
		if _, err := h.put(f.New, strings.NewReader(string(text)), f.Mode, f.GID); err != nil {
			return err
		}
		h.did("wrote " + f.New)
	}
	if m.st.UserWants != "" {
		if !h.exists(userWantsDir + "/" + newUserUnit) {
			if err := h.putLink("../"+newUserUnit, userWantsDir+"/"+newUserUnit); err != nil {
				return err
			}
			h.did("enabled " + newUserUnit)
		}
		if old := userWantsDir + "/" + oldUserUnit; h.exists(old) {
			if !h.isLink(old, m.st.UserWants) {
				return errors.New(old + changedText)
			}
			if err := os.Remove(h.Root + old); err != nil {
				return errors.New("cannot remove " + old + "; check it as root")
			}
			h.did("disabled " + oldUserUnit)
		}
	}
	if err := changed(); err != nil {
		return err
	}
	if err := os.Remove(h.Root + f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("cannot remove " + f.Path + "; check it as root")
	}
	h.did("removed " + f.Path)
	m.say("Moved " + f.Path + " to " + f.New)
	return nil
}

func (m *mover) putProgramBack() error {
	h := m.h
	if f, ok := m.file(oldBinary); ok {
		sum, err := h.hashFile(oldBinary)
		switch {
		case err == nil && sum == f.SHA256: // it is there
		case errors.Is(err, fs.ErrNotExist), h.isLink(oldBinary, filepath.Base(binaryPath)):
			// The copy is not a file that others can run: read it, check
			// it, and give the new file its mode.
			if sum, err := h.hashFile(keptDir + "/" + f.Kept); err != nil || sum != f.SHA256 {
				return errors.New("the copy " + keptDir + "/" + f.Kept + " of " + oldBinary + " is not there, or it changed; install nodkey 0.15.x again as " + oldBinary)
			}
			if _, err := h.copyFile(keptDir+"/"+f.Kept, oldBinary, f.Mode, f.GID); err != nil {
				return err
			}
			h.did("put back " + oldBinary)
		default:
			return errors.New(oldBinary + " is another program than the one before the move; look at it, and move it away as root")
		}
		m.say("Put the old program back at " + oldBinary)
	}
	f, ok := m.file(userUnitDir + "/" + oldUserUnit)
	if !ok {
		return nil
	}
	if !h.exists(f.Path) {
		data, err := m.keptText(f)
		if err != nil {
			return err
		}
		if _, err := h.put(f.Path, strings.NewReader(string(data)), f.Mode, f.GID); err != nil {
			return err
		}
		h.did("put back " + f.Path)
	}
	if m.st.UserWants != "" {
		if !h.exists(userWantsDir + "/" + oldUserUnit) {
			if err := h.putLink(m.st.UserWants, userWantsDir+"/"+oldUserUnit); err != nil {
				return err
			}
			h.did("enabled " + oldUserUnit)
		}
		if h.isLink(userWantsDir+"/"+newUserUnit, "../"+newUserUnit) {
			if err := os.Remove(h.Root + userWantsDir + "/" + newUserUnit); err != nil {
				return errors.New("cannot remove " + userWantsDir + "/" + newUserUnit + "; check it as root")
			}
			h.did("disabled " + newUserUnit)
		}
	}
	if sum, err := h.hashFile(f.New); err == nil && sum == f.NewSHA256 {
		if err := os.Remove(h.Root + f.New); err != nil {
			return errors.New("cannot remove " + f.New + "; check it as root")
		}
		h.did("removed " + f.New)
	}
	m.say("Put " + f.Path + " back")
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

// copyFile copies a plain file, and returns the SHA-256 of what it wrote.
func (h *Host) copyFile(from, to string, mode fs.FileMode, gid uint32) (string, error) {
	f, _, err := h.openPlain(from)
	if err != nil {
		return "", errors.New("cannot read " + from + "; check it as root")
	}
	defer func() { _ = f.Close() }()
	return h.put(to, f, mode, gid)
}

// put writes a file of root under another name, syncs it, and gives it its
// name at the end, in place of what is there. Before that, only root can
// read it. It returns the SHA-256 of the content.
func (h *Host) put(path string, r io.Reader, mode fs.FileMode, gid uint32) (string, error) {
	dir := filepath.Dir(h.Root + path)
	fail := errors.New("cannot write " + path + "; check the folder and the free space as root")
	f, err := os.CreateTemp(dir, tempPrefix) // mode 0600
	if err != nil {
		return "", fail
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(r, maxProgram+1))
	if err == nil && n > maxProgram {
		err = fail
	}
	if fi, serr := f.Stat(); err == nil && (serr != nil || fileGroup(fi) != gid) {
		err = f.Chown(-1, int(gid))
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, h.Root+path)
	}
	if err == nil {
		err = syncDir(dir)
	}
	if err != nil {
		return "", fail
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// putLink makes a link, in one step, in place of what is there.
func (h *Host) putLink(target, path string) error {
	tmp := filepath.Dir(h.Root+path) + "/" + tempPrefix + "link"
	_ = os.Remove(tmp)
	err := os.Symlink(target, tmp)
	if err == nil {
		err = os.Rename(tmp, h.Root+path)
	}
	if err == nil {
		err = syncDir(filepath.Dir(h.Root + path))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return errors.New("cannot make the link " + path + "; check the folder as root")
	}
	return nil
}

// makeDir makes the folder path with exactly mode, if it is not there.
func (h *Host) makeDir(path string, mode fs.FileMode) error {
	if h.isDir(path) {
		return nil
	}
	if err := h.makeFolder(folder{path, mode}); err != nil {
		return errors.New("cannot make " + path + "; check it as root")
	}
	h.did("made " + path)
	return nil
}

// removeEmpty removes a folder, if it is there. It fails when something is
// left in it.
func (h *Host) removeEmpty(path string) error {
	if !h.isDir(path) {
		return nil
	}
	if err := os.Remove(h.Root + path); err != nil {
		return errors.New("cannot remove " + path + ": something new is in it; look at it, and move it away as root")
	}
	h.did("removed " + path)
	return nil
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

// The units.

// unitProps are properties of a unit, as systemctl show prints them. A
// property can have several lines.
type unitProps map[string][]string

func (p unitProps) first(key string) string {
	if v := p[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (h *Host) show(unit string, properties ...string) (unitProps, error) {
	out, err := h.Run("systemctl", []string{"show", "--property=" + strings.Join(properties, ","), "--", unit}, nil)
	if err != nil {
		return nil, errors.New("systemctl show " + unit + " failed; run it as root, and see what it says")
	}
	p := unitProps{}
	for line := range strings.Lines(string(out)) {
		if key, value, ok := strings.Cut(strings.TrimRight(line, "\n"), "="); ok {
			p[key] = append(p[key], value)
		}
	}
	return p, nil
}

// off reports whether a unit in this ActiveState has no process.
func off(state string) bool { return state == "inactive" || state == "failed" }

// stopUnit stops a unit, and waits until it is off.
func (h *Host) stopUnit(unit string) error {
	for i := range offPolls {
		p, err := h.show(unit, "ActiveState")
		if err != nil {
			return err
		}
		if off(p.first("ActiveState")) {
			return nil
		}
		if i == 0 {
			// --no-block: the stop can take longer than one run of a program
			// may take.
			if _, err := h.Run("systemctl", []string{"stop", "--no-block", "--", unit}, nil); err != nil {
				return errors.New("systemctl stop " + unit + " failed; run it as root, and see what it says")
			}
			h.did("stopping " + unit)
		}
		h.MoveEnv.Sleep(pollEvery)
	}
	return errors.New(unit + " did not stop; see systemctl status " + unit)
}

// disable disables a unit that is enabled.
func (h *Host) disable(unit string) error {
	p, err := h.show(unit, "UnitFileState")
	if err != nil || p.first("UnitFileState") != "enabled" {
		return err
	}
	if _, err := h.Run("systemctl", []string{"disable", "--", unit}, nil); err != nil {
		return errors.New("systemctl disable " + unit + " failed; run it as root, and see what it says")
	}
	h.did("disabled " + unit)
	return nil
}

// startUnit starts a broker, and waits until it is ready: the status file
// next to its audit log is of the process of the unit, which runs program,
// and names the config that is there now.
func (h *Host) startUnit(unit, program, auditLog string) error {
	config, err := h.hashFile(h.configNow())
	if err != nil {
		return errors.New("cannot read the config of the broker; check it as root")
	}
	if program, err = h.RootProgram(h.Root + program); err != nil {
		return err
	}
	program = strings.TrimPrefix(program, h.Root)
	for range offPolls {
		p, err := h.show(unit, "ActiveState")
		if err != nil {
			return err
		}
		if p.first("ActiveState") == "active" {
			// It runs since an earlier try, and can have loaded another config.
			config = ""
		}
		if p.first("ActiveState") != "deactivating" { // from a stop before
			break
		}
		h.MoveEnv.Sleep(pollEvery)
	}
	if _, err := h.Run("systemctl", []string{"start", "--no-block", "--", unit}, nil); err != nil {
		return errors.New("systemctl start " + unit + " failed; run it as root, and see what it says")
	}
	h.did("started " + unit)
	why := " did not get ready in 2 minutes"
	for range upPolls {
		h.MoveEnv.Sleep(pollEvery)
		p, err := h.show(unit, "ActiveState", "MainPID")
		if err != nil {
			return err
		}
		if p.first("ActiveState") == "failed" {
			why = " does not start"
			break
		}
		pid, _ := strconv.Atoi(p.first("MainPID"))
		if p.first("ActiveState") == "active" && pid > 1 && h.ready(pid, program, auditLog, config) {
			return nil
		}
	}
	return errors.New(unit + why + "; as root, read journalctl -u " + unit + " -b, and fix what it says")
}

// configNow returns the path of the config, whether the folders were moved
// or not.
func (h *Host) configNow() string {
	if h.exists(etcDir + "/broker.toml") {
		return etcDir + "/broker.toml"
	}
	return oldConfig
}

// brokerStatus is what the move reads of the status file of the broker
// (DESIGN.md section 14, "Reload").
type brokerStatus struct {
	PID          int    `json:"pid"`
	Start        uint64 `json:"start"`
	Result       string `json:"result"`
	ConfigSHA256 string `json:"config_sha256"`
}

// ready reports whether the process pid is the broker of program that wrote
// the status file: at its start with this config, or at any time when config
// is "".
func (h *Host) ready(pid int, program, auditLog, config string) bool {
	f, _, err := h.openPlain(filepath.Dir(auditLog) + "/reload-status.json")
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var st brokerStatus
	if err := json.NewDecoder(io.LimitReader(f, maxConfig)).Decode(&st); err != nil {
		return false
	}
	if st.PID != pid || config != "" && (st.Result != "started" || st.ConfigSHA256 != config) {
		return false
	}
	all, err := h.MoveEnv.Processes()
	return err == nil && slices.ContainsFunc(all, func(p Process) bool {
		return p.PID == pid && p.Start == st.Start && p.Exe == program
	})
}

// noProcesses waits until no process of the user is left.
func (h *Host) noProcesses(uid uint32) error {
	var left []string
	for range endPolls {
		all, err := h.MoveEnv.Processes()
		if err != nil {
			return errors.New("cannot read the processes in /proc; run this as root")
		}
		left = nil
		for _, p := range all {
			if p.UID == uid {
				left = append(left, strconv.Itoa(p.PID))
			}
		}
		if len(left) == 0 {
			return nil
		}
		h.MoveEnv.Sleep(pollEvery)
	}
	return errors.New("processes of the broker's user still run: " + strings.Join(left, ", ") + "; see what they are with ps -fp PID, and stop them as root")
}

// sandboxSettings are the properties that protect the broker, its files and
// its memory. The new unit must have each one as the old unit had it.
var sandboxSettings = []string{
	"User", "Group", "DynamicUser", "SupplementaryGroups", "UMask", "Slice", "Delegate",
	"NoNewPrivileges", "CapabilityBoundingSet", "AmbientCapabilities", "SecureBits",
	"ProtectSystem", "ProtectHome", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
	"ProtectControlGroups", "ProtectClock", "ProtectHostname", "ProtectProc", "ProcSubset",
	"PrivateTmp", "PrivateDevices", "PrivateNetwork", "PrivateUsers", "PrivateMounts", "PrivateIPC", "PrivatePIDs",
	"DevicePolicy", "DeviceAllow", "RootDirectory", "RootImage", "MountAPIVFS", "MountFlags",
	"ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "ExecPaths", "NoExecPaths", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem",
	"RestrictAddressFamilies", "RestrictNamespaces", "RestrictRealtime", "RestrictSUIDSGID", "RestrictFileSystems", "RestrictNetworkInterfaces",
	"IPAddressAllow", "IPAddressDeny", "SocketBindAllow", "SocketBindDeny",
	"LockPersonality", "MemoryDenyWriteExecute", "RemoveIPC", "KeyringMode",
	"SystemCallArchitectures", "SystemCallFilter", "SystemCallErrorNumber", "SystemCallLog",
	"StateDirectory", "StateDirectoryMode", "RuntimeDirectory", "RuntimeDirectoryMode", "CacheDirectory", "CacheDirectoryMode",
	"LogsDirectory", "LogsDirectoryMode", "ConfigurationDirectory", "ConfigurationDirectoryMode",
	"LimitCORE", "LimitCORESoft", "MemoryMax", "MemoryHigh", "MemorySwapMax", "MemoryZSwapMax", "TasksMax", "CoredumpFilter",
	"Environment", "EnvironmentFiles", "PassEnvironment", "UnsetEnvironment",
	"StandardInput", "StandardOutput", "StandardError", "LogRateLimitIntervalUSec", "LogRateLimitBurst", "LogNamespace",
	"Type", "Restart", "RestartUSec", "RestartPreventExitStatus", "TimeoutStopUSec", "KillMode",
	"SELinuxContext", "AppArmorProfile", "SmackProcessLabel",
	// The commands: a line in a drop-in can add a program of root.
	"ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "RootDirectoryStartOnly", "PermissionsStartOnly",
	// The credentials, and what journald gets of the anchors.
	"LoadCredential", "LoadCredentialEncrypted", "ImportCredential", "ImportCredentialEx", "SetCredential", "SetCredentialEncrypted",
	"LogLevelMax", "LogFilterPatterns",
}

// sandbox returns the SHA-256 of each of these settings of a unit, with the
// old name as the new one. No value is kept: Environment= can hold a proxy
// with a password.
func (h *Host) sandbox(unit string) (map[string]string, error) {
	p, err := h.show(unit, sandboxSettings...)
	if err != nil {
		return nil, err
	}
	if p.first("User") == "" || p.first("ProtectSystem") == "" {
		return nil, errors.New("systemctl show does not show the settings of " + unit + "; see what it says, as root")
	}
	out := map[string]string{}
	for key, values := range p {
		if slices.Contains(sandboxSettings, key) {
			for i, v := range values {
				// What follows in Exec* is about the process that ran.
				values[i], _, _ = strings.Cut(v, " ; start_time=")
			}
			out[key] = sumOf([]byte(strings.ReplaceAll(strings.Join(values, "\n"), oldName, userName)))
		}
	}
	return out, nil
}

// dropIns returns the drop-ins of a unit that systemd has loaded.
func (h *Host) dropIns(unit string) ([]string, error) {
	p, err := h.show(unit, "DropInPaths")
	if err != nil {
		return nil, err
	}
	return strings.Fields(p.first("DropInPaths")), nil
}

// sameSandbox checks that systemd loaded the new unit with the drop-ins and
// the settings of the old one.
func (h *Host) sameSandbox(st *moveState) error {
	p, err := h.show(doctor.Unit, "LoadState", "FragmentPath", "NeedDaemonReload")
	if err != nil {
		return err
	}
	if p.first("LoadState") != "loaded" || p.first("FragmentPath") != unitPath || p.first("NeedDaemonReload") == "yes" {
		return errors.New("systemd did not load " + unitPath + "; see systemctl status " + doctor.Unit)
	}
	have, err := h.dropIns(doctor.Unit)
	if err != nil {
		return err
	}
	var want []string
	for _, path := range st.DropInPaths {
		if name, ok := strings.CutPrefix(path, oldUnitPath+".d/"); ok {
			path = unitPath + ".d/" + name
		}
		want = append(want, path)
	}
	if !slices.Equal(have, want) {
		return errors.New("systemd has other drop-ins for " + doctor.Unit + " than the move made: it has " + someOf(have) + ", and should have " + someOf(want) +
			"; see systemctl cat " + doctor.Unit + ", and move away as root what is not yours")
	}
	settings, err := h.sandbox(doctor.Unit)
	if err != nil {
		return err
	}
	var other []string
	for _, key := range sandboxSettings {
		if settings[key] != st.Sandbox[key] {
			other = append(other, key)
		}
	}
	if len(other) > 0 {
		return errors.New("systemd shows other values for these settings of " + doctor.Unit + " than for " + oldUnit + ": " + strings.Join(other, ", ") +
			"; a file outside " + oldUnitPath + ".d can change them: see systemctl cat " + doctor.Unit)
	}
	return nil
}
