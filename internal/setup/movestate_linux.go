package setup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"sealtap.dev/sealtap/internal/doctor"
)

// What a move that goes on, and the way back, look at before they change
// anything. Something can have changed the machine while the move stood
// still, such as an old Ansible role. What stands in the way of any step
// that is left must be found here: after the first step, no broker runs.

// nothingChanged reports whether a move stopped before it changed anything
// but its own folder: at the step "keep", or when a power cut lost the
// copies of that step and the old broker is still in its place.
func (m *mover) nothingChanged() bool {
	if m.st.Phase != phaseMove {
		return false
	}
	if m.st.Step == "keep" {
		return true
	}
	var r refusals
	m.canUseCopies(&r, false)
	if len(r) == 0 || !m.h.isPlain(oldBinary) {
		return false
	}
	return m.st.Kind == kindClient || m.h.isPlain(oldUnitPath) && m.h.isDir(oldEtc) && m.h.isDir(oldState)
}

// goOn returns the number of the step from which a stopped move goes on,
// and what stands in its way. This is the step of the mark, or an earlier
// one that is not done any more: a power cut can lose changes, and a person
// or an old Ansible role can undo one.
func (m *mover) goOn() (int, []Refusal) {
	steps := stepsOf(m.st.Kind)
	at := stepIndex(steps, m.st.Step)
	var r refusals
	if at < 0 {
		r.unknownStep()
		return 0, r
	}
	// While the new broker runs, the steps before it are done.
	if m.st.Kind == kindBroker && !m.h.runs(doctor.Unit) {
		if i := slices.IndexFunc(steps[:at], func(s moveStepDef) bool { return s.done != nil && !s.done(m) }); i >= 0 {
			at = i
		}
	}
	m.h.refuseBinary(&r)
	m.canUseCopies(&r, false)
	if m.st.Kind == kindBroker {
		m.h.refuseAgain(m.st, &r)
		if at <= stepIndex(steps, "unit") {
			m.h.refuseShadows(&r)
		}
		switch {
		case at <= stepIndex(steps, "stop"): // canStopOld looks at it
		case m.h.isPlain(oldUnitPath): // and the new broker runs
			m.refuseOldUnit(&r)
		default:
			m.refuseUnknown(&r, oldUnitPath, func(keptFile) (path, sum string) { return "", "" })
		}
	}
	for _, s := range steps[at:] {
		if s.canDo != nil {
			s.canDo(m, &r)
		}
	}
	return at, r
}

// goBack is goOn for the way back.
func (m *mover) goBack() (int, []Refusal) {
	steps := stepsOf(m.st.Kind)
	at := stepIndex(steps, m.st.Step)
	if m.st.Phase == phaseMoved {
		at = len(steps) - 1
	}
	var r refusals
	if at < 0 {
		r.unknownStep()
		return 0, r
	}
	// The steps after the last one that began have nothing to undo.
	last := at
	for i := stepIndex(steps, m.st.Reached); i > at; i-- {
		if s := steps[i]; s.undone != nil && !s.undone(m) {
			last = max(last, i)
		}
	}
	if stop := stepIndex(steps, "stop"); m.st.Kind == kindBroker && last > stop && m.h.runs(oldUnit) {
		// Something started the old broker. That is good when all but its own
		// step was undone.
		i := slices.IndexFunc(steps[stop+1:], func(s moveStepDef) bool { return s.undone != nil && !s.undone(m) })
		if i < 0 {
			last = stop
		} else {
			r.add(oldUnit+" runs, and the step "+steps[stop+1+i].name+" of the move is not undone yet: something started it, such as an old Ansible role",
				"stop what started it; then as root: systemctl disable --now "+oldUnit+", and run this again")
		}
	}
	at = last
	if at == 0 {
		return at, r // only the folder of the move is left
	}
	m.canUseCopies(&r, true)
	if m.st.Kind == kindBroker {
		m.h.refuseAgain(m.st, &r)
		m.h.refuseBack(m.st, &r)
	}
	for i := at; i >= 0; i-- {
		if s := steps[i]; s.canUndo != nil {
			s.canUndo(m, &r)
		}
	}
	return at, r
}

func (r *refusals) unknownStep() {
	r.add(moveMark+" names a step that this sealtap does not know", "use the sealtap that began the move, or a newer one")
}

// canUseCopies checks the copies of the step "keep". The way back needs only
// those of the files that are not there.
func (m *mover) canUseCopies(r *refusals, back bool) {
	files := m.st.Files
	for _, f := range m.st.Restore { // the changed files that --back keeps
		if !slices.ContainsFunc(files, func(k keptFile) bool { return k.Kept == f.Kept }) {
			files = append(slices.Clip(files), f)
		}
	}
	for _, f := range files {
		if back && !m.isGone(f) {
			continue
		}
		if sum, err := m.h.hashFile(keptDir + "/" + f.Kept); err != nil || sum != f.SHA256 {
			r.add("the copy "+keptDir+"/"+f.Kept+" of "+f.Path+" is not there, or it changed",
				"put the file with the SHA-256 "+f.SHA256+" there as root, such as from a backup; it must be only for root")
		}
	}
}

// The step "stop".

func (m *mover) oldIsOff() bool {
	links, err := m.h.wantedBy(oldUnit)
	return err == nil && len(links) == 0 && m.h.isLink(oldUnitPath, "/dev/null") && !m.h.runs(oldUnit) &&
		!slices.ContainsFunc(unitFiles(m.st.Files), func(f keptFile) bool { return f.Path != oldUnitPath && m.h.exists(f.Path) })
}

func (m *mover) canStopOld(r *refusals) {
	if m.h.isLink(oldUnitPath, "/dev/null") {
		// The drop-ins that are left are those of the copies, or new ones.
		m.refuseUnknown(r, oldUnitPath, func(f keptFile) (path, sum string) { return f.Path, f.SHA256 })
		return
	}
	if err := m.oldUnitChanged(); err == nil {
		return
	}
	if m.st.Reached == "stop" {
		r.add("the unit of nodkey or a drop-in"+changedText, "as root: sealtap setup move --back, then sealtap setup move --check")
		return
	}
	m.refuseOldUnit(r)
}

// refuseOldUnit is for a unit of nodkey that is there after the move put the
// mask in its place.
func (m *mover) refuseOldUnit(r *refusals) {
	r.add("something put "+oldUnitPath+" there, or changed it, after the move masked it",
		"find out what it was, such as an old Ansible role, and stop that; then as root: systemctl disable --now "+oldUnit+
			", move "+oldUnitPath+" and "+oldUnitPath+".d away if they are there, and systemctl mask "+oldUnit)
}

func (m *mover) oldIsBack() bool {
	files := m.st.Restore
	if len(files) == 0 {
		files = unitFiles(m.st.Files)
	}
	if slices.ContainsFunc(files, func(f keptFile) bool { return !m.h.isPlain(f.Path) }) {
		return false
	}
	p, err := m.h.show(oldUnit, "UnitFileState")
	return err == nil && (!m.st.Enabled || p.first("UnitFileState") == "enabled")
}

func (m *mover) canStartOld(r *refusals) {
	if m.st.Reached == "stop" {
		return // what is there now stays as it is
	}
	if m.h.exists(oldUnitPath) && !m.h.isLink(oldUnitPath, "/dev/null") {
		restore := m.st.Restore
		if len(restore) == 0 {
			restore = unitFiles(m.st.Files)
		}
		i := slices.IndexFunc(restore, func(f keptFile) bool { return f.Path == oldUnitPath })
		if sum, err := m.h.hashFile(oldUnitPath); i < 0 || err != nil || sum != restore[i].SHA256 {
			m.refuseOldUnit(r)
			return
		}
	}
	m.refuseUnknown(r, oldUnitPath, func(f keptFile) (path, sum string) { return f.Path, f.SHA256 })
}

// refuseUnknown looks for drop-ins of a unit that are not those of the move.
func (m *mover) refuseUnknown(r *refusals, unit string, is func(keptFile) (path, sum string)) {
	names, err := m.h.dirNames(unit + ".d")
	if err != nil {
		r.err(err, "it must be a folder of root")
		return
	}
	for _, name := range names {
		path := unit + ".d/" + name
		sum, err := m.h.hashFile(path)
		if err == nil && slices.ContainsFunc(append(slices.Clip(m.st.Restore), m.st.Files...), func(f keptFile) bool {
			p, s := is(f)
			return p == path && s == sum
		}) {
			continue
		}
		r.add(path+" is new, or it changed: the move did not leave it so", "look at it; keep what you need of it, and move it away as root")
	}
}

// The step "folders".

var movedFolders = [][2]string{{oldState, stateDir}, {oldEtc, etcDir}}

func (m *mover) foldersMoved() bool {
	return !slices.ContainsFunc(movedFolders, func(p [2]string) bool { return !m.h.isLink(p[0], userName) || !m.h.isDir(p[1]) })
}

func (m *mover) foldersBack() bool {
	return !slices.ContainsFunc(movedFolders, func(p [2]string) bool { return !m.h.isDir(p[0]) || m.h.exists(p[1]) })
}

// canMoveFolders is for both ways: each folder has the old or the new name.
func (m *mover) canMoveFolders(r *refusals) {
	for _, p := range movedFolders {
		from, to := p[0], p[1]
		switch {
		case m.h.isDir(from) && !m.h.exists(to), m.h.isDir(to) && (!m.h.exists(from) || m.h.isLink(from, userName)):
		default:
			r.add(from+" and "+to+notAsLeft, findLive)
		}
	}
}

// The step "user".

func (m *mover) userRenamed() bool { return m.isUser(userName, stateDir) }
func (m *mover) userBack() bool    { return m.isUser(oldName, m.st.Home) }

// isUser reports whether the user and the group name are those of the
// broker.
func (m *mover) isUser(name, home string) bool {
	u, found, err := m.h.passwd(name)
	gid, foundGroup, gerr := m.h.group(name)
	return err == nil && gerr == nil && found && foundGroup && u.UID == m.st.UID && u.GID == m.st.GID && gid == m.st.GID && u.Home == home
}

func (m *mover) canRenameUser(r *refusals)     { m.refuseUser(r, oldName, userName, stateDir) }
func (m *mover) canRenameUserBack(r *refusals) { m.refuseUser(r, userName, oldName, m.st.Home) }

// refuseUser finds what would stop changeUser: such as a new user nodkey
// that an old Ansible role made, with another ID than the files have.
func (m *mover) refuseUser(r *refusals, from, to, home string) {
	uid, gid := strconv.FormatUint(uint64(m.st.UID), 10), strconv.FormatUint(uint64(m.st.GID), 10)
	const same = "check /etc/passwd and /etc/group as root"
	u, found, err := m.h.passwd(to)
	was, wasFound, werr := m.h.passwd(from)
	switch {
	case err != nil || werr != nil:
		r.add("cannot read /etc/passwd", "run this as root")
	case found && u.UID != m.st.UID:
		r.add("there is a user "+to+" with the user ID "+strconv.FormatUint(uint64(u.UID), 10)+", and the files of the broker belong to the user ID "+uid+
			": something made it after the move began, such as an old Ansible role",
			"stop what made it. Look at what it has, as root: ps -u "+to+", and find / -xdev -user "+to+". Files under "+stateDir+" and "+oldState+
				" are those of the broker: leave them, its next start takes them back. Then: userdel "+to+
				" (never with -r: its home directory leads to the live files), and groupdel "+to+" if this group is still there")
		return
	case found && (u.GID != m.st.GID || u.Home != home):
		r.add("the user "+to+" does not have the group ID "+gid+" and the home directory "+home, same)
	case !found && (!wasFound || was.UID != m.st.UID || was.GID != m.st.GID):
		r.add("/etc/passwd has no user "+from+" or "+to+" with the user ID "+uid+" and the group ID "+gid, same)
	}
	g, found, err := m.h.group(to)
	wasID, wasFound, werr := m.h.group(from)
	switch {
	case err != nil || werr != nil:
		r.add("cannot read /etc/group", "run this as root")
	case found && g != m.st.GID:
		r.add("there is a group "+to+" with the group ID "+strconv.FormatUint(uint64(g), 10)+", and the group of the broker has the ID "+gid+
			": something made it after the move began, such as an old Ansible role",
			"stop what made it. Look at what it has, as root: getent group "+to+", and find / -xdev -group "+to+". Then: groupdel "+to)
	case !found && (!wasFound || wasID != m.st.GID):
		r.add("/etc/group has no group "+from+" or "+to+" with the group ID "+gid, same)
	}
}

// refuseAccounts looks at what usermod and groupmod need.
func (h *Host) refuseAccounts(r *refusals) {
	for _, name := range []string{"usermod", "groupmod"} {
		if _, err := h.Run(name, []string{"--help"}, nil); err != nil {
			r.add("the program "+name+" is not there", "install the package with it, such as passwd or shadow-utils")
		}
	}
	for _, name := range []string{"passwd", "group", "shadow", "gshadow"} {
		if path := "/etc/" + name + ".lock"; h.exists(path) {
			r.add("another program changes the accounts now, or was stopped while it did: "+path+" is there, and "+
				"usermod would fail", "wait until it ends. As root, cat "+path+" shows its process ID; only if no such process runs, remove this one file")
		}
	}
}

// The step "unit".

func (m *mover) unitWritten() bool {
	return !slices.ContainsFunc(unitFiles(m.st.Files), func(f keptFile) bool { return !m.h.isPlain(f.New) })
}

func (m *mover) unitGone() bool { return !m.h.exists(unitPath) && !m.h.exists(unitPath+".d") }

func (m *mover) canWriteUnit(r *refusals) {
	for _, f := range unitFiles(m.st.Files) {
		if f.New != unitPath {
			continue // refuseUnknown looks at the drop-ins
		}
		if sum, err := m.h.hashFile(f.New); !errors.Is(err, fs.ErrNotExist) && (err != nil || sum != f.NewSHA256) {
			r.add(f.New+" is there, and the move did not write it so", "look at it; keep what you need of it, and move it away as root")
		}
	}
	m.refuseUnknown(r, unitPath, func(f keptFile) (path, sum string) { return f.New, f.NewSHA256 })
}

func (m *mover) canRemoveUnit(r *refusals) {
	if len(m.st.Restore) == 0 && !m.unitWasComplete() {
		m.canWriteUnit(r)
		return
	}
	paths := []string{unitPath}
	names, err := m.h.dirNames(unitPath + ".d")
	if err != nil {
		r.err(err, "it must be a folder of root")
	}
	for _, name := range names {
		paths = append(paths, unitPath+".d/"+name)
	}
	for _, path := range paths {
		switch {
		case !m.h.exists(path), path == unitPath && m.h.isLink(path, "/dev/null"):
		case !m.h.isPlain(path):
			r.add(path+" is not a plain file, so --back cannot keep it", "look at it, and move it away as root")
		case len(m.st.Restore) > 0 && !m.isRestored(path):
			r.add(path+" changed, or is new, since --back read the unit, and --back would lose it", "keep what you need of it, and move it away as root")
		}
	}
}

// refuseShadows looks for files that would change the unit of sealtap from
// another folder, where the move does not write.
func (h *Host) refuseShadows(r *refusals) {
	for _, dir := range unitFolders {
		for _, name := range []string{"", ".d", ".wants", ".requires", ".upholds"} {
			path := dir + "/" + doctor.Unit + name
			if dir == filepath.Dir(unitPath) && (name == "" || name == ".d") {
				continue // others look at it
			}
			if h.exists(path) {
				r.add(path+" is there already: it would change "+unitPath, "look at it; keep what you need of it, and move it away as root, then run systemctl daemon-reload")
			}
		}
	}
}

// unitFolders are the folders where systemd looks for the units of the
// system (systemd.unit(5)). /lib is a link to /usr/lib today.
var unitFolders = []string{
	"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early",
	"/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator",
	"/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/generator.late",
}

// wantedBy returns the links in /etc/systemd/system with which other units
// start unit, and those that are another name of it: from systemctl enable,
// from systemctl add-wants, or by hand.
func (h *Host) wantedBy(unit string) ([]string, error) {
	var out []string
	dir := filepath.Dir(unitPath)
	names, err := h.dirNames(dir)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if target, err := os.Readlink(h.Root + dir + "/" + name); err == nil && name != unit && filepath.Base(target) == unit {
			out = append(out, dir+"/"+name)
		}
		if ext := filepath.Ext(name); ext != ".wants" && ext != ".requires" && ext != ".upholds" {
			continue
		}
		path := dir + "/" + name + "/" + unit
		if fi, err := os.Lstat(h.Root + path); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			out = append(out, path)
		}
	}
	return out, nil
}

// refuseDependencies looks for what the units of nodkey have in folders and
// links and not in their files: the move would lose it.
func (h *Host) refuseDependencies(r *refusals, unitText string) {
	for _, dir := range unitFolders {
		for _, key := range []string{"Wants", "Requires", "Upholds"} {
			path := dir + "/" + oldUnit + "." + strings.ToLower(key)
			if h.exists(path) {
				r.add(path+" is there: "+oldUnit+" starts the units in it, and the move would lose this",
					"as root, write them into a drop-in of "+oldUnit+", as "+key+"=UNIT under [Unit] (systemctl edit "+oldUnit+"), "+
						"move this folder away, and run systemctl daemon-reload")
			}
		}
	}
	// What systemctl enable makes from [Install] comes again with the new
	// unit.
	installed := map[string]bool{}
	for _, s := range unitSettings(unitText) {
		if s.key == "[Install] Alias" {
			for name := range strings.FieldsSeq(s.value) {
				installed[name] = true
			}
		}
		for key, ext := range map[string]string{"WantedBy": ".wants", "RequiredBy": ".requires", "UpheldBy": ".upholds"} {
			if s.key == "[Install] "+key {
				for name := range strings.FieldsSeq(s.value) {
					installed[name+ext] = true
				}
			}
		}
	}
	links, err := h.wantedBy(oldUnit)
	if err != nil {
		r.err(err, "run this as root")
	}
	for _, path := range links {
		if name := filepath.Base(path); name != oldUnit {
			if !installed[name] {
				r.add(path+" is a link to "+oldUnit+", and "+oldUnitPath+" does not name it as Alias= under [Install]: the move would lose this name",
					"as root, remove the link; after the move, make it again: ln -s "+unitPath+" "+path)
			}
			continue
		}
		if dir := filepath.Base(filepath.Dir(path)); !installed[dir] {
			target := strings.TrimSuffix(dir, filepath.Ext(dir))
			r.add(path+" is there, and "+oldUnitPath+" does not name "+target+" under [Install]: the move would lose this link",
				"as root, remove the link; after the move, make it again for "+doctor.Unit+", such as with systemctl add-wants "+target+" "+doctor.Unit)
		}
	}
}

// The step "start".

func (m *mover) newRuns() bool {
	p, err := m.h.show(doctor.Unit, "UnitFileState", "ActiveState")
	return err == nil && (!m.st.Enabled || p.first("UnitFileState") == "enabled") && (!m.st.Active || p.first("ActiveState") == "active")
}

func (m *mover) newIsOff() bool {
	p, err := m.h.show(doctor.Unit, "UnitFileState", "ActiveState")
	return err == nil && p.first("UnitFileState") != "enabled" && off(p.first("ActiveState"))
}

// The step "program".

func (m *mover) canLinkProgram(r *refusals) {
	if f, ok := m.file(oldBinary); ok && !m.h.isLink(oldBinary, filepath.Base(binaryPath)) {
		if sum, err := m.h.hashFile(oldBinary); !errors.Is(err, fs.ErrNotExist) && (err != nil || sum != f.SHA256) {
			r.add(oldBinary+" is another program than the one that the move keeps a copy of", "look at it, and move it away as root")
		}
	}
	if f, ok := m.file(userUnitDir + "/" + oldUserUnit); ok {
		m.refuseChanged(r, f.Path, f.SHA256)
		m.refuseChanged(r, f.New, f.NewSHA256)
		if old := userWantsDir + "/" + oldUserUnit; m.st.UserWants != "" && m.h.exists(old) && !m.h.isLink(old, m.st.UserWants) {
			r.add(old+" is not the link that was there before the move", "look at it; keep what you need of it, and move it away as root")
		}
	}
}

func (m *mover) canPutProgramBack(r *refusals) { m.canLinkProgram(r) }

func (m *mover) refuseChanged(r *refusals, path, sum string) {
	if got, err := m.h.hashFile(path); !errors.Is(err, fs.ErrNotExist) && (err != nil || got != sum) {
		r.add(path+" is new, or it changed: the move did not leave it so", "look at it; keep what you need of it, and move it away as root")
	}
}

func (m *mover) programBack() bool {
	if _, ok := m.file(oldBinary); ok && !m.h.isPlain(oldBinary) {
		return false
	}
	f, ok := m.file(userUnitDir + "/" + oldUserUnit)
	return !ok || m.h.isPlain(f.Path) && !m.h.exists(f.New)
}
