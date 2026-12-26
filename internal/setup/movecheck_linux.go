package setup

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/BurntSushi/toml"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/doctor"
)

// What the move looks at before it changes anything. Nothing in this file
// changes a file.

// applyLocks are the locks of what changes a broker host: the setup of
// nodkey, and the apply of the pullgate recipe, with the old and the new
// name.
var applyLocks = []string{"/run/nodkey-setup.lock", "/run/nodkey-broker-apply.lock", "/run/sealtap-broker-apply.lock"}

// takeLocks takes the applyLocks. Without create, it only looks whether
// another program has one, and makes no file.
func (h *Host) takeLocks(create bool) (locks []*os.File, refused []Refusal) {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW
	if create {
		flags |= os.O_CREATE
	}
	for _, path := range applyLocks {
		f, err := os.OpenFile(h.Root+path, flags, 0o600) //nolint:gosec // G304: a fixed path.
		if !create && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			refused = append(refused, Refusal{"cannot open the lock file " + path, "check /run as root"})
			continue
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = f.Close()
			refused = append(refused, Refusal{"a setup or an apply of the pullgate recipe runs: it has the lock " + path,
				"wait until it ends, then run this again; as root, fuser -v " + path + " shows the program"})
			continue
		}
		locks = append(locks, f)
	}
	return locks, refused
}

// MoveCheck says what the move would do on this machine, and what stands in
// its way. It changes nothing.
func (h *Host) MoveCheck(accept []audit.Anchor) (MoveReport, error) {
	locks, busy := h.takeLocks(false)
	defer func() {
		for _, f := range locks {
			_ = f.Close()
		}
	}()
	st, err := h.readMove()
	if err != nil && !errors.Is(err, errNoMove) {
		return MoveReport{}, err
	}
	const again = "Nothing was changed. As root, sealtap setup move goes on, and sealtap setup move --back undoes it."
	switch {
	case st == nil:
	case st.Phase == phaseMoved:
		if s := h.MoveStep(); s != nil {
			return MoveReport{State: "This machine was moved from nodkey " + st.From + " to sealtap already.", Refusals: []Refusal{{s.Detail, s.Fix}},
				Next: "Nothing was changed."}, nil
		}
		return MoveReport{State: "This machine was moved from nodkey " + st.From + " to sealtap already. " + goBackText,
			Notes: h.moveNotes(st), Next: "There is nothing to do."}, nil
	case st.Phase == phaseBack:
		_, refused := (&mover{h: h, st: st}).goBack()
		return MoveReport{State: "A way back to nodkey stopped at the step " + st.Step + ".", Refusals: append(busy, refused...),
			Next: "Nothing was changed. As root, sealtap setup move --back goes on."}, nil
	default:
		m := &mover{h: h, st: st}
		if m.nothingChanged() {
			if len(accept) == 0 {
				accept = m.accepted()
			}
			break
		}
		// One of the two ways can be open when the other one is not.
		_, refused := m.goOn()
		_, back := m.goBack()
		var notes []string
		for _, x := range back {
			if !slices.Contains(refused, x) {
				notes = append(notes, "sealtap setup move --back does not start now: "+x.String())
			}
		}
		return MoveReport{State: "The move from nodkey " + st.From + " stopped at the step " + st.Step + ".",
			Refusals: append(busy, refused...), Notes: notes, Next: again}, nil
	}
	st, r := h.lookAtMove(accept)
	r.Refusals = append(busy, r.Refusals...)
	switch {
	case len(r.Refusals) > 0:
		r.Next = "Nothing was changed. The move does not start before the " + strconv.Itoa(len(r.Refusals)) + " refused thing(s) above are fixed."
	case st == nil:
		r.Next = "There is nothing to do."
	default:
		r.Next = "Nothing was changed. The move can start now, as root: sealtap setup move"
	}
	return r, nil
}

// refusals collects what stands in the way.
type refusals []Refusal

func (r *refusals) add(what, fix string) { *r = append(*r, Refusal{what, fix}) }

func (r *refusals) err(err error, fix string) {
	r.add(strings.ReplaceAll(err.Error(), "\n", "; "), fix)
}

var nodkeyVersion = regexp.MustCompile(`^nodkey ([0-9A-Za-z.+-]{1,64})\n?$`)

// movableVersion matches the versions of nodkey whose broker can move. An
// older one wrote no grant_started entry, so its grants would end, and it
// has other settings.
var movableVersion = regexp.MustCompile(`^0\.15\.[0-9]{1,9}$`)

const updateNodkey = "as root, update nodkey first: nodkey update --version 0.15.0, then systemctl restart nodkey"

// lookAtMove looks at a machine whose move did not begin. It returns the
// state for the mark file, or nil when there is nothing to move.
func (h *Host) lookAtMove(accept []audit.Anchor) (*moveState, MoveReport) {
	st := &moveState{Format: moveFormat, Kind: kindClient, Version: h.Version, Step: "keep"}
	var r refusals
	if found := h.nodkeyTraces(); len(found) > 0 {
		st.Kind = kindBroker
		if h.hasMoved() {
			s := h.MoveStep()
			r.add(s.Detail, s.Fix)
			return nil, MoveReport{State: "This machine was moved from nodkey to sealtap already.", Refusals: r}
		}
	}
	if h.exists(moveDir) {
		if fi, err := os.Lstat(h.Root + moveDir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 || !h.ownedBy(fi, h.RootUID) {
			r.add(moveDir+" is there, and is not a folder of root with mode 0700", "look at it, and move it away as root")
		}
	}
	h.refuseBinary(&r)
	h.lookAtProgram(st, &r)
	h.lookAtUserUnit(st, &r)
	if st.Kind == kindClient {
		if len(st.Files) == 0 && len(r) == 0 {
			state := "There is no nodkey on this machine: no " + oldBinary + ", and no broker of it."
			if h.isLink(oldBinary, filepath.Base(binaryPath)) {
				state = "This machine was moved from nodkey to sealtap already: " + oldBinary + " is a link to sealtap."
			}
			return nil, MoveReport{State: state, Notes: h.moveNotes(st)}
		}
		return st, MoveReport{State: "This machine has nodkey " + st.From + ", and no broker. The move to sealtap " + h.Version + " would:",
			Plan: []string{"keep a copy of " + h.fileList(st) + " in " + keptDir,
				"put a link to sealtap in place of " + oldBinary + h.userUnitPlan(st) + ". Nothing is restarted, and nothing in a home folder changes"},
			Refusals: r, Notes: h.moveNotes(st)}
	}
	h.lookAtBroker(st, accept, &r)
	return st, MoveReport{State: "This machine has a broker of nodkey " + st.From + ". The move to sealtap " + h.Version + " would:",
		Plan: h.brokerPlan(st), Refusals: r, Notes: h.moveNotes(st)}
}

func (h *Host) fileList(st *moveState) string {
	var paths []string
	for _, f := range st.Files {
		paths = append(paths, f.Path)
	}
	return strings.Join(paths, ", ")
}

func (h *Host) userUnitPlan(st *moveState) string {
	if !slices.ContainsFunc(st.Files, func(f keptFile) bool { return f.Path == userUnitDir+"/"+oldUserUnit }) {
		return ""
	}
	return ", and move " + userUnitDir + "/" + oldUserUnit + " to " + newUserUnit
}

func (h *Host) brokerPlan(st *moveState) []string {
	run := "enable and start " + doctor.Unit + ", wait until it is ready, and check the audit log with the journal of both units"
	if !st.Active {
		run = "leave " + doctor.Unit + " off, as " + oldUnit + " is off now, and check the audit log with the journal of both units"
	}
	return []string{
		"keep a copy of " + h.fileList(st) + " in " + keptDir,
		"stop, disable and mask " + oldUnit + ". From here on every request is refused, until " + doctor.Unit + " is ready",
		"check the audit log again, up to its last entry",
		"rename " + oldState + " to " + stateDir + " and " + oldEtc + " to " + etcDir + ", and leave links with the old names",
		"rename the user and the group " + oldName + " to " + userName + "; the user ID " + strconv.FormatUint(uint64(st.UID), 10) + " stays, so no file changes its owner",
		"write " + unitPath + " and its drop-ins: the old ones, byte for byte, with only the names changed; and see that systemd shows the same sandbox",
		run,
		"put a link to sealtap in place of " + oldBinary + h.userUnitPlan(st),
	}
}

// refuseBinary checks the installed sealtap: the new unit starts it.
func (h *Host) refuseBinary(r *refusals) {
	if s := h.checkBinary(); s.State != Done {
		r.add(s.Detail, s.Fix)
		return
	}
	path, err := h.RootProgram(h.Root + binaryPath)
	if err != nil {
		r.err(err, "install sealtap as root with install.sh")
		return
	}
	if out, err := h.MoveEnv.Installed(path); err != nil || strings.TrimSuffix(out, "\n") != "sealtap "+h.Version {
		r.add(binaryPath+" is not the sealtap "+h.Version+" that runs now", "run the installed one: "+binaryPath+" setup move --check")
	}
}

// addFile adds a file that the move replaces to st.
func (h *Host) addFile(st *moveState, r *refusals, path, newPath string) {
	fi, err := os.Lstat(h.Root + path)
	if err != nil || !fi.Mode().IsRegular() {
		r.add(path+" is not a plain file", "look at it; put a plain file of root there, or move it away")
		return
	}
	if state, detail := h.rootFile(path); state != Done {
		r.add(detail, "only root may own this file and the folders on the way, and write to them; check them as root")
		return
	}
	sum, err := h.hashFile(path)
	if err != nil {
		r.add("cannot read "+path, "run this as root")
		return
	}
	st.Files = append(st.Files, keptFile{Path: path, Kept: strconv.Itoa(len(st.Files)) + "-" + filepath.Base(path),
		Mode: fi.Mode().Perm(), GID: fileGroup(fi), SHA256: sum, New: newPath})
}

// lookAtProgram looks at the program of nodkey.
func (h *Host) lookAtProgram(st *moveState, r *refusals) {
	fi, err := os.Lstat(h.Root + oldBinary)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if st.Kind == kindBroker {
			r.add(oldBinary+" is not there", "install nodkey 0.15.x there, as root; the move needs the program that the broker runs")
		}
		return
	case err == nil && fi.Mode()&fs.ModeSymlink != 0 && h.isLink(oldBinary, filepath.Base(binaryPath)) && st.Kind == kindClient:
		return
	}
	before := len(*r)
	h.addFile(st, r, oldBinary, "")
	if len(*r) > before {
		return
	}
	path, err := h.RootProgram(h.Root + oldBinary)
	if err != nil {
		r.err(err, "install nodkey again as root")
		return
	}
	out, err := h.MoveEnv.Installed(path)
	m := nodkeyVersion.FindStringSubmatch(out)
	if err != nil || m == nil {
		r.add(oldBinary+" does not say its version", "run nodkey version, and install nodkey again as root")
		return
	}
	st.From = m[1]
	if st.Kind == kindBroker && !movableVersion.MatchString(st.From) {
		r.add("the broker is nodkey "+st.From+", and only 0.15.x can move: before it, a restart ends the grants", updateNodkey)
	}
}

// lookAtUserUnit looks at the unit of the Ansible role for the ssh-agent.
func (h *Host) lookAtUserUnit(st *moveState, r *refusals) {
	path := userUnitDir + "/" + oldUserUnit
	if !h.exists(path) {
		return
	}
	h.addFile(st, r, path, userUnitDir+"/"+newUserUnit)
	for _, p := range []string{userUnitDir + "/" + newUserUnit, userWantsDir + "/" + newUserUnit} {
		if h.exists(p) {
			r.add(p+" is there already, next to "+path, "both would start an ssh-agent; as root, remove the one that is not used")
		}
	}
	if target, err := os.Readlink(h.Root + userWantsDir + "/" + oldUserUnit); err == nil {
		st.UserWants = target
	}
}

// lookAtBroker looks at everything of a broker host.
func (h *Host) lookAtBroker(st *moveState, accept []audit.Anchor, r *refusals) {
	if !h.systemdRuns() {
		r.add("systemd does not run on this machine", "run the move on the running broker host, not in an image of it")
		return
	}
	h.refuseAccounts(r)
	h.lookAtOldUnit(st, r)
	h.refuseTargets(r)
	h.refuseShadows(r)
	h.lookAtUser(st, r)
	h.refuseFolder(r, oldEtc, h.RootUID, 0o022)
	h.refuseFolder(r, oldState, st.UID, 0o077)
	h.refusePullgate(r)
	h.lookAtData(st, accept, r)
	h.refuseProcesses(st, r)
}

// lookAtOldUnit checks that the broker is set up as docs/setup.md has it.
func (h *Host) lookAtOldUnit(st *moveState, r *refusals) {
	const own = "the move knows only the unit of the docs; put it back to that form as root (put your own settings into a drop-in: systemctl edit " +
		oldUnit + "), or move this broker by hand"
	p, err := h.show(oldUnit, "LoadState", "ActiveState", "UnitFileState", "FragmentPath", "DropInPaths", "NeedDaemonReload", "User", "Group", "ExecStart")
	if err != nil {
		r.err(err, "see what systemctl says")
		return
	}
	if fi, err := os.Lstat(h.Root + oldUnitPath); err != nil || !fi.Mode().IsRegular() || p.first("LoadState") != "loaded" || p.first("FragmentPath") != oldUnitPath {
		r.add("there is a part of a nodkey broker ("+strings.Join(h.nodkeyTraces(), ", ")+"), but "+oldUnitPath+" is not the unit that systemd has loaded",
			"find out whether a broker uses this part: see systemctl cat "+oldUnit+", and the newest entry of its audit log. "+
				"If one does, put its unit there as root, and run systemctl daemon-reload and systemctl restart "+oldUnit+". "+
				"Move these files away only when you know that no broker needs them")
		return
	}
	if p.first("NeedDaemonReload") == "yes" {
		r.add("systemd did not read the newest text of "+oldUnit, "as root: systemctl daemon-reload, then systemctl restart "+oldUnit)
	}
	switch s := p.first("UnitFileState"); s {
	case "enabled", "disabled":
		st.Enabled = s == "enabled"
	default:
		r.add(oldUnit+" is "+strconv.Quote(s)+", neither enabled nor disabled", own)
	}
	switch s := p.first("ActiveState"); s {
	case "active", "inactive", "failed":
		st.Active = s == "active"
	default:
		r.add(oldUnit+" is "+strconv.Quote(s)+": it starts or stops now", "wait until it runs well, or read journalctl -u "+oldUnit+" -b and fix it")
	}
	if p.first("User") != oldName || p.first("Group") != "" && p.first("Group") != oldName {
		r.add(oldUnit+" does not run as the user and the group "+oldName, own)
	}
	if !oldCommand(p["ExecStart"]) {
		r.add(oldUnit+" does not run exactly "+oldBinary+" broker with "+oldConfig, own)
	}
	h.addFile(st, r, oldUnitPath, unitPath)
	// Its text and that of its drop-ins, for refuseDependencies.
	text := h.refuseHalfRenamed(r, oldUnitPath)
	defer func() { h.refuseDependencies(r, text) }()
	// Its drop-ins: only the folder next to it moves.
	dropDir := oldUnitPath + ".d"
	for path := range strings.FieldsSeq(p.first("DropInPaths")) {
		if filepath.Dir(path) != dropDir && strings.Contains(path, oldName) {
			r.add("the drop-in "+path+" is not in "+dropDir, "move it there as root, then run systemctl daemon-reload")
		}
	}
	fi, err := os.Lstat(h.Root + dropDir)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil || !fi.IsDir() || !h.ownedBy(fi, h.RootUID) || fi.Mode().Perm()&0o022 != 0 {
		r.add(dropDir+" is not a folder that only root can change", "check it as root")
		return
	}
	st.DropIns = fi.Mode().Perm()
	names, err := h.dirNames(dropDir)
	if err != nil {
		r.err(err, "run this as root")
	}
	for _, name := range names {
		h.addFile(st, r, dropDir+"/"+name, unitPath+".d/"+name)
		if isUnitText(name) {
			text += "\n" + h.refuseHalfRenamed(r, dropDir+"/"+name)
		}
	}
}

// refuseHalfRenamed checks that the move finds each name in a unit file, and
// returns the text of the file.
func (h *Host) refuseHalfRenamed(r *refusals, path string) string {
	data, err := readCapped(h.Root + path)
	if err != nil {
		return "" // addFile says so
	}
	if keys := namesLeft(string(data)); len(keys) > 0 {
		r.add(path+" has the name nodkey in "+strings.Join(keys, ", ")+" in a form that the move cannot change, such as a value that goes on in the next line",
			"as root, write each value in one line, with one space between the words and no quotes; then run systemctl daemon-reload, and systemctl restart "+oldUnit)
	}
	return string(data)
}

// oldCommand reports whether the lines of ExecStart that systemctl show
// prints are the one command of the example unit.
func oldCommand(lines []string) bool {
	if len(lines) != 1 {
		return false
	}
	_, rest, ok := strings.Cut(lines[0], "argv[]=")
	argv, _, ok2 := strings.Cut(rest, " ; ")
	return ok && ok2 && slices.Contains([]string{oldBinary + " broker", oldBinary + " broker --config " + oldConfig,
		oldBinary + " broker --config=" + oldConfig}, argv)
}

// refuseTargets checks that nothing has the new names yet.
func (h *Host) refuseTargets(r *refusals) {
	// A broker of sealtap can have run here: then these are its live files.
	// So no text says to remove something.
	fix := "the move never replaces or merges it. No audit log of a sealtap broker is there, so a new Ansible role or a person can have made it before the move. " +
		"Look at it: if it is not used, move it away as root (never /etc/nodkey or /var/lib/nodkey)"
	account := fix + "; for a user or a group that nothing uses: userdel sealtap (without -r), groupdel sealtap"
	if h.exists(stateDir+"/audit.jsonl") || h.runs(doctor.Unit) {
		fix = "a broker of sealtap runs or ran here, next to the one of nodkey. Remove nothing. Find out which one your clients use: compare the pins that both " +
			"write to the journal at their start, and the newest entries of both audit logs; then see docs/setup.md section 13"
		account = fix
	}
	for _, path := range []string{etcDir, stateDir, unitPath, unitPath + ".d"} {
		if h.exists(path) {
			r.add(path+" is there already", fix)
		}
	}
	if p, err := h.show(doctor.Unit, "LoadState"); err != nil || p.first("LoadState") != "not-found" && !h.exists(unitPath) {
		r.add("systemd has a unit "+doctor.Unit+" already", fix)
	}
	if _, found, err := h.passwd(userName); err != nil || found {
		r.add("there is a user "+userName+" already", account)
	}
	if _, found, err := h.group(userName); err != nil || found {
		r.add("there is a group "+userName+" already", account)
	}
}

// lookAtUser finds the user and the group that change their names.
func (h *Host) lookAtUser(st *moveState, r *refusals) {
	u, found, err := h.passwd(oldName)
	gid, foundGroup, gerr := h.group(oldName)
	if err != nil || gerr != nil || !found || !foundGroup {
		r.add("the user or the group "+oldName+" is not in /etc/passwd and /etc/group, where usermod changes it",
			"check getent passwd "+oldName+" and getent group "+oldName+"; a user of a directory service cannot move this way")
		return
	}
	if u.UID == 0 || u.GID != gid {
		r.add("the user "+oldName+" is root, or its group is not the group "+oldName, "check /etc/passwd as root")
		return
	}
	st.UID, st.GID, st.Home = u.UID, gid, u.Home
}

// refuseFolder checks a folder that the move renames, and the way to it.
func (h *Host) refuseFolder(r *refusals, path string, owner uint32, others fs.FileMode) {
	for dir := filepath.Dir(path); dir != "/"; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(h.Root + dir)
		if err != nil || !fi.IsDir() || !h.ownedBy(fi, h.RootUID) || fi.Mode().Perm()&0o022 != 0 {
			r.add(dir+" is a link, or not a folder that only root can change", "the move renames "+path+" in it; check it as root")
			return
		}
	}
	fi, err := os.Lstat(h.Root + path)
	parent, perr := os.Lstat(h.Root + filepath.Dir(path))
	switch {
	case err != nil || perr != nil || !fi.IsDir():
		r.add(path+" is not there, or it is not a folder", "it must be the folder itself, not a link to another place; put it there as root")
	case !h.ownedBy(fi, owner):
		r.add(path+" does not belong to the user ID "+strconv.FormatUint(uint64(owner), 10), "find out why, then change the owner as root")
	case fi.Mode().Perm()&others != 0:
		r.add(fmt.Sprintf("%s has mode %04o, which lets others in", path, fi.Mode().Perm()), "find out why, then as root: chmod "+modeOf(others)+" "+path)
	case h.deviceOf(path, fi) != h.deviceOf(filepath.Dir(path), parent):
		r.add(path+" is on another file system than "+filepath.Dir(path), "a rename cannot move it; move the files into a folder of "+filepath.Dir(path)+
			" as root, while the broker is stopped")
	}
	data, err := h.Doctor.ReadFile("/proc/self/mountinfo")
	if err != nil {
		r.add("cannot read the mounts in /proc/self/mountinfo", "run this as root")
		return
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) > 4 && (f[4] == path || strings.HasPrefix(f[4], path+"/")) {
			r.add("there is a mount at "+f[4], "a mount does not follow the new name of the folder, and its files are in use. As root: stop "+oldUnit+
				", copy the files (cp -a) to a new folder on the file system of "+filepath.Dir(path)+", unmount "+f[4]+", take it out of /etc/fstab, "+
				"put the new folder in its place, and start "+oldUnit+" again")
		}
	}
}

func (h *Host) deviceOf(path string, fi fs.FileInfo) uint64 {
	if h.device != nil {
		return h.device(path, fi)
	}
	return fileDevice(fi)
}

// modeOf is the mode of a folder that must keep others out.
func modeOf(others fs.FileMode) string {
	if others == 0o077 {
		return "0700"
	}
	return "0755"
}

func (h *Host) ownedBy(fi fs.FileInfo, uid uint32) bool {
	owner, ok := fileOwner(fi)
	return ok && owner == uid
}

// lookAtData checks the config and the audit log.
func (h *Host) lookAtData(st *moveState, accept []audit.Anchor, r *refusals) {
	cfg, err := h.Doctor.ReadConfig(h.Root + oldConfig)
	if err != nil {
		r.add("the config does not load in this sealtap, so the new broker would not start: "+err.Error(), "fix "+oldConfig+" as root, then restart "+oldUnit)
		return
	}
	if data, err := readCapped(h.Root + oldConfig); err != nil {
		r.add("cannot read "+oldConfig, "run this as root")
	} else if lines := linesWith(string(data), oldCredentials); len(lines) > 0 {
		r.add("the config names the folder of the credentials of "+oldUnit+" in line "+strings.Join(lines, ", ")+", and the new unit has another one",
			"write ${CREDENTIALS_DIRECTORY}/NAME there as root, then restart "+oldUnit)
	}
	creds := func(p string) bool { return strings.HasPrefix(p, h.Doctor.CredDir+"/") }
	if err := h.Doctor.CheckFiles(cfg, st.UID, creds); err != nil {
		r.add("a file of the config does not pass the checks of the broker, so the new broker would not start: "+err.Error(), "change the owner or the mode as the error says")
	}
	st.AuditLog = cfg.AuditLog
	started, err := h.lastStarted(cfg.AuditLog)
	switch {
	case err != nil:
		r.err(err, "check the audit log as root (docs/setup.md section 12)")
		return
	case !movableVersion.MatchString(started):
		what := "no broker started with this audit log yet"
		if started != "" {
			what = "the newest start in the audit log is of nodkey " + strconv.Quote(started)
		}
		r.add(what+", and the move needs a start of 0.15.x: its entries bring the grants back", updateNodkey)
	}
	for _, a := range accept {
		st.Accept = append(st.Accept, a.String())
	}
	if _, err := h.verifyAudit(cfg.AuditLog, accept, !st.Active); err != nil {
		r.err(err, "find out why (docs/setup.md section 12); a gap that you know to be harmless, such as after a power cut, passes with --accept-open SEQ:HASH. "+
			"SEQ:HASH is the head of that open line; to see it, as root: journalctl -u nodkey -u sealtap -o cat | grep \"audit open\"")
	}
}

// verifyAudit checks the audit log with the journal of both units, as
// sealtap audit verify does. The journal is read first, so a running broker
// can write more entries. With all, the last entry must have an anchor too.
func (h *Host) verifyAudit(path string, accept []audit.Anchor, all bool) (string, error) {
	journal, err := h.MoveEnv.Journal([]string{oldUnit, doctor.Unit})
	if err != nil {
		return "", errors.New("cannot read the journal of " + oldUnit + " and " + doctor.Unit + "; see what journalctl -u nodkey -u sealtap says, as root")
	}
	f, _, err := h.openPlain(path)
	if err != nil {
		return "", errors.New("cannot read the audit log " + path + "; check it as root")
	}
	defer func() { _ = f.Close() }()
	res, err := audit.VerifyJournal(f, journal, nil, accept)
	if err != nil {
		return "", fmt.Errorf("the audit log %s does not pass its check: %s", path, strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	if all && res.NewestAnchor != res.Last.Seq { // no anchor at all is an error above
		return "", fmt.Errorf("the journal has no anchor of the last entry %d of the audit log %s (the newest one is of entry %d), "+
			"so nothing proves it", res.Last.Seq, path, res.NewestAnchor)
	}
	return fmt.Sprintf("%d entries, %d anchors in the journal, all match", res.Entries, res.Anchors), nil
}

// lastStarted returns the version in the newest broker_started entry of the
// audit log, or "".
func (h *Host) lastStarted(path string) (string, error) {
	f, _, err := h.openPlain(path)
	if err != nil {
		return "", errors.New("cannot read the audit log " + path)
	}
	defer func() { _ = f.Close() }()
	version := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, audit.MaxLineSize+1)
	for sc.Scan() {
		if !bytes.Contains(sc.Bytes(), []byte("broker_started")) {
			continue
		}
		var e struct {
			Event   string `json:"event"`
			Version string `json:"version"`
		}
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Event == "broker_started" {
			version = e.Version
		}
	}
	if sc.Err() != nil {
		return "", errors.New("cannot read the audit log " + path)
	}
	return version, nil
}

// refusePullgate checks that no instance of pullgate changes the broker
// while the move runs, or has half of an apply in the folders.
func (h *Host) refusePullgate(r *refusals) {
	for _, name := range h.pullgateInstances(r) {
		dir := "/var/lib/pullgate/" + name
		if !h.exists(dir + "/paused") {
			r.add("the pullgate instance "+name+" is active: it would change the broker with the old recipe",
				"as root: pullgate status "+name+" --pause")
		}
		data, err := readCapped(h.Root + dir + "/state.json")
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var st struct {
			InProgress json.RawMessage `json:"in_progress"`
		}
		if err != nil || json.Unmarshal(data, &st) != nil {
			r.add("cannot read "+dir+"/state.json of pullgate", "see pullgate status "+name+", as root")
		} else if len(st.InProgress) > 0 && string(st.InProgress) != "null" {
			r.add("the pullgate instance "+name+" has an apply in progress, or one that was cut off", "see pullgate status "+name+", as root, and finish it first")
		}
	}
	for _, etc := range []string{oldEtc, etcDir} {
		for _, dir := range []string{etc, etc + "/credentials"} {
			for _, name := range []string{"pullgate-old", "pullgate-new"} {
				if h.isDir(etc) && h.exists(dir+"/"+name) {
					r.add(dir+"/"+name+" is there: an apply of the pullgate recipe did not finish",
						"compare it with the files next to it as root, put back what is right, and remove it (docs/setup.md, \"Change the config from git with pullgate\")")
				}
			}
		}
	}
}

// pullgateInstances returns the instances of pullgate whose config names
// nodkey or sealtap.
func (h *Host) pullgateInstances(r *refusals) []string {
	files, err := filepath.Glob(h.Root + "/etc/pullgate/*.toml")
	if err != nil {
		return nil // only a wrong pattern
	}
	var names []string
	for _, path := range files {
		name := strings.TrimSuffix(filepath.Base(path), ".toml")
		data, err := readCapped(path)
		if err != nil {
			r.add("cannot read /etc/pullgate/"+name+".toml", "run this as root")
			continue
		}
		if text := string(data); !strings.Contains(text, oldName) && !strings.Contains(text, userName) {
			continue
		}
		// The other configs there, such as listener.toml, name instances only.
		var cfg struct {
			Commands struct {
				Apply []string `toml:"apply"`
			} `toml:"commands"`
		}
		if _, err := toml.Decode(string(data), &cfg); err != nil {
			r.add("cannot read /etc/pullgate/"+name+".toml", "see pullgate doctor, as root")
		} else if len(cfg.Commands.Apply) > 0 {
			names = append(names, name)
		}
	}
	return names
}

// refuseProcesses looks for processes of the user outside the unit: usermod
// would stop at them, in the middle of the move.
func (h *Host) refuseProcesses(st *moveState, r *refusals) {
	if st.UID == 0 {
		return // no user was found
	}
	all, err := h.MoveEnv.Processes()
	if err != nil {
		r.add("cannot read the processes in /proc", "run this as root")
		return
	}
	for _, p := range all {
		inUnit := slices.ContainsFunc(strings.Split(p.Cgroup, "\n"), func(line string) bool {
			return strings.HasSuffix(line, "/"+oldUnit) || strings.Contains(line, "/"+oldUnit+"/") ||
				strings.HasSuffix(line, "/"+doctor.Unit) || strings.Contains(line, "/"+doctor.Unit+"/")
		})
		if p.UID == st.UID && !inUnit {
			r.add("the process "+strconv.Itoa(p.PID)+" runs as the user of the broker, but not in its unit", "see what it is with ps -fp "+strconv.Itoa(p.PID)+
				", and stop it as root")
		}
	}
}

// refuseAgain looks at what can have changed on a broker host since the move
// stopped, or since it was done.
func (h *Host) refuseAgain(st *moveState, r *refusals) {
	if !h.systemdRuns() {
		r.add("systemd does not run on this machine", "run the move on the running broker host, not in an image of it")
	}
	h.refuseAccounts(r)
	h.refusePullgate(r)
	h.refuseProcesses(st, r)
	if _, err := h.Doctor.ReadConfig(h.Root + h.configNow()); err != nil {
		r.add("the config does not load, so no broker would start: "+err.Error(), "fix "+h.configNow()+" as root")
	}
}

// newPaths finds the new folders in the config, and oldCredentials the
// folder where systemd puts the credentials of the old unit.
var (
	newPaths       = regexp.MustCompile(`(?:/etc|/var/lib)/sealtap(?:$|[^A-Za-z0-9._-])|/run/credentials/sealtap\.service`)
	oldCredentials = regexp.MustCompile(`/run/credentials/nodkey\.service`)
)

// linesWith returns the numbers of the lines of a config that match, without
// the comments.
func linesWith(text string, re *regexp.Regexp) []string {
	var lines []string
	n := 0
	for line := range strings.Lines(text) {
		n++
		line, _, _ = strings.Cut(strings.TrimRight(line, "\r\n"), " #")
		if !strings.HasPrefix(strings.TrimSpace(line), "#") && re.MatchString(line) {
			lines = append(lines, strconv.Itoa(n))
		}
	}
	return lines
}

// refuseBack looks at what stands in the way of the way back.
func (h *Host) refuseBack(st *moveState, r *refusals) {
	data, err := readCapped(h.Root + h.configNow())
	if err != nil {
		r.add("cannot read the config of the broker", "run this as root")
		return
	}
	if lines := linesWith(string(data), newPaths); len(lines) > 0 {
		r.add("the config names "+etcDir+" or "+stateDir+", in line "+strings.Join(lines, ", ")+", and nodkey would not find them",
			"put the old paths into these lines: "+oldEtc+" and "+oldState+"; both work now")
	}
	if v, err := h.lastStarted(st.AuditLog); err == nil && !movableVersion.MatchString(v) && !strings.HasPrefix(v, "0.16.") && v != st.Version {
		r.add("the audit log has entries of sealtap "+strconv.Quote(v)+", which nodkey 0.15.x may not know: then every grant ends",
			"stay with sealtap; or first go back to the version of the move, as root: sealtap update --version "+st.Version+", then systemctl restart sealtap")
	}
}

// passwd returns the user name of /etc/passwd.
func (h *Host) passwd(name string) (User, bool, error) {
	f, found, err := h.accountLine("/etc/passwd", name, 7)
	if err != nil || !found {
		return User{}, false, err
	}
	uid, err := strconv.ParseUint(f[2], 10, 32)
	gid, gerr := strconv.ParseUint(f[3], 10, 32)
	if err != nil || gerr != nil {
		return User{}, false, errors.New("cannot read the user " + name + " in /etc/passwd")
	}
	return User{UID: uint32(uid), GID: uint32(gid), Home: f[5]}, true, nil
}

// group returns the ID of the group name of /etc/group.
func (h *Host) group(name string) (uint32, bool, error) {
	f, found, err := h.accountLine("/etc/group", name, 4)
	if err != nil || !found {
		return 0, false, err
	}
	gid, err := strconv.ParseUint(f[2], 10, 32)
	if err != nil {
		return 0, false, errors.New("cannot read the group " + name + " in /etc/group")
	}
	return uint32(gid), true, nil
}

// accountLine returns the fields of the line of name.
func (h *Host) accountLine(path, name string, fields int) ([]string, bool, error) {
	data, err := readCapped(h.Root + path)
	if err != nil {
		return nil, false, errors.New("cannot read " + path)
	}
	for line := range strings.Lines(string(data)) {
		if f := strings.Split(strings.TrimRight(line, "\n"), ":"); f[0] == name && len(f) == fields {
			return f, true, nil
		}
	}
	return nil, false, nil
}

// maxNotes is the most paths or processes in one note.
const maxNotes = 10

func someOf(list []string) string {
	if len(list) > maxNotes {
		return strings.Join(list[:maxNotes], ", ") + " and " + strconv.Itoa(len(list)-maxNotes) + " more"
	}
	return strings.Join(list, ", ")
}

// moveNotes returns what the move leaves alone, and what the person must
// do. It never writes into a home folder, and never restarts a program of
// a user.
func (h *Host) moveNotes(st *moveState) []string {
	var notes []string
	add := func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }
	if st.Kind == kindBroker {
		for _, f := range unitFiles(st.Files) {
			path := f.New
			if !h.exists(path) {
				path = f.Path
			}
			data, err := readCapped(h.Root + path)
			if err != nil {
				continue
			}
			text := string(data)
			if path == f.Path && isUnitText(path) {
				text = toSealtap.renameUnit(text)
			}
			if keys := oldNamesLeft(text); len(keys) > 0 && isUnitText(path) {
				add("the settings %s of %s have the old name in another way than the move knows, so it leaves them as they are; look at them", strings.Join(keys, ", "), path)
			}
		}
		if out, err := h.Run("nft", []string{"list", "table", "inet", oldName}, nil); err == nil && strings.Contains(string(out), "drop") {
			add("the firewall table inet nodkey stays as it is, and counts: it works with the port and the addresses. Its file in %s is reached through the link", oldEtc)
		}
		if names := h.pullgateInstances(new(refusals)); len(names) > 0 {
			add("the pullgate instances %s stay paused: they have the recipe of nodkey. Set them up again with the recipe of sealtap before you resume them (docs/setup.md section 13)", strings.Join(names, ", "))
		}
		if u, found, err := h.passwd(oldName); err == nil && found && st.Phase == phaseMoved && u.UID != st.UID {
			add("there is a user nodkey again, with the user ID %d: something made it after the move, such as an old Ansible role. sealtap does not use it, and "+
				"sealtap setup move --back would refuse to start. As root, look at what it has: find / -xdev -user nodkey. Then: userdel nodkey (never with -r: its "+
				"home directory leads to the live files)", u.UID)
		}
		if fi, err := os.Lstat(h.Root + stateDir); err == nil && st.Phase == phaseMoved && !h.ownedBy(fi, st.UID) {
			add("the files in %s do not belong to the user of the broker: something started the old unit for another user, such as a new user nodkey. "+
				"Keep them. As root, systemctl restart %s gives them back to %s", stateDir, doctor.Unit, userName)
		}
		if units := h.otherUnits(); len(units) > 0 {
			add("these files of systemd name nodkey, and the move does not change them: %s. %s is a mask after the move: change what needs it to %s", someOf(units), oldUnit, doctor.Unit)
		}
	}
	homes, units := h.homes()
	if len(homes) > 0 {
		add("these folders have the config of a client: %s. The move does not change them, and nothing needs to: sealtap reads ~/.config/nodkey too", someOf(homes))
	}
	if len(units) > 0 {
		add("these user units start nodkey ssh-agent: %s. The move does not change them: %s goes on as a link. To change one, as its account: "+
			"systemctl --user disable --now nodkey-ssh-agent, then set up the unit sealtap-ssh-agent (docs/setup.md section 11)", someOf(units), oldBinary)
	}
	if running := h.oldPrograms(st); len(running) > 0 {
		add("these programs run the old nodkey until they start again: %s. For a user unit, as its account: systemctl --user daemon-reload, then restart it; "+
			"or restart the machine", someOf(running))
	}
	return notes
}

// otherUnits returns the files in /etc/systemd/system that name nodkey and
// that the move does not replace.
func (h *Host) otherUnits() []string {
	var out []string
	for _, pattern := range []string{"/*", "/*/*"} {
		files, _ := filepath.Glob(h.Root + "/etc/systemd/system" + pattern)
		for _, path := range files {
			name := strings.TrimPrefix(path, h.Root)
			if name == oldUnitPath || name == unitPath || strings.HasPrefix(name, oldUnitPath+".d/") || strings.HasPrefix(name, unitPath+".d/") ||
				filepath.Base(name) == oldUnit { // the link that enables it
				continue
			}
			if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if data, err := readCapped(path); err == nil && strings.Contains(string(data), oldName) {
				out = append(out, name)
			}
		}
	}
	return out
}

// homes returns the client folders and the user units of nodkey in the home
// folders. It only looks whether they are there.
func (h *Host) homes() (folders, units []string) {
	data, err := readCapped(h.Root + "/etc/passwd")
	if err != nil {
		return nil, nil
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimRight(line, "\n"), ":")
		if len(f) != 7 || !filepath.IsAbs(f[5]) || f[5] == "/" {
			continue
		}
		// Only people and root: a system user has no client.
		if uid, err := strconv.ParseUint(f[2], 10, 32); err != nil || uid != 0 && uid < 1000 || uid >= 65534 {
			continue
		}
		if p := filepath.Join(f[5], ".config/nodkey"); h.isDir(p) {
			folders = append(folders, p)
		}
		if p := filepath.Join(f[5], ".config/systemd/user", oldUserUnit); h.exists(p) {
			units = append(units, p)
		}
	}
	return folders, units
}

// oldPrograms returns the processes that run the program of nodkey, other
// than the broker.
func (h *Host) oldPrograms(st *moveState) []string {
	all, err := h.MoveEnv.Processes()
	if err != nil {
		return nil
	}
	var out []string
	for _, p := range all {
		if exe := strings.TrimSuffix(p.Exe, " (deleted)"); exe == oldBinary && (st.UID == 0 || p.UID != st.UID) {
			out = append(out, fmt.Sprintf("process %d of the user ID %d", p.PID, p.UID))
		}
	}
	return out
}
