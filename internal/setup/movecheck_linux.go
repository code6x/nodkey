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
			if !errors.Is(err, syscall.EWOULDBLOCK) {
				refused = append(refused, Refusal{"cannot lock " + path + ": " + err.Error(), "check /run and the free memory as root"})
				continue
			}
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
	defer func() { closeAll(locks) }()
	st, err := h.readMove()
	if err != nil && !errors.Is(err, errNoMove) {
		return MoveReport{}, err
	}
	m := &mover{h: h, st: st}
	switch {
	case st == nil:
	case m.nothingChanged():
		st.accept(accept)
		accept = m.accepted()
	default:
		st.accept(accept)
		m.heads = len(accept) > 0
		// One of the two ways can be open when the other one is not.
		_, forward := m.look(false)
		_, back := m.look(true)
		r := MoveReport{State: "The move from nodkey " + st.From + " stopped at the step " + st.Step + ".",
			Next: "Nothing was changed. As root, sealtap setup move goes on, and sealtap setup move --back undoes it."}
		refused, other, flag := forward, back, " --back"
		switch st.Phase {
		case phaseMoved:
			r = MoveReport{State: "This machine was moved from nodkey " + st.From + " to sealtap already.", Next: "There is nothing to do."}
			if refused = nil; h.MoveStep() != nil {
				s := h.MoveStep()
				refused, r.Next = []Refusal{{s.Detail, s.Fix}}, "Nothing was changed."
			} else {
				r.State += " " + goBackText
				r.Notes = h.moveNotes(st)
			}
		case phaseBack:
			r.State = "The way back to nodkey stopped at the step " + st.Step + "."
			r.Next = "Nothing was changed. As root, sealtap setup move --back goes on, and sealtap setup move goes to sealtap."
			refused, other, flag = back, forward, ""
		}
		r.Refusals = append(busy, refused...)
		for _, x := range other {
			if !slices.Contains(refused, x) {
				r.Notes = append(r.Notes, "sealtap setup move"+flag+" does not start now: "+x.String())
			}
		}
		return r, nil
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

// first is the error of a step that found them.
func (r refusals) first() error { return errors.New(r[0].String()) }

var nodkeyVersion = regexp.MustCompile(`^nodkey ([0-9A-Za-z.+-]{1,64})\n?$`)

// movableVersion matches the versions of nodkey whose broker can move. An
// older one wrote no grant_started entry, so its grants would end, and it
// has other settings.
var movableVersion = regexp.MustCompile(`^0\.15\.[0-9]{1,9}$`)

const updateNodkey = "as root, update nodkey first: nodkey update --version 0.15.0, then systemctl restart nodkey"

// lookAtMove looks at a machine whose move did not begin. It returns the
// state for the mark file, or nil when there is nothing to move.
func (h *Host) lookAtMove(accept []audit.Anchor) (*moveState, MoveReport) {
	st := &moveState{Format: moveFormat, Kind: kindClient, Phase: phaseMove, Step: moveSteps()[stepKeep].name, Version: h.Version, Temp: newTemp(),
		texts: map[string]string{}}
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
	h.lookAtUserUnit(st, &r)
	h.lookAtProgram(st, &r)
	if st.Kind == kindClient {
		if len(st.Changes) == 0 && len(r) == 0 {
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
	// It gets no longer later, but for a few names.
	if data, err := markOf(st); err != nil || len(data) > maxConfig/2 {
		r.add("there are too many files in "+oldUnitPath+".d for the move", "as root, move those away that systemd does not read: all but NAME.conf")
	}
	return st, MoveReport{State: "This machine has a broker of nodkey " + st.From + ". The move to sealtap " + h.Version + " would:",
		Plan: h.brokerPlan(st), Refusals: r, Notes: h.moveNotes(st)}
}

func (h *Host) fileList(st *moveState) string {
	var paths []string
	for _, c := range st.Changes {
		if c.Before.Kind == isFile {
			paths = append(paths, c.Path)
		}
	}
	return someOf(paths)
}

func (h *Host) userUnitPlan(st *moveState) string {
	if !slices.ContainsFunc(st.Changes, func(c change) bool { return c.Path == userUnitDir+"/"+oldUserUnit }) {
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

// add adds a change to those of a step.
func (st *moveState) add(step int, path string, before, after content) {
	st.Changes = append(st.Changes, change{Step: moveSteps()[step].name, Path: path, Before: before, After: after})
}

// file looks at a file that the move replaces.
func (h *Host) file(st *moveState, r *refusals, path string) (content, bool) {
	fi, err := os.Lstat(h.Root + path)
	if err != nil || !fi.Mode().IsRegular() {
		r.add(path+" is not a plain file", "look at it; put a plain file of root there, or move it away")
		return content{}, false
	}
	if state, detail := h.rootFile(path); state != Done {
		r.add(detail, "only root may own this file and the folders on the way, and write to them; check them as root")
		return content{}, false
	}
	h.refuseACL(r, path)
	sum, err := h.hashFile(path)
	if err != nil {
		r.add("cannot read "+path, "run this as root")
		return content{}, false
	}
	return content{Kind: isFile, Mode: fi.Mode() &^ fs.ModeType, GID: fileGroup(fi), SHA256: sum, Kept: st.keptName("old", path)}, true
}

// refuseACL checks that a file or a folder that the move replaces has no
// access control list: without it, the mode alone could let others in.
func (h *Host) refuseACL(r *refusals, path string) {
	for _, name := range aclNames {
		if _, err := syscall.Getxattr(h.Root+path, name, nil); !errors.Is(err, syscall.ENODATA) && !errors.Is(err, syscall.ENOTSUP) {
			r.add(path+" has an access control list, and the move does not know how to keep it",
				"as root, see getfacl "+path+"; then setfacl -b "+path+", and give it the mode that it needs")
			return
		}
	}
}

// newFile is a file that the move writes, with the mode and the group of old.
func (st *moveState) newFile(path, text string, old content) content {
	name := st.keptName("new", path)
	st.texts[name] = text
	return content{Kind: isFile, Mode: old.Mode, GID: old.GID, SHA256: sumOf([]byte(text)), Kept: name}
}

func (st *moveState) keptName(age, path string) string {
	base := filepath.Base(path)
	return strconv.Itoa(len(st.Changes)) + "-" + age + "-" + base[:min(len(base), 100)]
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
	file, ok := h.file(st, r, oldBinary)
	if !ok {
		return
	}
	st.add(stepProgram, oldBinary, file, content{Kind: isLink, Target: filepath.Base(binaryPath)})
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
	from, to := userUnitDir+"/"+oldUserUnit, userUnitDir+"/"+newUserUnit
	if !h.exists(from) {
		return
	}
	file, ok := h.file(st, r, from)
	data, err := readCapped(h.Root + from)
	if !ok || err != nil {
		if ok {
			r.add("cannot read "+from, "check it as root")
		}
		return
	}
	for _, p := range []string{to, userWantsDir + "/" + newUserUnit} {
		if h.exists(p) {
			r.add(p+" is there already, next to "+from, "both would start an ssh-agent; as root, remove the one that is not used")
		}
	}
	st.add(stepProgram, to, content{}, st.newFile(to, renameUnit(string(data)), file))
	if target, err := os.Readlink(h.Root + userWantsDir + "/" + oldUserUnit); err == nil {
		st.add(stepProgram, userWantsDir+"/"+newUserUnit, content{}, content{Kind: isLink, Target: "../" + newUserUnit})
		st.add(stepProgram, userWantsDir+"/"+oldUserUnit, content{Kind: isLink, Target: target}, content{})
	}
	st.add(stepProgram, from, file, content{})
}

// lookAtBroker looks at everything of a broker host.
func (h *Host) lookAtBroker(st *moveState, accept []audit.Anchor, r *refusals) {
	if !h.systemdRuns() {
		r.add("systemd does not run on this machine", "run the move on the running broker host, not in an image of it")
		return
	}
	h.refuseAccounts(true, r)
	h.lookAtOldUnit(st, r)
	h.refuseTargets(r)
	h.refuseShadows(doctor.Unit, r)
	h.lookAtUser(st, r)
	h.refuseFolder(r, oldEtc, st.UID)
	h.refuseFolder(r, oldState, st.UID)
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
	unit, _ := h.file(st, r, oldUnitPath)
	text := h.refuseHalfRenamed(r, oldUnitPath)
	st.add(stepMask, oldUnitPath, unit, content{Kind: isLink, Target: "/dev/null"})
	h.refuseDependencies(oldUnit, oldUnitPath, r)
	// Its drop-ins: only the folder next to it moves.
	dropDir := oldUnitPath + ".d"
	paths := strings.Fields(p.first("DropInPaths"))
	for _, path := range paths {
		if filepath.Dir(path) != dropDir && strings.Contains(path, oldName) {
			r.add("the drop-in "+path+" is not in "+dropDir, "move it there as root, then run systemctl daemon-reload")
		}
	}
	folder := content{}
	switch fi, err := os.Lstat(h.Root + dropDir); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil || !fi.IsDir() || !h.ownedBy(fi, h.RootUID) || fi.Mode().Perm()&0o022 != 0:
		r.add(dropDir+" is not a folder that only root can change", "check it as root")
		return
	default:
		folder = content{Kind: isFolder, Mode: fi.Mode() &^ fs.ModeType, GID: fileGroup(fi)}
		h.refuseACL(r, dropDir)
	}
	names, err := h.dirNames(dropDir)
	if err != nil {
		r.err(err, "run this as root")
	}
	st.add(stepUnit, unitPath+".d", content{}, folder)
	for _, name := range names {
		path, to := dropDir+"/"+name, unitPath+".d/"+name
		file, ok := h.file(st, r, path)
		if path == guardPath {
			r.add(path+" is there already, and the move makes a file with this name", "look at it; keep what you need of it, and move it away as root")
		}
		if !ok {
			continue
		}
		after := file // a file that systemd does not read, such as a copy of an editor, stays as it is
		if isUnitText(name) {
			after = st.newFile(to, renameUnit(h.refuseHalfRenamed(r, path)), file)
		}
		st.add(stepMask, path, file, content{})
		st.add(stepUnit, to, content{}, after)
	}
	st.add(stepUnit, unitPath, content{}, st.newFile(unitPath, newUnitText(text), unit))
	stays := folder
	if stays.Kind == isNothing {
		stays = content{Kind: isFolder, Mode: 0o755, GID: ownGroup()}
	}
	st.add(stepMask, dropDir, folder, stays)
	st.add(stepMask, guardPath, content{}, st.newFile(guardPath, guardText, content{Mode: 0o644, GID: ownGroup()}))

	st.Systemd, err = h.systemdVersion()
	if err == nil {
		st.Settings, err = h.settings(oldUnit)
	}
	if err == nil {
		st.DropIns, err = h.dropIns(paths)
	}
	if err != nil {
		r.err(err, "check systemd as root")
	}
}

// isUnitText reports whether systemd reads the file.
func isUnitText(path string) bool {
	return strings.HasSuffix(path, ".conf") || strings.HasSuffix(path, ".service")
}

// refuseHalfRenamed checks that the move finds each name in a unit file, and
// returns the text of the file.
func (h *Host) refuseHalfRenamed(r *refusals, path string) string {
	data, err := readCapped(h.Root + path)
	if err != nil {
		return "" // file says so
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
	users := fix + "; for a user or a group that nothing uses: userdel sealtap (without -r), groupdel sealtap"
	if h.exists(stateDir+"/audit.jsonl") || h.runs(doctor.Unit) {
		fix = "a broker of sealtap runs or ran here, next to the one of nodkey. Remove nothing. Find out which one your clients use: compare the pins that both " +
			"write to the journal at their start, and the newest entries of both audit logs; then see docs/setup.md section 13"
		users = fix
	}
	for _, path := range []string{etcDir, stateDir, unitPath, unitPath + ".d"} {
		if h.exists(path) {
			r.add(path+" is there already", fix)
		}
	}
	if p, err := h.show(doctor.Unit, "LoadState"); err != nil || p.first("LoadState") != "not-found" && !h.exists(unitPath) {
		r.add("systemd has a unit "+doctor.Unit+" already", fix)
	}
	if a, err := h.account(userName); err != nil || a != (account{}) {
		r.add("there is a user or a group "+userName+" already: see grep "+userName+" /etc/passwd /etc/shadow /etc/group /etc/gshadow, as root", users)
	}
}

// refuseShadows looks for files that would change a unit from another folder
// than the one where the move writes it.
func (h *Host) refuseShadows(unit string, r *refusals) {
	for _, dir := range unitFolders {
		for _, name := range []string{"", ".d", ".wants", ".requires", ".upholds"} {
			path := dir + "/" + unit + name
			if dir == filepath.Dir(unitPath) && (name == "" || name == ".d") {
				continue // others look at it
			}
			if h.exists(path) {
				r.add(path+" is there already: it would change "+unit, "look at it; keep what you need of it, and move it away as root, then run systemctl daemon-reload")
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

// refuseDependencies looks for what a unit has in folders and links and not
// in its files: the move, or the way back, would lose it.
func (h *Host) refuseDependencies(unit, unitFile string, r *refusals) {
	next := doctor.Unit
	if unit == next {
		next = oldUnit
	}
	for _, dir := range unitFolders {
		for _, key := range []string{"Wants", "Requires", "Upholds"} {
			path := dir + "/" + unit + "." + strings.ToLower(key)
			if h.exists(path) {
				r.add(path+" is there: "+unit+" starts the units in it, and "+next+" would not",
					"as root, move this folder away, and run systemctl daemon-reload; after this, write the units into a drop-in of "+next+", as "+key+
						"=UNIT under [Unit] (systemctl edit "+next+")")
			}
		}
	}
	// What systemctl enable makes from [Install] comes again with the next
	// unit.
	text := ""
	names, _ := h.dirNames(unitFile + ".d")
	for _, name := range append([]string{""}, names...) {
		if name != "" {
			name = ".d/" + name
		}
		if data, err := readCapped(h.Root + unitFile + name); err == nil && isUnitText(unitFile+name) {
			text += "\n" + string(data)
		}
	}
	installed := map[string]bool{}
	for _, s := range unitSettings(text) {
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
	links, err := h.wantedBy(unit)
	if err != nil {
		r.err(err, "run this as root")
	}
	for _, path := range links {
		if name := filepath.Base(path); name != unit {
			if !installed[name] {
				r.add(path+" is a link to "+unit+", and "+unitFile+" does not name it as Alias= under [Install]: "+next+" would not get this name",
					"as root, remove the link; after this, make it again: ln -s "+filepath.Dir(unitPath)+"/"+next+" "+path)
			}
			continue
		}
		if dir := filepath.Base(filepath.Dir(path)); !installed[dir] {
			target := strings.TrimSuffix(dir, filepath.Ext(dir))
			r.add(path+" is there, and "+unitFile+" does not name "+target+" under [Install]: "+next+" would not get this link",
				"as root, remove the link; after this, make it again for "+next+", such as with systemctl add-wants "+target+" "+next)
		}
	}
}

// lookAtUser finds the user and the group that change their names.
func (h *Host) lookAtUser(st *moveState, r *refusals) {
	a, err := h.account(oldName)
	if err != nil || !a.passwd || !a.group {
		r.add("the user or the group "+oldName+" is not in /etc/passwd and /etc/group, where usermod changes it",
			"check getent passwd "+oldName+" and getent group "+oldName+"; a user of a directory service cannot move this way")
		return
	}
	if a.user.UID == 0 || a.user.GID != a.gid {
		r.add("the user "+oldName+" is root, or its group is not the group "+oldName, "check /etc/passwd as root")
		return
	}
	st.UID, st.GID, st.Home = a.user.UID, a.gid, a.user.Home
}

// refuseFolder checks a folder that the move renames, and the way to it: that
// of the config belongs to root, and that of the data to the broker's user.
func (h *Host) refuseFolder(r *refusals, path string, uid uint32) {
	owner, others, unit := h.RootUID, fs.FileMode(0o022), oldUnit
	if path == oldState || path == stateDir {
		owner, others = uid, 0o077
	}
	if path == etcDir || path == stateDir {
		unit = doctor.Unit
	}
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
			r.add("there is a mount at "+f[4], "a mount does not follow the new name of the folder, and its files are in use. As root: stop "+unit+
				", copy the files (cp -a) to a new folder on the file system of "+filepath.Dir(path)+", unmount "+f[4]+", take it out of /etc/fstab, "+
				"put the new folder in its place, and start "+unit+" again")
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
	cfg := h.refuseConfig(st, newSide, r)
	if cfg == nil {
		return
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
	st.accept(accept)
	if _, err := h.verifyAudit(cfg.AuditLog, accept, !st.Active); err != nil {
		r.err(err, acceptFix)
	}
}

// accept adds the heads of --accept-open to those of the earlier runs.
func (st *moveState) accept(heads []audit.Anchor) {
	for _, a := range heads {
		if s := a.String(); !slices.Contains(st.Accept, s) {
			st.Accept = append(st.Accept, s)
		}
	}
}

// acceptFix is the fix for an audit log that does not pass its check.
const acceptFix = "find out why (docs/setup.md section 12); a gap that you know to be harmless, such as after a power cut, passes with --accept-open SEQ:HASH. " +
	"SEQ:HASH is the head of that open line; to see it, as root: journalctl -u nodkey -u sealtap -o cat | grep \"audit open\""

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

// refuseNewLog checks that nodkey can read what sealtap wrote into the audit
// log.
func (h *Host) refuseNewLog(st *moveState, r *refusals) {
	v, err := h.lastStarted(st.AuditLog)
	if err != nil {
		r.err(err, "without it, nodkey would begin with a new one, and have no grants; put it back as root, and see docs/setup.md section 12")
	} else if !movableVersion.MatchString(v) && !strings.HasPrefix(v, "0.16.") && v != st.Version {
		r.add("the audit log has entries of sealtap "+strconv.Quote(v)+", which nodkey 0.15.x may not know: then every grant ends",
			"stay with sealtap; or first go back to the version of the move, as root: sealtap update --version "+st.Version+", then systemctl restart sealtap")
	}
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
		for _, c := range st.Changes {
			if c.Step != moveSteps()[stepUnit].name || !isUnitText(c.Path) {
				continue
			}
			path := oldUnitPath + strings.TrimPrefix(c.Path, unitPath)
			text, before := st.texts[c.After.Kept]
			if !before {
				path = c.Path
				data, _ := readCapped(h.Root + path)
				text = string(data)
			}
			if keys := oldNamesLeft(text); len(keys) > 0 {
				add("the settings %s of %s have the old name in another way than the move knows, so it leaves them as they are; look at them", strings.Join(keys, ", "), path)
			}
		}
		if out, err := h.Run("nft", []string{"list", "table", "inet", oldName}, nil); err == nil && strings.Contains(string(out), "drop") {
			add("the firewall table inet nodkey stays as it is, and counts: it works with the port and the addresses. Its file in %s is reached through the link", oldEtc)
		}
		if names := h.pullgateInstances(new(refusals)); len(names) > 0 {
			add("the pullgate instances %s stay paused: they have the recipe of nodkey. Set them up again with the recipe of sealtap before you resume them (docs/setup.md section 13)", strings.Join(names, ", "))
		}
		if a, err := h.account(oldName); err == nil && a.passwd && st.Phase == phaseMoved && a.user.UID != st.UID {
			add("there is a user nodkey again, with the user ID %d: something made it after the move, such as an old Ansible role. sealtap does not use it, and "+
				"sealtap setup move --back would refuse to start. As root, look at what it has: find / -xdev -user nodkey. Then: userdel nodkey (never with -r: its "+
				"home directory leads to the live files)", a.user.UID)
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
