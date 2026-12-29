package setup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"sealtap.dev/sealtap/internal/doctor"
)

// What a move that goes on, and the way back, look at before they change
// anything (DESIGN.md section 15). The mark says which changes are done.
// Everything else must be exactly as the move found it or left it: the move
// never merges, and never removes, what someone else changed. The one
// exception is a unit that must start now, and did not: see mayStart.

// look returns the step from which the move, or the way back, goes on, and
// what stands in its way.
func (m *mover) look(back bool) (int, []Refusal) {
	var r refusals
	pos := stepNumber(m.st.Step)
	if m.st.Phase == phaseMoved {
		pos = stepsDone
	}
	if pos < 0 {
		r.add(moveMark+" names a step that this sealtap does not know", "use the sealtap that began the move, or a newer one")
		return 0, r
	}
	m.began = pos
	switch {
	case back && m.nothingChanged():
		return stepKeep, nil
	case back && pos == stepsDone:
		m.began = stepProgram
	case back && pos == stepKeep:
		m.began = stepStop // nodkey must run before the copies go
	case pos == stepKeep:
		r.add("the way back to nodkey is done but for its last step", "finish it first, as root: sealtap setup move --back")
		return 0, r
	case !back && pos == stepProgram:
		m.began = stepStart // the new broker must run
	}
	if !back {
		m.h.refuseBinary(&r)
	}
	m.refuseChanges(pos, back, &r)
	if m.st.Kind == kindBroker {
		m.refuseBroker(pos, back, &r)
		if back {
			m.h.refuseNewNames(&r)
		}
	}
	return m.began, r
}

// refuseBroker looks at what the steps that are left need on a broker host.
func (m *mover) refuseBroker(pos int, back bool, r *refusals) {
	h := m.h
	if !h.systemdRuns() {
		r.add("systemd does not run on this machine", "run the move on the running broker host, not in an image of it")
		return
	}
	left := func(step int) bool { return step == pos || back == (step < pos) }
	h.refusePullgate(r)
	h.refuseProcesses(m.st, r)
	if left(stepUser) {
		// In its own step, the move removes the locks that it left.
		h.refuseAccounts(pos != stepUser, r)
	}
	m.refuseUser(pos, r)
	inPlace := m.refuseFolders(pos, left(stepFolders), r)
	s := newSide
	if back {
		s = oldSide
		if left(stepMask) {
			h.refuseShadows(oldUnit, r)
		}
		if left(stepUnit) && h.isPlain(unitPath) {
			h.refuseDependencies(doctor.Unit, unitPath, r)
		}
	} else if left(stepUnit) {
		h.refuseShadows(doctor.Unit, r)
	}
	if back && h.runs(doctor.Unit) || !back && pos == stepStop {
		// Before a broker is stopped: what changes each unit of the machine, such
		// as a new drop-in in service.d, shows in its unit already, and would
		// stop the start of the other one.
		now := oldSide
		if back {
			now = newSide
		}
		if len(m.changedUnit(now)) == 0 {
			*r = append(*r, m.refuseSettings(now, false)...)
		}
	}
	switch {
	case !inPlace:
		// The config names files by the old path, which leads nowhere until
		// the link is there. The start looks at it. Its address is enough here.
		h.refuseOpenPort(r)
	case back && m.began <= stepStop, !back && m.began >= stepStart:
		_, no := m.mayStart(s)
		*r = append(*r, no...)
	default:
		h.refuseConfig(m.st, s, r)
		h.refuseOpenPort(r)
	}
	if back && inPlace {
		h.refuseNewLog(m.st, r)
	}
	// A wrong head must not get into the mark file: each later run would have
	// it too.
	if !back && (m.heads || pos == stepStop && h.runs(oldUnit) || pos >= stepStart && h.runs(doctor.Unit)) {
		log := m.st.AuditLog
		if !inPlace {
			log = strings.Replace(log, oldState+"/", stateDir+"/", 1)
		}
		if _, err := h.verifyAudit(log, m.accepted(), false); err != nil {
			r.err(err, acceptFix)
		}
	}
}

// refuseChanges looks at every file, link and folder that a step changes:
// each one is as the steps before pos left it, and as the steps after pos
// found it. It looks at the copies that are needed too.
func (m *mover) refuseChanges(pos int, back bool, r *refusals) {
	h := m.h
	looser := -1 // the step with the files that mayStart looks at
	switch {
	case back && pos <= stepStop:
		looser = stepMask
	case !back && pos >= stepStart:
		looser = stepUnit
	}
	known := map[string]bool{m.st.Temp: true}
	for _, c := range m.st.Changes {
		known[c.Path] = true
		step := stepNumber(c.Step)
		if step == looser {
			continue
		}
		before, after := h.is(c.Path, c.Before), h.is(c.Path, c.After)
		to, done := c.After, after
		if back {
			to, done = c.Before, before
		}
		switch {
		case step == pos && !before && !after:
			*r = append(*r, m.notAsLeft(c.Path, to))
		case step < pos && !after && (!back || step != stepUnit || pos != stepStart || !before):
			// After a start that failed, a person can have removed a file.
			*r = append(*r, m.notAsLeft(c.Path, c.After))
		case step > pos && !before:
			*r = append(*r, m.notAsLeft(c.Path, c.Before))
		}
		if to.Kind == isFile && !done && !h.is(keptDir+"/"+to.Kept, to) {
			*r = append(*r, badCopy(c.Path, to))
		}
	}
	for _, side := range []side{oldSide, newSide} {
		dir := side.path() + ".d"
		if side.step == looser || !h.isDir(dir) {
			continue
		}
		names, err := h.dirNames(dir)
		if err != nil {
			r.err(err, "run this as root")
		}
		for _, name := range names {
			if path := dir + "/" + name; !known[path] && !known[name] {
				*r = append(*r, m.notAsLeft(path, content{}))
			}
		}
	}
}

// notAsLeft says that path is not want, and how to put want there without
// losing what is there now.
func (m *mover) notAsLeft(path string, want content) Refusal {
	what := path + " is new, or it changed: the move did not leave it so"
	aside := ""
	if m.h.exists(path) {
		aside = "to keep what is there now, copy it to another place; then, as root: "
	}
	reload := ""
	if strings.HasPrefix(path, filepath.Dir(unitPath)) {
		reload = "; systemctl daemon-reload"
	}
	switch {
	case path == oldUnitPath && want.Kind == isLink:
		return Refusal{what, "find out what put it there, such as an old Ansible role, and stop that; then " + maskAgain}
	case want.Kind == isLink:
		return Refusal{what, aside + "ln -sfnT " + want.Target + " " + path + reload}
	case want.Kind == isFolder:
		if m.h.exists(path) && !m.h.isDir(path) {
			return Refusal{what, "it must be a folder: move it away as root, then: mkdir -m " + octal(want.Mode) + " " + path + reload}
		}
		return Refusal{what, fmt.Sprintf("as root: mkdir -p %s; chown root:%d %s; chmod %s %s", path, want.GID, path, octal(want.Mode), path) + reload}
	case want.Kind == isFile:
		if m.h.isDir(path) {
			aside = "it must be a file: move the folder away; then, as root: "
		} else if aside == "" {
			aside = "as root: "
		}
		return Refusal{what, aside + "cp -p --remove-destination " + keptDir + "/" + want.Kept + " " + path + reload}
	}
	return Refusal{what, "look at it; keep what you need of it, and move it away as root" + strings.Replace(reload, "; ", ", then run ", 1)}
}

func badCopy(path string, c content) Refusal {
	return Refusal{"the copy " + keptDir + "/" + c.Kept + " for " + path + " is not there, or it changed",
		fmt.Sprintf("put the file with the SHA-256 %s there as root, such as from a backup, with mode %s and the group ID %d", c.SHA256, octal(c.Mode), c.GID)}
}

// octal is a mode as chmod takes it.
func octal(mode fs.FileMode) string {
	n := uint32(mode.Perm())
	for bit, m := range map[uint32]fs.FileMode{0o4000: fs.ModeSetuid, 0o2000: fs.ModeSetgid, 0o1000: fs.ModeSticky} {
		if mode&m != 0 {
			n |= bit
		}
	}
	return fmt.Sprintf("%04o", n)
}

// is reports whether path is exactly c.
func (h *Host) is(path string, c content) bool {
	fi, err := os.Lstat(h.Root + path)
	if err != nil {
		return c.Kind == isNothing && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR))
	}
	switch c.Kind {
	case isLink:
		return h.isLink(path, c.Target)
	case isFolder:
		return fi.IsDir() && h.sameOwner(fi, c)
	case isFile:
		if !fi.Mode().IsRegular() || !h.sameOwner(fi, c) {
			return false
		}
		sum, err := h.hashFile(path)
		return err == nil && sum == c.SHA256
	}
	return false
}

func (h *Host) sameOwner(fi fs.FileInfo, c content) bool {
	return h.ownedBy(fi, h.RootUID) && fileGroup(fi) == c.GID && fi.Mode()&^fs.ModeType == c.Mode
}

// The folders.

var movedFolders = [][2]string{{oldState, stateDir}, {oldEtc, etcDir}}

// foldersMixed says that the two folders of a rename are not as the move
// leaves them.
const foldersMixed = " are not as the move left them; look at both as root, and remove neither: one of them has the files of the broker"

// findLive says how to go on then: which name the folder must have, and
// where a link must be.
func (h *Host) findLive(from, to string, pos int) string {
	name, other, must, link := to, from, to+" must be the folder, and "+from+" a link to it", "; ln -s "+userName+" "+from
	if pos < stepFolders {
		name, other, must, link = from, to, from+" must be the folder, and nothing may be at "+to, ""
	}
	if h.isDir(other) && (!h.exists(name) || name == from && h.isLink(from, userName)) {
		first := ""
		if h.exists(name) {
			first = "rm " + name + "; "
		}
		return "at this step, " + must + ". As root: " + first + "mv -T " + other + " " + name + link
	}
	return "find out which one has the files from before the move: its broker.toml is yours, and its audit.jsonl begins with the oldest entry. " +
		"The other one can have a record too, so do not remove it: move it to another place as root. At this step, " + must
}

// refuseFolders checks that each folder has the name that it has at the step
// pos, and, when it changes its name again, that a rename can move it. It
// reports whether the old paths lead to them: the step "folders" can stop
// between a rename and its link.
func (m *mover) refuseFolders(pos int, left bool, r *refusals) (inPlace bool) {
	h := m.h
	inPlace = true
	for _, p := range movedFolders {
		from, to := p[0], p[1]
		now := to
		switch {
		case h.isDir(from) && !h.exists(to) && pos <= stepFolders:
			now = from
		case h.isLink(from, userName) && h.isDir(to) && pos >= stepFolders:
		case !h.exists(from) && h.isDir(to) && pos == stepFolders:
			inPlace = false
		case !h.isDir(from) && h.isDir(to) && pos > stepFolders:
			inPlace = false
			r.add(from+" is not the link to "+to+" that the move made",
				"as root, move away what is there, if there is something; then: ln -s "+userName+" "+from)
			continue
		default:
			inPlace = false
			r.add(from+" and "+to+foldersMixed, h.findLive(from, to, pos))
			continue
		}
		if left {
			h.refuseFolder(r, now, m.st.UID)
		}
	}
	return inPlace
}

// The user and the group.

// account is what the files of the accounts have of a name.
type account struct {
	passwd, shadow, group, gshadow bool // an entry of its own
	member                         bool // in the list of a group
	user                           User // of passwd
	gid                            uint32
}

func (h *Host) account(name string) (account, error) {
	var a account
	for _, file := range []string{"passwd", "shadow", "group", "gshadow"} {
		data, err := readCapped(h.Root + "/etc/" + file)
		if errors.Is(err, fs.ErrNotExist) && strings.Contains(file, "shadow") {
			continue // a system without it
		}
		if err != nil {
			return a, errors.New("cannot read /etc/" + file + "; run this as root")
		}
		for line := range strings.Lines(string(data)) {
			f := strings.Split(strings.TrimRight(line, "\n"), ":")
			if strings.HasSuffix(file, "group") || file == "gshadow" {
				for _, list := range f[min(len(f), map[string]int{"group": 3, "gshadow": 2}[file]):] {
					a.member = a.member || slices.Contains(strings.Split(list, ","), name)
				}
			}
			if f[0] != name {
				continue
			}
			var bad error
			switch file {
			case "passwd":
				if len(f) != 7 {
					bad = errors.New("fields")
					break
				}
				uid, err := strconv.ParseUint(f[2], 10, 32)
				gid, gerr := strconv.ParseUint(f[3], 10, 32)
				a.passwd, a.user, bad = true, User{UID: uint32(uid), GID: uint32(gid), Home: f[5]}, errors.Join(err, gerr)
			case "shadow":
				a.shadow = true
			case "group":
				if len(f) != 4 {
					bad = errors.New("fields")
					break
				}
				gid, err := strconv.ParseUint(f[2], 10, 32)
				a.group, a.gid, bad = true, uint32(gid), err
			case "gshadow":
				a.gshadow = true
			}
			if bad != nil {
				return a, errors.New("cannot read the line of " + name + " in /etc/" + file + "; check it as root")
			}
		}
	}
	return a, nil
}

// isUser reports whether a is the user and the group of the broker, and no
// file has anything of other, their second name.
func (m *mover) isUser(a, other account, home string) bool {
	return a.passwd && a.group && m.isOurs(a) && a.user.Home == home && other == account{}
}

// isOurs reports whether the entries that a has are those of the broker.
func (m *mover) isOurs(a account) bool {
	return (!a.passwd || a.user.UID == m.st.UID && a.user.GID == m.st.GID) && (!a.group || a.gid == m.st.GID)
}

// refuseUser checks the names of the user and of the group at the step pos.
// In the step "user", some of the files can have the new name, and some the
// old one.
func (m *mover) refuseUser(pos int, r *refusals) {
	old, err := m.h.account(oldName)
	now, nerr := m.h.account(userName)
	name, home := userName, stateDir
	if pos < stepUser {
		name, home = oldName, m.st.Home
	}
	switch {
	case err != nil || nerr != nil:
		r.err(errors.Join(err, nerr), "run this as root")
	case pos <= stepUser && m.isUser(old, now, m.st.Home), pos >= stepUser && m.isUser(now, old, stateDir):
	case pos == stepUser && m.isOurs(old) && m.isOurs(now) && old.passwd != now.passwd && old.group != now.group:
	default:
		*r = append(*r, m.wrongUser(name, home))
	}
}

// wrongUser says what is wrong with the user or the group, which should have
// this name: such as a new user nodkey that an old Ansible role made, with
// another ID than the files have.
func (m *mover) wrongUser(name, home string) Refusal {
	const made = ": something made it after the move began, such as an old Ansible role"
	uid, gid := strconv.FormatUint(uint64(m.st.UID), 10), strconv.FormatUint(uint64(m.st.GID), 10)
	for _, n := range []string{oldName, userName} {
		a, err := m.h.account(n)
		switch {
		case err != nil:
			return Refusal{err.Error(), "run this as root"}
		case a.passwd && a.user.UID != m.st.UID:
			return Refusal{"there is a user " + n + " with the user ID " + strconv.FormatUint(uint64(a.user.UID), 10) + ", and the files of the broker belong to the user ID " + uid + made,
				"stop what made it. Look at what it has, as root: ps -u " + n + ", and find / -xdev -user " + n + ". Files under " + stateDir + " and " + oldState +
					" are those of the broker: leave them, its next start takes them back. Then: userdel " + n +
					" (never with -r: its home directory leads to the live files), and groupdel " + n + " if this group is still there"}
		case a.group && a.gid != m.st.GID:
			return Refusal{"there is a group " + n + " with the group ID " + strconv.FormatUint(uint64(a.gid), 10) + ", and the group of the broker has the ID " + gid + made,
				"stop what made it. Look at what it has, as root: getent group " + n + ", and find / -xdev -group " + n + ". Then: groupdel " + n}
		}
	}
	return Refusal{"/etc/passwd, /etc/shadow, /etc/group and /etc/gshadow do not have the user and the group of the broker as the move left them: the name " + name +
		", the user ID " + uid + ", the group ID " + gid + " and the home directory " + home + ", and nothing with the other name",
		"as root, see grep -E \"nodkey|sealtap\" /etc/passwd /etc/group, and pwck -r and grpck -r; then correct it with vipw, vipw -s, vigr and vigr -s"}
}

// accountLocks are the locks of usermod and groupmod.
var accountLocks = []string{"/etc/passwd.lock", "/etc/shadow.lock", "/etc/group.lock", "/etc/gshadow.lock"}

// refuseAccounts looks at what usermod and groupmod need.
func (h *Host) refuseAccounts(locks bool, r *refusals) {
	for _, name := range []string{"usermod", "groupmod"} {
		if _, err := h.Run(name, []string{"--help"}, nil); err != nil {
			r.add("the program "+name+" is not there", "install the package with it, such as passwd or shadow-utils")
		}
	}
	for _, path := range accountLocks {
		if locks && h.exists(path) {
			r.add("another program changes the accounts now, or was stopped while it did: "+path+" is there, and "+
				"usermod would fail", "wait until it ends. As root, cat "+path+" shows its process ID; only if no such process runs, remove this one file")
		}
	}
}

// freeAccounts removes the locks that a killed usermod or groupmod left.
// Each program that uses these files takes the lock of /etc/.pwd.lock first
// (lckpwdf(3)), and the kernel frees that one at its end. So while the move
// has it, no other lock is of a program that runs.
func (h *Host) freeAccounts() error {
	const path = "/etc/.pwd.lock"
	f, err := os.OpenFile(h.Root+path, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return errors.New("cannot open " + path + "; check it as root")
	}
	defer func() { _ = f.Close() }()
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK}); err != nil {
		return errors.New("another program changes the accounts now: it has the lock " + path + "; wait until it ends; as root, fuser -v " + path + " shows it")
	}
	for _, path := range accountLocks {
		if err := os.Remove(h.Root + path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.New("cannot remove the old lock " + path + "; check it as root")
		}
	}
	return nil
}
