package setup

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/code6x/nodkey/internal/doctor"
	"github.com/code6x/nodkey/internal/transport"
)

// lockPath is the lock of a running setup. /run is empty after a restart.
const lockPath = "/run/nodkey-setup.lock"

// lockWait is how long a setup waits for the lock. A killed setup has it
// until its last write is on the disk, and its useradd until useradd ends.
const lockWait = 5 * time.Second

// tempPrefix is the start of the name of each file that is not complete
// yet. The next setup removes what a stopped one left. Such a file holds
// only an encrypted credential, a unit, bws or the config: no secret in
// clear.
const tempPrefix = ".nodkey-setup-"

// stepError is the error of a step that stops the setup.
func stepError(s Step) error {
	return fmt.Errorf("%s: %s; fix: %s; see %s", s.Name, s.Detail, s.Fix, s.Docs)
}

// Options are the choices of the person who runs the setup.
type Options struct {
	// ReplaceUnit puts the unit of this version in place of another one,
	// which is kept next to it.
	ReplaceUnit bool
}

// Make makes what is missing: the user, the folders, the TLS key, the
// tokens and the config (it asks for them when h.Interactive is set) and
// the unit. It calls say for each thing that it made. It never changes a
// thing that is there, except the unit: it adds a missing credential line to a
// unit of this version, and with ReplaceUnit it replaces another unit. It
// stops at the first step that it cannot do, and each file is there
// complete or not at all, so a new run goes on from there.
func (h *Host) Make(opts Options, say func(string)) error {
	lock, err := h.lock()
	if err != nil {
		return err
	}
	defer func() {
		// For every copy: a program that useradd left behind must not keep
		// the next setup out. After a kill this does not run.
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
	}()
	if s := h.checkBinary(); s.State != Done {
		return stepError(s)
	}
	if err := h.makeUser(lock, say); err != nil {
		return err
	}
	if err := h.makeFolders(say); err != nil {
		return err
	}
	for _, dir := range []string{etcDir, credDir, filepath.Dir(unitPath), filepath.Dir(bwsPath)} {
		if err := h.removeTemps(dir); err != nil {
			return err
		}
	}
	// The unit says which TLS key the broker has, so look at it first.
	unit := h.checkUnit()
	stop := func() error {
		if unit.State != Different || opts.ReplaceUnit && unit.replaceable {
			return nil
		}
		if unit.replaceable {
			unit.Fix += "; or give --replace-unit to put the unit of this version there: it keeps the old one next to it"
		}
		return stepError(unit)
	}
	if err := stop(); err != nil && !unit.lost {
		return err
	}
	if err := h.makeTLSKey(say); err != nil {
		return err
	}
	if h.Interactive {
		if err := h.makeBWS(say); err != nil {
			return err
		}
		if err := h.makeTelegram(say); err != nil {
			return err
		}
	}
	// The steps above can have made a credential that the unit missed.
	unit = h.checkUnit()
	if err := stop(); err != nil {
		return err
	}
	return h.makeUnit(unit.State, say)
}

// lock makes sure that one setup runs at a time. The lock holds until it is
// unlocked, or until every copy of the file is closed.
func (h *Host) lock() (*os.File, error) {
	f, err := os.OpenFile(h.Root+lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errors.New("cannot open the lock file " + lockPath + "; check /run as root")
	}
	for end := time.Now().Add(lockWait); ; time.Sleep(20 * time.Millisecond) {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return f, nil
		}
		if !time.Now().Before(end) {
			_ = f.Close()
			return nil, errors.New("another nodkey setup runs, or the useradd of one that was stopped; wait until it ends, " +
				"then run this again; as root, fuser -v " + lockPath + " shows the program")
		}
	}
}

// removeTemps removes the files and the empty folders that a stopped setup
// left in dir.
func (h *Host) removeTemps(dir string) error {
	entries, err := os.ReadDir(h.Root + dir)
	if err != nil {
		return errors.New("cannot read the folder " + dir + "; check it as root")
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempPrefix) {
			if err := os.Remove(h.Root + dir + "/" + e.Name()); err != nil {
				return errors.New("cannot remove " + dir + "/" + e.Name() + ", which a stopped setup left; remove it as root")
			}
		}
	}
	return nil
}

func (h *Host) makeUser(lock *os.File, say func(string)) error {
	s := h.checkUser()
	if s.State == Missing {
		args := []string{"--system", "--home-dir", stateDir, "--shell", "/usr/sbin/nologin", "--user-group", userName}
		if u, _, err := h.LookupUser(userName); err == nil && u.HasGroup {
			args = slices.Replace(args, 5, 6, "--gid", userName) // the group is there already
		}
		// useradd goes on when the setup is killed. It gets a copy of the
		// lock, which exec does not close, so the next setup waits for it.
		held, err := syscall.Dup(int(lock.Fd()))
		if err != nil {
			return errors.New("cannot give the lock " + lockPath + " to useradd; run the setup again")
		}
		_, err = h.Run("useradd", args, nil)
		_ = syscall.Close(held)
		if err != nil {
			s.Detail = "useradd failed"
			return stepError(s)
		}
		if s = h.checkUser(); s.State == Done {
			say("made the user " + userName)
		}
	}
	if s.State != Done {
		return stepError(s)
	}
	return nil
}

func (h *Host) makeFolders(say func(string)) error {
	for i, f := range folders {
		s := h.checkFolders()[i]
		if s.State == Missing {
			if err := h.removeTemps(filepath.Dir(f.path)); err != nil {
				return err
			}
			if err := h.makeFolder(f); err != nil {
				s.Detail = "cannot make it"
				return stepError(s)
			}
			if s = h.checkFolders()[i]; s.State == Done {
				say("made the folder " + f.path)
			}
		}
		if s.State != Done {
			return stepError(s)
		}
	}
	return nil
}

// makeFolder makes a folder under another name and renames it, so that it
// never shows with another mode.
func (h *Host) makeFolder(f folder) error {
	parent := filepath.Dir(h.Root + f.path)
	tmp, err := os.MkdirTemp(parent, tempPrefix)
	if err != nil {
		return err
	}
	err = os.Chmod(tmp, f.mode)
	if err == nil {
		// The kernel renames a folder only over an empty folder.
		err = os.Rename(tmp, h.Root+f.path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(parent)
}

// checkSwapFirst refuses to handle a key or a token while its memory could
// go to a disk in clear.
func (h *Host) checkSwapFirst() error {
	for _, s := range h.checkDoctor() {
		if s.Name == "swap" && s.State != Done {
			return stepError(s)
		}
	}
	return nil
}

// makeTLSKey makes the TLS key of the broker, straight into a credential:
// the plain key is never in a file. It makes one only when it is sure that
// the broker has none: a second key would have a pin that no client knows.
func (h *Host) makeTLSKey(say func(string)) error {
	cfg, cfgStep := h.checkConfig()
	if cfg != nil && cfg.TLSKey != h.Doctor.CredDir+"/"+tlsKeyName {
		return nil // the config names another file
	}
	text, err := h.loadedUnit()
	if err != nil {
		return err
	}
	if _, encrypted := doctor.ParseUnit(text); loadsCredential(text, tlsKeyName) {
		// The unit has the key in another way, or in a path that only systemd
		// can read, such as %E/k.cred.
		if file, ok := encrypted[tlsKeyName]; !ok || strings.Contains(file, "%") {
			return nil
		}
	}
	path := h.credPath(tlsKeyName)
	s := h.checkCredential(tlsKeyName, path)
	switch s.State {
	case Done:
		return nil
	case Missing:
		if path != defaultCredPath(tlsKeyName) {
			s.Fix = "put the credential of the TLS key back there; or, if the key is lost for good, remove its line from the unit as root and run the setup again: then every client needs the new pin as broker_pin"
			return stepError(s)
		}
		if cfg == nil && cfgStep.State == Different {
			// It may name another key.
			return stepError(cfgStep)
		}
	case Different:
		// Never replaced: every client has its pin.
		s.Fix = "if the key is lost for good, move the file away as root and run the setup again; then every client needs the new pin as broker_pin"
		return stepError(s)
	}
	if err := h.checkSwapFirst(); err != nil {
		return err
	}
	key, pin, err := transport.NewKey()
	if err != nil {
		return err
	}
	defer clear(key)
	if err := h.storeCredential(tlsKeyName, key, say); err != nil {
		return err
	}
	say("made the TLS key of the broker; its pin, broker_pin for each client: " + pin.String())
	return nil
}

// storeCredential encrypts value for this machine and writes the
// credential name. The value goes to systemd-creds on its stdin only. The
// credential is opened again and compared before the file gets its name.
// It never replaces a file.
func (h *Host) storeCredential(name string, value []byte, say func(string)) error {
	fix := "; run systemd-creds has-tpm2 and systemd-creds setup as root, and see docs/setup.md section 3"
	withKey := "host"
	if out, err := h.Run("systemd-creds", []string{"has-tpm2"}, nil); err == nil {
		if first, _, _ := strings.Cut(string(out), "\n"); strings.TrimSpace(first) == "yes" {
			withKey = "host+tpm2"
		}
	}
	sealed, err := h.Run("systemd-creds", []string{"encrypt", "--name=" + name, "--with-key=" + withKey, "-", "-"}, value)
	if err != nil || len(sealed) == 0 {
		return errors.New("systemd-creds cannot encrypt the credential " + name + fix)
	}
	opened, err := h.Run("systemd-creds", []string{"decrypt", "--name=" + name, "-", "-"}, sealed)
	same := err == nil && bytes.Equal(opened, value)
	clear(opened)
	if !same {
		return errors.New("the new credential " + name + " does not open again, so it was not written" + fix)
	}
	path := defaultCredPath(name)
	if err := h.writeFile(path, sealed, 0o600, false); err != nil {
		return err
	}
	if withKey == "host" {
		say("made the credential " + name + " with the key of this installation, as there is no TPM2 chip that systemd can use: anyone with a full copy of the disk can open it")
	} else {
		say("made the credential " + name + ", bound to the TPM2 chip and to this installation")
	}
	return nil
}

// writeFile writes a file of root under another name, syncs it, and gives
// it its name at the end. Without replace it fails when path is there.
func (h *Host) writeFile(path string, data []byte, mode fs.FileMode, replace bool) error {
	dir := filepath.Dir(h.Root + path)
	fail := func(why string) error {
		return fmt.Errorf("cannot write %s: %s; check the folder and the free space as root, then run the setup again", path, why)
	}
	f, err := os.CreateTemp(dir, tempPrefix)
	if err != nil {
		return fail("cannot make a new file")
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fail("the write failed")
	}
	if replace {
		err = os.Rename(tmp, h.Root+path)
	} else {
		err = os.Link(tmp, h.Root+path)
	}
	switch {
	case errors.Is(err, fs.ErrExist):
		return fail("a file with this name is there, and the setup never replaces it")
	case err != nil:
		return fail("cannot give the file its name")
	}
	if err := syncDir(dir); err != nil {
		return fail("cannot sync the folder")
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: a folder of the setup.
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// makeUnit installs the unit of this version, or adds the missing
// credential lines to it. state is the state of the unit that is there.
func (h *Host) makeUnit(state State, say func(string)) error {
	if state == Done {
		return h.addCredentialLines(say)
	}
	var lines []string
	if state == Different {
		// The new unit loads each credential that the old one loads, from
		// the same place. Only a line whose file is not there goes: with it,
		// systemd does not start the unit.
		data, err := h.readUnit()
		if err != nil {
			return err
		}
		lost := h.lostCredentials()
		var dropped []string
		for _, s := range unitSettings(string(data)) {
			name, _, _ := strings.Cut(s.value, ":")
			_, gone := lost[name]
			switch {
			case !s.credential():
			case s.key == "[Service] LoadCredentialEncrypted" && gone:
				dropped = append(dropped, name)
			default:
				lines = append(lines, s.line())
			}
		}
		kept, err := h.keepOldUnit()
		if err != nil {
			return err
		}
		say("kept the old unit in " + kept + "; settings of your own, also MemoryMax= and Environment=, belong in a drop-in now: systemctl edit " + doctor.Unit)
		if len(dropped) > 0 {
			say("left out the credentials whose files are not there: " + strings.Join(dropped, ", "))
		}
	}
	have := "[Service]\n" + strings.Join(lines, "\n")
	names, err := h.newCredentials(have, state == Missing)
	if err != nil {
		return err
	}
	for _, name := range names {
		lines = append(lines, credentialLine(name))
	}
	if err := h.writeFile(unitPath, []byte(unitWith(h.Unit, lines)), 0o644, state == Different); err != nil {
		return err
	}
	say("wrote the unit " + unitPath)
	return h.reloadSystemd()
}

// keepOldUnit copies the unit to a new name next to it. The copy is only
// for root: it can hold a proxy with a password.
func (h *Host) keepOldUnit() (string, error) {
	data, err := h.readUnit()
	if err != nil {
		return "", err
	}
	for n := 1; n < 100; n++ {
		path := fmt.Sprintf("%s.old-%d", unitPath, n)
		if _, err := os.Lstat(h.Root + path); err == nil {
			continue
		}
		return path, h.writeFile(path, data, 0o600, false)
	}
	return "", errors.New("too many old units next to " + unitPath + "; remove some of them as root")
}

// credentialLine is the line of the unit for the credential name.
func credentialLine(name string) string {
	return "LoadCredentialEncrypted=" + name + ":" + defaultCredPath(name)
}

// newCredentials returns the credentials that the unit should load and
// that the unit text have does not load yet: each one that the config uses and that opens on
// this machine. Without a config, those that have a name of the example
// unit. So another file in the folder, such as the age identity or one that
// is no longer used, never reaches the broker. When the config does not
// load, it returns none for a unit that is there (newUnit is false).
func (h *Host) newCredentials(have string, newUnit bool) ([]string, error) {
	var names []string
	cfg, step := h.checkConfig()
	switch {
	case cfg != nil:
		names = doctor.CredNames(cfg, h.Doctor.CredDir)
	case step.State == Missing || newUnit:
		_, example := doctor.ParseUnit(h.Unit)
		names = slices.Sorted(maps.Keys(example))
	}
	var found []string
	for _, name := range names {
		if loadsCredential(have, name) {
			continue
		}
		if _, err := os.Lstat(h.Root + defaultCredPath(name)); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if s := h.checkCredential(name, defaultCredPath(name)); s.State != Done {
			return nil, stepError(s)
		}
		found = append(found, name)
	}
	return found, nil
}

// unitWith returns the example unit with lines in place of its own
// LoadCredentialEncrypted= lines, and without the comment on how to install
// it.
func unitWith(example string, lines []string) string {
	var b strings.Builder
	b.WriteString("# The systemd unit of the nodkey broker, written by nodkey setup broker.\n" +
		"# Put settings of your own into a drop-in: systemctl edit " + doctor.Unit + "\n\n")
	_, body, _ := strings.Cut(example, "\n[Unit]\n")
	b.WriteString("[Unit]\n")
	added := false
	for line := range strings.Lines(body) {
		if !strings.HasPrefix(line, "LoadCredentialEncrypted=") {
			b.WriteString(line)
			continue
		}
		if !added {
			for _, l := range lines {
				b.WriteString(l + "\n")
			}
			added = true
		}
	}
	return b.String()
}

// addCredentialLines adds a line for each credential that the unit does
// not load yet. When a drop-in sets the credentials, such as the one of the
// Ansible role, it changes nothing: that is the place for them then.
func (h *Host) addCredentialLines(say func(string)) error {
	data, err := h.readUnit()
	if err != nil {
		return err
	}
	loaded, err := h.loadedUnit()
	if err != nil {
		return err
	}
	if strings.Count(loaded, "LoadCredentialEncrypted") != strings.Count(string(data), "LoadCredentialEncrypted") {
		return h.reloadIfNeeded()
	}
	names, err := h.newCredentials(loaded, false)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return h.reloadIfNeeded()
	}
	return h.addLines(names, say)
}

// serviceLine is the place in the unit where addLines puts its lines.
const serviceLine = "\n[Service]\n"

var errNoServiceLine = errors.New(unitPath + " has no line that is only [Service], so the setup cannot add a credential; fix: as root, " +
	"take the spaces or the carriage return (Windows line ends) out of that line, then run this again; see docs/setup.md section 8")

// addLines adds a line for each of the credentials names to the unit file.
func (h *Host) addLines(names []string, say func(string)) error {
	data, err := h.readUnit()
	if err != nil {
		return err
	}
	lines := make([]string, len(names))
	for i, name := range names {
		lines[i] = credentialLine(name)
	}
	head, tail, ok := strings.Cut(string(data), serviceLine)
	if !ok {
		return errNoServiceLine
	}
	text := head + serviceLine + strings.Join(lines, "\n") + "\n" + tail
	if err := h.writeFile(unitPath, []byte(text), 0o644, true); err != nil {
		return err
	}
	say("added the credentials " + strings.Join(names, ", ") + " to the unit")
	return h.reloadSystemd()
}

// reloadIfNeeded makes systemd read a unit that an earlier setup wrote
// before it was stopped.
func (h *Host) reloadIfNeeded() error {
	if !h.systemdRuns() {
		return nil
	}
	out, err := h.Run("systemctl", []string{"show", "--property=NeedDaemonReload", "--value", "--", doctor.Unit}, nil)
	if err == nil && strings.TrimSpace(string(out)) == "yes" {
		return h.reloadSystemd()
	}
	return nil
}

// systemdRuns reports whether systemd runs this machine, as sd_booted(3)
// does. It does not while an image is built.
func (h *Host) systemdRuns() bool {
	fi, err := os.Lstat(h.Root + "/run/systemd/system")
	return err == nil && fi.IsDir()
}

// reloadSystemd makes systemd read the unit again.
func (h *Host) reloadSystemd() error {
	if !h.systemdRuns() {
		return nil
	}
	if _, err := h.Run("systemctl", []string{"daemon-reload"}, nil); err != nil {
		return errors.New("systemctl daemon-reload failed; run it as root, and see what it says")
	}
	return nil
}
