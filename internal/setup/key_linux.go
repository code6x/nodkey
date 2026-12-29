package setup

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
	"sealtap.dev/sealtap/internal/sshauth"
)

const keyDocs = "docs/setup.md section 6"

// keyCredName is the credential of the SSH key name, and keyPubPath the file
// of its public key: the names of docs/setup.md and of the Ansible role.
func keyCredName(name string) string { return "ssh-" + name }
func keyPubPath(name string) string  { return etcDir + "/ssh-" + name + ".pub" }

// MakeKey makes the SSH key name of the broker, an Ed25519 key, straight
// into an encrypted credential: the private key is never in a file in clear.
// It writes the public key, adds the credential to the unit, and says what is
// left to do. It never replaces a key: when the key is there, it makes only
// what is missing beside it, and says the public key again. It stops before
// it makes anything when the unit cannot get the line. Each file is there
// complete or not at all, so a new run goes on from there. It does not change
// the config, and does not restart the broker.
func (h *Host) MakeKey(name string, say func(string)) error {
	if err := config.CheckKeyName(name); err != nil {
		return err
	}
	lock, err := h.lock()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	// Not on a host with nodkey, or in the middle of its move: sealtap setup
	// broker, which the errors below name, makes nothing there.
	if s := h.MoveStep(); s != nil {
		return stepError(*s)
	}
	for _, s := range h.checkFolders() {
		if s.State != Done {
			s.Fix = "run sealtap setup broker first; it makes what is missing, or says what is wrong"
			return stepError(s)
		}
	}
	for _, dir := range []string{etcDir, credDir, filepath.Dir(unitPath)} {
		if err := h.removeTemps(dir); err != nil {
			return err
		}
	}
	loaded, err := h.checkKeyUnit(name)
	if err != nil {
		return err
	}
	pub, err := h.makeKeyCredential(name, say)
	if err != nil {
		return err
	}
	if err := h.makeKeyPub(name, pub, say); err != nil {
		return err
	}
	if loaded {
		err = h.reloadIfNeeded()
	} else {
		err = h.addLines([]string{keyCredName(name)}, say)
	}
	if err != nil {
		return err
	}
	h.sayKey(name, pub, say)
	return nil
}

// checkKeyUnit reports whether the unit loads the credential of the key name
// from the file that the setup makes. It fails when the unit cannot get the
// line for it, or gives the broker another credential with this name.
func (h *Host) checkKeyUnit(name string) (loaded bool, err error) {
	unit := h.checkUnit()
	switch {
	case unit.State == Missing:
		unit.Fix = "run sealtap setup broker first; it writes the unit"
		return false, stepError(unit)
	case unit.State == Different && !unit.lost:
		if unit.replaceable {
			unit.Fix += "; or run sealtap setup broker --replace-unit first: it puts the unit of this version there and keeps the old one next to it"
		}
		return false, stepError(unit)
	}
	text, err := h.loadedUnit()
	if err != nil {
		return false, err
	}
	cred := keyCredName(name)
	if loadsCredential(text, cred) {
		if _, files := doctor.ParseUnit(text); files[cred] != defaultCredPath(cred) {
			return false, errors.New("the unit gives the credential " + cred + " to the broker in another way than from " +
				defaultCredPath(cred) + ", so this name may have a key already; fix: choose another name for the new key; see " + keyDocs)
		}
		return true, nil
	}
	data, err := h.readUnit()
	if err != nil {
		return false, err
	}
	if !sameCredentialLines(text, string(data)) {
		return false, errors.New("a drop-in sets the credentials of the unit, so the setup does not add a line; fix: with the " +
			"Ansible role, add the name to sealtap_ssh_keys, and the role makes the key; else add the line " + credentialLine(cred) +
			" to that drop-in, run systemctl daemon-reload as root, then run this again; see " + keyDocs)
	}
	if !strings.Contains(string(data), serviceLine) {
		return false, errNoServiceLine
	}
	return false, nil
}

// makeKeyCredential returns the public key of the key name. It makes the key
// when there is none.
func (h *Host) makeKeyCredential(name string, say func(string)) (ssh.PublicKey, error) {
	cred := keyCredName(name)
	path := defaultCredPath(cred)
	switch s := h.checkCredential(cred, path); s.State {
	case Done:
		return h.openKey(name)
	case Different:
		s.Fix = "a key is never replaced: choose another name; or, if this key is lost for good, move the file and " +
			keyPubPath(name) + " away as root and run this again"
		s.Docs = keyDocs
		return nil, stepError(s)
	}
	if _, err := os.Lstat(h.Root + keyPubPath(name)); !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New(keyPubPath(name) + " is there, but its private key " + path + " is not; fix: put the credential back; " +
			"or, if the key is lost for good, move the .pub file away as root and run this again; see " + keyDocs)
	}
	if cfg, _ := h.checkConfig(); cfg != nil {
		if h.otherFile(cfg, name) {
			return nil, errors.New("the config has a section " + keySection(name) + " with another file; fix: choose another name for the new key; see " + keyDocs)
		}
		if other := h.sectionOf(cfg, name); other != "" && other != name {
			return nil, errors.New("the section " + keySection(other) + " of the config uses the credential " + cred +
				", which is not there; fix: choose another name for the new key; see " + keyDocs)
		}
	}
	if err := h.checkSwapFirst(); err != nil {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("cannot make a key: the random numbers of the system do not work")
	}
	defer clear(key)
	block, err := ssh.MarshalPrivateKey(key, "sealtap-"+name)
	if err != nil {
		return nil, errors.New("cannot write the new key in the form of OpenSSH")
	}
	defer clear(block.Bytes)
	value := pem.EncodeToMemory(block)
	defer clear(value)
	if err := h.storeCredential(cred, value, say); err != nil {
		return nil, err
	}
	return h.openKey(name)
}

// otherFile reports whether cfg has a section for the key name with another
// file than the credential of the setup.
func (h *Host) otherFile(cfg *config.Broker, name string) bool {
	k, ok := cfg.Keys[name]
	return ok && k.File != h.Doctor.CredDir+"/"+keyCredName(name)
}

// sectionOf returns the name of the config section that uses the credential of
// the key name, or "". The config takes one file in one section only.
func (h *Host) sectionOf(cfg *config.Broker, name string) string {
	for _, n := range slices.Sorted(maps.Keys(cfg.Keys)) {
		if cfg.Keys[n].File == h.Doctor.CredDir+"/"+keyCredName(name) {
			return n
		}
	}
	return ""
}

// openKey opens the credential of the key name as the broker does, and
// returns the public key.
func (h *Host) openKey(name string) (ssh.PublicKey, error) {
	cred := keyCredName(name)
	path := defaultCredPath(cred)
	bad := errors.New(path + " holds no SSH key that the broker can use; fix: choose another name for the new key, or move " +
		"the file away as root; see " + keyDocs)
	value, err := h.Run("systemd-creds", []string{"decrypt", "--name=" + cred, h.Root + path, "-"}, nil)
	defer clear(value)
	if err != nil {
		return nil, errors.New("cannot open " + path + "; fix: see what systemd-creds decrypt says, as root; see " + keyDocs)
	}
	raw, err := ssh.ParseRawPrivateKey(value)
	if err != nil {
		return nil, bad // the parser's error can quote the file
	}
	signer, ok := raw.(crypto.Signer)
	if !ok {
		return nil, bad
	}
	key, err := sshauth.NewKey(name, signer, nil)
	if err != nil {
		return nil, bad
	}
	return key.PublicKey(), nil
}

// makeKeyPub writes the file of the public key, or checks the one that is
// there.
func (h *Host) makeKeyPub(name string, pub ssh.PublicKey, say func(string)) error {
	path := keyPubPath(name)
	fi, err := os.Lstat(h.Root + path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := h.writeFile(path, []byte(pubLine(name, pub)+"\n"), 0o644, false); err != nil {
			return err
		}
		say("wrote the public key " + path)
		return nil
	}
	fix := "; fix: move the file away as root and run this again: it writes the public key of the credential; see " + keyDocs
	if err != nil || !fi.Mode().IsRegular() {
		return errors.New(path + " is not a plain file" + fix)
	}
	data, err := readCapped(h.Root + path)
	if err != nil {
		return errors.New("cannot read " + path + fix)
	}
	have, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil || !bytes.Equal(have.Marshal(), pub.Marshal()) {
		return errors.New(path + " is not the public key of the credential " + keyCredName(name) + fix)
	}
	return nil
}

// pubLine is the public key as a line of authorized_keys.
func pubLine(name string, pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " sealtap-" + name
}

// bareKey is a name that TOML takes in a section without quotes.
var bareKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func keySection(name string) string {
	if !bareKey.MatchString(name) {
		name = `"` + name + `"`
	}
	return "[key." + name + "]"
}

// sayKey says the public key and what the person does with it.
func (h *Host) sayKey(name string, pub ssh.PublicKey, say func(string)) {
	path := h.Doctor.ConfigPath
	say("The public key, for ~USER/.ssh/authorized_keys on each host that it may log in to:")
	say(pubLine(name, pub))
	say("Its fingerprint: " + ssh.FingerprintSHA256(pub))
	cfg, step := h.checkConfig()
	section := ""
	if cfg != nil {
		section = h.sectionOf(cfg, name)
	}
	switch {
	case section != "":
		say(path + " has " + keySection(section) + " for this key.")
	case cfg != nil && h.otherFile(cfg, name):
		say(path + " has " + keySection(name) + " with another file, so the broker does not use this key. To use it, put this into that section:")
		say(h.keyFileLine(name))
	default:
		if cfg == nil && step.State == Different {
			say("The config does not load now, so look first whether it has a section " + keySection(name) + " already. Its error: " + step.Detail)
		}
		say("Add this section to " + path + ", with your own values:")
		say(keySection(name))
		say(h.keyFileLine(name))
		say(`access = ["BLOCK"]  # the [access.BLOCK] sections whose clients may use it`)
		say(`hosts = ["HOST"]  # names of the known_hosts of the broker; without this line, any of them`)
	}
	say("Then, as root: runuser -u " + userName + " -- sealtap broker check --config " + path + " && systemctl restart sealtap")
}

func (h *Host) keyFileLine(name string) string {
	return `file = "${CREDENTIALS_DIRECTORY}/` + keyCredName(name) + `"`
}

// sameCredentialLines reports whether the unit as systemd loads it has the
// credential lines of the unit file alone: no drop-in has one.
func sameCredentialLines(loaded, file string) bool {
	lines := func(text string) []setting {
		return slices.DeleteFunc(unitSettings(text), func(s setting) bool { return !s.credential() })
	}
	return slices.Equal(lines(loaded), lines(file))
}
