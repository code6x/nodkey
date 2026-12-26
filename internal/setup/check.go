package setup

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/doctor"
	"github.com/code6x/nodkey/internal/transport"
)

// Check looks at every step of the setup and changes nothing. It opens
// each credential in memory, to see that it opens on this machine, and
// clears it.
func (h *Host) Check() []Step {
	cfg, cfgStep := h.checkConfig()
	steps := []Step{h.checkBinary(), h.checkUser()}
	steps = append(steps, h.checkFolders()...)
	steps = append(steps, h.checkCredentials(cfg)...)
	if cfg == nil || usesBWS(cfg) {
		steps = append(steps, h.checkBWS(cfg))
	}
	steps = append(steps, cfgStep, h.checkUnit())
	steps = append(steps, h.checkDoctor()...)
	return append(steps, h.checkFirewall(), h.checkJournal())
}

// checkBinary checks the installed binary, which the unit starts as the
// broker and which root runs.
func (h *Host) checkBinary() Step {
	s := Step{Name: "nodkey", Docs: "docs/setup.md section 2",
		Fix: "install nodkey as root with install.sh, so that only root can change " + binaryPath}
	s.State, s.Detail = h.rootFile(binaryPath)
	if s.State == Done {
		s.Detail = binaryPath + "; this check is of version " + h.Version
	}
	return s
}

// rootFile checks that path is a plain file, or a link to one, and that
// only root can change it and the way to it.
func (h *Host) rootFile(path string) (State, string) {
	fi, err := os.Stat(h.Root + path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Missing, path + " is not there"
	case err != nil:
		return Different, "cannot look at " + path
	case !fi.Mode().IsRegular():
		return Different, path + " is not a plain file"
	}
	if uid, ok := fileOwner(fi); !ok || uid != h.RootUID {
		return Different, path + " is not owned by root"
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return Different, fmt.Sprintf("%s has mode %04o, so not only root can change it", path, fi.Mode().Perm())
	}
	if _, err := h.RootProgram(h.Root + path); err != nil {
		return Different, "not only root can change " + path + " or the way to it: " + err.Error()
	}
	return Done, path
}

// checkUser checks the system user of the broker.
func (h *Host) checkUser() Step {
	s := Step{Name: "user " + userName, State: Missing, Docs: "docs/setup.md section 3",
		Fix: "as root: useradd --system --home-dir " + stateDir + " --shell /usr/sbin/nologin " + userName}
	u, found, err := h.LookupUser(userName)
	switch {
	case err != nil:
		s.State, s.Detail = Different, "cannot look up the user"
		s.Fix = "check the user database of this machine: getent passwd " + userName
	case !found:
		s.Detail = "there is no such user"
	case u.UID == 0:
		s.State, s.Detail = Different, "it has the user ID 0 of root"
		s.Fix = "give the broker a user of its own, with another user ID"
	case u.Home != stateDir:
		s.State, s.Detail = Different, "its home directory is not "+stateDir
		s.Fix = "as root: usermod --home " + stateDir + " " + userName
	case !u.HasGroup:
		s.State, s.Detail = Different, "there is no group "+userName
		s.Fix = "as root: groupadd --system " + userName
	default:
		s.State, s.Detail = Done, "user ID "+strconv.FormatUint(uint64(u.UID), 10)
	}
	return s
}

// folder is a folder that the setup makes, owned by root.
type folder struct {
	path string
	mode fs.FileMode
}

var folders = []folder{{etcDir, 0o755}, {credDir, 0o700}}

func (h *Host) checkFolders() []Step {
	steps := make([]Step, 0, len(folders))
	for _, f := range folders {
		s := Step{Name: "folder " + f.path, State: Done, Docs: "docs/setup.md section 3",
			Fix: fmt.Sprintf("as root: install -d -o root -g root -m %04o %s", f.mode, f.path)}
		fi, err := os.Lstat(h.Root + f.path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			s.State, s.Detail = Missing, "it is not there"
		case err != nil:
			s.State, s.Detail = Different, "cannot look at it"
		case !fi.IsDir():
			s.State, s.Detail = Different, "it is not a folder"
			s.Fix = "look at what is there, move it away as root, then: " + strings.TrimPrefix(s.Fix, "as root: ")
		case fi.Mode().Perm() != f.mode:
			s.State, s.Detail = Different, fmt.Sprintf("it has mode %04o, not %04o", fi.Mode().Perm(), f.mode)
		default:
			if uid, ok := fileOwner(fi); !ok || uid != h.RootUID {
				s.State, s.Detail = Different, "it is not owned by root"
			}
		}
		steps = append(steps, s)
	}
	return steps
}

// credNamePattern is the rule of a credential name.
var credNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// checkCredentials checks each credential: those that the config uses (or,
// without a config, those that every setup has), and each other one in the
// folder.
func (h *Host) checkCredentials(cfg *config.Broker) []Step {
	names := []string{tlsKeyName, telegramTokenName}
	if cfg != nil {
		names = doctor.CredNames(cfg, h.Doctor.CredDir)
	}
	entries, err := os.ReadDir(h.Root + credDir)
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".cred")
		if ok && credNamePattern.MatchString(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	steps := make([]Step, 0, len(names)+1)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		steps = append(steps, Step{Name: "credentials", State: Different, Detail: "cannot read the folder " + credDir,
			Fix: "run the check as root", Docs: "docs/setup.md section 3"})
	}
	for _, name := range names {
		steps = append(steps, h.checkCredential(name, h.credPath(name)))
	}
	return steps
}

// defaultCredPath is the file that the setup makes for the credential name.
func defaultCredPath(name string) string { return credDir + "/" + name + ".cred" }

// credPath returns the file of the credential name: the one that the unit
// names, or defaultCredPath.
func (h *Host) credPath(name string) string {
	text, err := h.loadedUnit()
	if err != nil {
		return defaultCredPath(name)
	}
	_, files := doctor.ParseUnit(text)
	p, ok := files[name]
	if !ok {
		return defaultCredPath(name)
	}
	if found := doctor.CredFile(h.stat, name, p); found != "" {
		return found
	}
	if p != "" {
		return p
	}
	return defaultCredPath(name)
}

func (h *Host) stat(path string) (fs.FileInfo, error) { return os.Stat(h.Root + path) }

// loadedUnit returns the unit with its drop-ins, as systemd loads it, and
// "" when there is no unit. When systemd does not run, such as in the
// build of an image, or does not answer, it is the unit file alone; then
// it fails when a drop-in has a line of a credential, as it cannot tell which
// lines count.
func (h *Host) loadedUnit() (string, error) {
	text, err := h.Doctor.UnitText()
	if err == nil {
		return text, nil
	}
	for _, dir := range []string{"/etc", "/run", "/usr/local/lib", "/usr/lib", "/lib"} {
		drop := dir + "/systemd/system/" + doctor.Unit + ".d"
		files, _ := filepath.Glob(h.Root + drop + "/*.conf")
		for _, f := range files {
			data, err := readCapped(f)
			if err != nil || strings.Contains(string(data), "Credential") {
				return "", errors.New("systemctl cat " + doctor.Unit + " does not work, and a drop-in in " + drop +
					" sets credentials, so the setup cannot tell what the unit loads; fix: see what systemctl cat says, as root")
			}
		}
	}
	if _, err := os.Lstat(h.Root + unitPath); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	data, err := h.readUnit()
	return string(data), err
}

// checkCredential checks that the credential opens on this machine. It
// shows only the length, and for the TLS key the pin, which is public.
func (h *Host) checkCredential(name, path string) Step {
	s := Step{Name: "credential " + name, State: Different, Docs: "docs/setup.md section 3",
		Fix: "make it again as root, as \"Encrypted credentials\" shows"}
	fi, err := os.Lstat(h.Root + path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.State, s.Detail, s.Fix = Missing, path+" is not there", "make it as root, as \"Encrypted credentials\" shows"
		return s
	case err != nil:
		s.Detail, s.Fix = "cannot look at "+path, "run the check as root"
		return s
	case !fi.Mode().IsRegular():
		s.Detail = path + " is not a plain file"
		return s
	}
	value, err := h.Run("systemd-creds", []string{"decrypt", "--name=" + name, h.Root + path, "-"}, nil)
	defer clear(value)
	switch {
	case err != nil:
		s.Detail = path + " does not open on this machine: it was made on another machine or under another name, or the TPM2 chip or the host key changed"
		return s
	case len(value) == 0:
		s.Detail = path + " is empty"
		return s
	}
	s.State, s.Detail = Done, fmt.Sprintf("it opens on this machine, %d bytes", len(value))
	if name == tlsKeyName {
		key, err := transport.ParseKeyFile(value)
		if err != nil {
			s.State, s.Detail = Different, path+" holds no key of nodkey keygen"
			return s
		}
		s.Detail = "it opens on this machine; broker_pin for the clients: " + transport.PinOf(key.Leaf).String()
	}
	return s
}

func usesBWS(cfg *config.Broker) bool {
	for _, st := range cfg.Stores {
		if st.Type == config.StoreBWS {
			return true
		}
	}
	return false
}

// bwsVersionPattern is the output of bws --version.
var bwsVersionPattern = regexp.MustCompile(`^bws ([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})\s*$`)

// checkBWS checks the program of each bws store of the config, or
// bwsPath. Without a config, it is optional: another store needs no bws.
func (h *Host) checkBWS(cfg *config.Broker) Step {
	paths := []string{bwsPath}
	if cfg != nil {
		paths = nil
		for _, st := range cfg.Stores {
			if st.Type == config.StoreBWS && !slices.Contains(paths, st.Program) {
				paths = append(paths, st.Program)
			}
		}
		slices.Sort(paths)
	}
	s := h.bwsStep()
	s.Optional = cfg == nil
	var found []string
	for _, path := range paths {
		var detail string
		if s.State, detail = h.checkBWSProgram(path); s.State != Done {
			s.Detail = detail
			return s
		}
		found = append(found, detail)
	}
	s.Detail = strings.Join(found, ", ")
	return s
}

func (h *Host) bwsStep() Step {
	return Step{Name: "bws", Docs: "docs/setup.md section 5",
		Fix: "install bws from its official release, owned by root with mode 0755, as \"Where bws and bw come from\" shows"}
}

// checkBWSProgram returns the path and the version of one bws. The check
// runs as root, so it starts bws only when no other user can change the
// program or the way to it.
func (h *Host) checkBWSProgram(path string) (State, string) {
	if state, detail := h.rootFile(path); state != Done {
		return state, detail
	}
	program, err := h.RootProgram(h.Root + path)
	if err != nil {
		return Different, "not only root can change " + path + " or the way to it: " + err.Error()
	}
	out, err := h.BWSVersion(program)
	m := bwsVersionPattern.FindStringSubmatch(out)
	if err != nil || m == nil {
		return Different, path + " does not answer --version as bws does"
	}
	return Done, path + " " + m[1]
}

// placeholder matches the values of the example in docs/setup.md that no
// real config has: an address for documentation, the user ID, the UUID,
// the ID of 1Password and the pin.
var placeholder = regexp.MustCompile(`\b192\.0\.2\.|\b123456789\b|0{8}-0{4}-0{4}-0{4}-0{12}|\babcdefghijklmnopqrstuvwxyz\b|\.\.\.base64\.\.\.`)

// maxConfig is the most bytes of the config that the check for
// placeholders reads.
const maxConfig = 1 << 20

// checkConfig checks the config file. It returns the config when it loads.
func (h *Host) checkConfig() (*config.Broker, Step) {
	path := h.Doctor.ConfigPath
	s := Step{Name: "config", State: Different, Docs: "docs/setup.md section 7", Fix: "fix the config as the error says"}
	f, err := os.Open(h.Root + path) //nolint:gosec // G304: the config of the broker; root chose the path.
	if errors.Is(err, fs.ErrNotExist) {
		s.State, s.Detail, s.Fix = Missing, path+" is not there", "write it as root, from the example in the docs"
		return nil, s
	}
	if err != nil {
		s.Detail, s.Fix = "cannot open "+path, "run the check as root"
		return nil, s
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfig))
	_ = f.Close()
	if err != nil {
		s.Detail = "cannot read " + path
		return nil, s
	}
	cfg, err := h.Doctor.ReadConfig(h.Root + path)
	if err != nil {
		cfg = nil
	}
	if lines := placeholderLines(string(data)); len(lines) > 0 {
		s.Detail = path + " still has values of the example, in line " + strings.Join(lines, ", ")
		s.Fix = "put your own values into these lines"
		return cfg, s
	}
	if err != nil {
		s.Detail = err.Error() // the errors of the config never hold a value
		return nil, s
	}
	s.State, s.Detail = Done, path
	return cfg, s
}

// placeholderLines returns the numbers of the lines with a value of the
// example, at most ten.
func placeholderLines(text string) []string {
	var lines []string
	n := 0
	for line := range strings.Lines(text) {
		n++
		line, _, _ = strings.Cut(line, "#")
		if placeholder.MatchString(line) {
			if len(lines) == 10 {
				return append(lines, "and more")
			}
			lines = append(lines, strconv.Itoa(n))
		}
	}
	return lines
}

// checkUnit compares the unit file with the example unit of this version.
func (h *Host) checkUnit() Step {
	s := Step{Name: "unit", State: Different, Docs: "docs/setup.md section 8",
		Fix: "compare it with contrib/systemd/nodkey.service of version " + h.Version +
			"; put your own settings into a drop-in: systemctl edit " + doctor.Unit}
	if fi, err := os.Lstat(h.Root + unitPath); err == nil && !fi.Mode().IsRegular() {
		s.Detail = unitPath + " is not a plain file; a link to /dev/null means that the unit is masked"
		s.Fix = "look at it; as root, systemctl unmask " + doctor.Unit + " if it is masked, or move it away; then copy the unit there"
		return s
	}
	switch state, detail := h.rootFile(unitPath); state {
	case Missing:
		if text, err := h.Doctor.UnitText(); err == nil && strings.TrimSpace(text) != "" {
			s.Detail = "systemd has a unit " + doctor.Unit + " that is not in " + unitPath
			s.Fix = "see where it is with systemctl cat " + doctor.Unit + "; move it to " + unitPath + " as root, then run this again"
			return s
		}
		s.State, s.Detail = Missing, detail
		s.Fix = "copy contrib/systemd/nodkey.service of version " + h.Version + " there as root"
		return s
	case Different:
		s.Detail = detail
		s.Fix = "look at the unit and at the folders on the way: only root may own them and write to them; the unit has mode 0644"
		return s
	}
	data, err := h.readUnit()
	if err != nil {
		s.Detail, s.Fix = "cannot read "+unitPath, "run the check as root"
		return s
	}
	if diff := unitDiff(string(data), h.Unit); len(diff) > 0 {
		s.Detail = "it is not the unit of this version: " + strings.Join(diff, "; ")
		s.replaceable = true
		return s
	}
	if lost := h.lostCredentials(); len(lost) > 0 {
		var names []string
		for _, name := range slices.Sorted(maps.Keys(lost)) {
			names = append(names, name+" ("+lost[name]+")")
		}
		s.Detail = "it loads credentials whose files are not there, so systemd does not start it: " + strings.Join(names, ", ")
		s.Fix = "make these credentials, or remove their LoadCredentialEncrypted= lines from the unit"
		s.replaceable, s.lost = true, true
		return s
	}
	s.State, s.Detail = Done, unitPath+" is the unit of this version"
	return s
}

// lostCredentials returns the credentials that the unit loads from a file
// that is not there: the file of each name.
func (h *Host) lostCredentials() map[string]string {
	text, err := h.loadedUnit()
	if err != nil {
		return nil
	}
	lost := map[string]string{}
	_, files := doctor.ParseUnit(text)
	for name, file := range files {
		// A specifier, such as %E, is for systemd to fill in.
		if !strings.HasPrefix(file, "/") || strings.Contains(file, "%") {
			continue
		}
		if _, err := os.Lstat(h.Root + file); errors.Is(err, fs.ErrNotExist) {
			lost[name] = file
		}
	}
	return lost
}

// readUnit reads the unit file.
func (h *Host) readUnit() ([]byte, error) {
	data, err := readCapped(h.Root + unitPath)
	if err != nil {
		return nil, errors.New("cannot read " + unitPath + ", or it is too large; check it as root")
	}
	return data, nil
}

// readCapped reads a file of at most maxConfig bytes.
func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a unit or a drop-in of systemd.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err == nil && len(data) > maxConfig {
		err = errors.New("too large")
	}
	return data, err
}

// localSettings are the settings that the comments of the example unit
// tell the owner to change: they are no difference.
var localSettings = []string{"[Service] MemoryMax", "[Service] Environment", "[Service] EnvironmentFile"}

// setting is one line of a unit: the section and the key, and the value.
type setting struct{ key, value string }

var credentialKey = regexp.MustCompile(`^\[Service\] ((Load|Set)Credential(Encrypted)?|ImportCredential)$`)

// credential reports whether the line gives a credential to the service.
func (s setting) credential() bool { return credentialKey.MatchString(s.key) }

// loadsCredential reports whether the unit text gives the credential name
// to the service in any way: a line of any kind, with or without a path, or
// a pattern of ImportCredential=. As in systemd, an empty line drops the
// ones of its kind before it: Load, Set or Import.
func loadsCredential(text, name string) bool {
	found := map[string]bool{}
	for _, s := range unitSettings(text) {
		if !s.credential() {
			continue
		}
		kind, _, _ := strings.Cut(s.key, "Credential")
		have, _, _ := strings.Cut(s.value, ":")
		if ok, err := path.Match(have, name); ok || err != nil {
			found[kind] = true
		}
		if s.value == "" {
			delete(found, kind)
		}
	}
	return len(found) > 0
}

// line returns the line of the unit.
func (s setting) line() string {
	_, key, _ := strings.Cut(s.key, "] ")
	return key + "=" + s.value
}

// unitDiff says which settings of the unit text differ from the example.
// It leaves out comments, localSettings and the lines of the credentials,
// which every host has its own of (the check "unit credentials" looks at
// them). It names the settings only: a value is not shown.
func unitDiff(text, example string) []string {
	own := func(s setting) bool { return s.credential() || slices.Contains(localSettings, s.key) }
	have, want := slices.DeleteFunc(unitSettings(text), own), slices.DeleteFunc(unitSettings(example), own)
	var diff []string
	names := func(what string, a, b []setting) {
		var out []string
		for _, l := range a {
			if !slices.Contains(b, l) && !slices.Contains(out, l.key) {
				out = append(out, l.key)
			}
		}
		if len(out) > 0 {
			diff = append(diff, what+" "+strings.Join(out, ", "))
		}
	}
	names("other or added:", have, want)
	names("changed or removed:", want, have)
	if len(diff) == 0 && !slices.Equal(have, want) {
		diff = append(diff, "the same settings in another order or number")
	}
	return diff
}

// unitName is the form of a section and of a key of a unit. Anything else
// may be a part of a value, so it is never shown.
var (
	unitSection = regexp.MustCompile(`^\[[A-Za-z]{1,32}\]$`)
	unitKey     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)
)

// unitSettings returns the settings of a unit, in their order. As systemd
// does, it joins a line that ends in "\" with the next one, and skips
// comments between them.
func unitSettings(text string) []setting {
	var out []setting
	section, joined := "", ""
	add := func(line string) {
		line = strings.TrimSpace(line)
		if line == "" {
			return
		}
		if line[0] == '[' {
			section = line
			if !unitSection.MatchString(line) {
				section = "[?]"
			}
			return
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !unitKey.MatchString(key) {
			out = append(out, setting{section + " a line that is no setting", line})
			return
		}
		out = append(out, setting{section + " " + key, strings.TrimSpace(value)})
	}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if t := strings.TrimSpace(line); t != "" && (t[0] == '#' || t[0] == ';') {
			continue
		}
		if head, ok := strings.CutSuffix(line, "\\"); ok {
			joined += head + " "
			continue
		}
		add(joined + line)
		joined = ""
	}
	add(joined)
	return out
}

// checkDoctor takes the checks of nodkey doctor broker that are steps of
// the setup too.
func (h *Host) checkDoctor() []Step {
	env := h.Doctor
	read := env.ReadConfig
	env.ReadConfig = func(path string) (*config.Broker, error) { return read(h.Root + path) }
	names := map[string]string{"unit": "unit credentials", "files": "files", "systemd": "systemd",
		"cgroup v2": "cgroup v2", "swap": "swap", "core_pattern": "core dumps", "service": "service"}
	var steps []Step
	for _, r := range doctor.Run(doctor.BrokerChecks(env)).Checks {
		name, ok := names[r.Name]
		if !ok {
			continue // the config has its own step
		}
		s := Step{Name: name, State: Done, Detail: r.Detail}
		switch r.Status {
		case doctor.OK:
		case doctor.Skip:
			s.State, s.Detail = Missing, "not checked yet: a step before it is not done"
			s.Fix, s.Docs = "finish the steps before it, then run the check again", "docs/setup.md section 8"
		default:
			s.State, s.Detail, s.Fix, s.Docs = Different, r.What, r.Fix, r.Docs
			if r.Name == "service" {
				s.State = Missing
			}
		}
		steps = append(steps, s)
	}
	return steps
}

// checkFirewall looks for the nftables table of the docs. Another
// firewall cannot be checked here, so the step is optional.
func (h *Host) checkFirewall() Step {
	s := Step{Name: "firewall", State: Missing, Optional: true, Docs: "docs/setup.md section 9",
		Detail: "there is no nftables table inet nodkey for the broker port; another firewall, such as ufw, is not checked",
		Fix:    "let only the agent machines reach the broker port, as \"A firewall for the broker port\" shows"}
	out, err := h.Run("nft", []string{"list", "table", "inet", "nodkey"}, nil)
	if err != nil {
		return s
	}
	if !strings.Contains(string(out), "drop") {
		s.State, s.Detail = Different, "the nftables table inet nodkey drops nothing"
		return s
	}
	s.State, s.Detail = Done, "the nftables table inet nodkey is loaded; its addresses are not checked"
	return s
}

// checkJournal checks that journald keeps its log on the disk: it holds
// the anchors of the audit log.
func (h *Host) checkJournal() Step {
	s := Step{Name: "journal", State: Missing, Docs: "docs/setup.md section 9",
		Detail: journalDir + " is not there, so the anchors of the audit log may be lost at a restart of the machine",
		Fix:    "as root: mkdir -p " + journalDir + " && systemctl restart systemd-journald"}
	// The last Storage= of all files of journald counts.
	storage := ""
	out, err := h.Run("systemd-analyze", []string{"cat-config", "systemd/journald.conf"}, nil)
	if err != nil {
		s.State, s.Detail = Different, "cannot read the config of journald"
		s.Fix = "as root, see what systemd-analyze cat-config systemd/journald.conf says"
		return s
	}
	for line := range strings.Lines(string(out)) {
		if key, value, ok := strings.Cut(line, "="); ok && strings.TrimSpace(key) == "Storage" {
			storage = strings.ToLower(strings.TrimSpace(value))
		}
	}
	if storage == "volatile" || storage == "none" {
		s.State, s.Detail = Different, "journald has Storage="+storage+", so it keeps no log on the disk"
		s.Fix = "set Storage=persistent in /etc/systemd/journald.conf, then as root: systemctl restart systemd-journald"
		return s
	}
	if fi, err := os.Stat(h.Root + journalDir); err == nil && fi.IsDir() {
		s.State, s.Detail = Done, "journald keeps its log in "+journalDir
	}
	return s
}
