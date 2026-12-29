package setup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
	"sealtap.dev/sealtap/internal/transport"
)

const (
	unitsDir    = "/etc/systemd/system"
	multiUser   = unitsDir + "/multi-user.target.wants"
	oldAuditLog = oldState + "/audit.jsonl"
	journalOf   = "journal of "
)

// fakeUnit is what the fake systemd has loaded of a unit.
type fakeUnit struct {
	state   string // LoadState
	path    string
	dropIns []string
	text    string // the unit and its drop-ins
}

// fakeBroker is a running broker: its audit log is open, with the lock of
// the real one.
type fakeBroker struct {
	config   string // the SHA-256 of the config that it has loaded
	pid      int
	unit     string
	exe      string
	log      *audit.Logger
	text     string // the unit and its drop-ins at its start
	stopping int    // looks until it is off
	starting int    // looks until it is ready
}

// moveHost is a machine with nodkey 0.15.0 and its broker, in a folder,
// with a fake systemd: it knows links to /dev/null, drop-ins, wants links,
// Conflicts= and which text it has loaded.
type moveHost struct {
	*fakeHost
	loaded  map[string]fakeUnit
	brokers map[string]*fakeBroker
	loops   map[string]bool // units that failed, and that Restart= starts again and again
	// How often it did so since the last start by a person or a program.
	restarts map[string]int
	journal  map[string]*bytes.Buffer // the journal of each unit
	order    []string                 // the lines of all units: "UNIT LINE"
	procs    []Process                // other processes
	pid      int
	notUp    bool // a started broker never gets ready
	mounts   string
	show     map[string]string // properties that systemctl show gets wrong
	busy     bool              // usermod fails
	// The machine has no /etc/shadow and no /etc/gshadow.
	noShadow bool
	lockPID  string            // what is in the lock files of a usermod that was stopped
	after    func(what string) // each change of the move
	onStop   func(unit string) // systemctl stop of a unit that runs
	synced   []*disk           // what each sync wrote to the disk
	badDisk  string            // the folder with a disk that takes no change
	badSync  int               // the number of the sync that fails, from 1
	// The number of the call of a program that fails, from 1.
	failCall int
	changes  []string // the changes of the last during
	// What a wrong status file has, if it is not "" or 0.
	statusConfig, statusResult string
	statusPID                  int
	alone                      bool   // only the move changes the machine, so rules looks at more
	firewalled                 bool   // a broker must never start without the firewall rules
	nftArgs                    string // of nft in nftables.service; "" is -f with nftConf
	// systemd 255 follows a link for StateDirectory=. The versions before and
	// after it that we know (252, 257, 259) refuse it.
	follows bool
	stateOf uint32 // the user ID that systemd gave the state folder to
	scratch string // a folder outside of the machine
	version string // what systemctl --version prints
	shown   int    // calls of systemctl show
}

// brokerConfig is a config as docs/setup.md has it: it names files with the
// old paths, credentials and a store with a program.
var brokerConfig = sync.OnceValue(func() string {
	_, pin, err := transport.NewKey()
	if err != nil {
		panic(err)
	}
	return `listen = "192.0.2.10:7743"
tls_key = "${CREDENTIALS_DIRECTORY}/broker-tls-key"
audit_log = "/var/lib/nodkey/audit.jsonl"
known_hosts = "/etc/nodkey/known_hosts"

[telegram]
token_file = "${CREDENTIALS_DIRECTORY}/telegram-token"
user_id = 123456789

[client.laptop]
pin = "` + pin.String() + `"

[store.main]
type = "bws"
program = "/usr/local/bin/bws"
token_file = "${CREDENTIALS_DIRECTORY}/bws-token"

[secret.db]
store = "main"
id = "11111111-1111-4111-8111-111111111111"
clients = ["laptop"]
ask = "always"

[key.deploy]
file = "${CREDENTIALS_DIRECTORY}/ssh-deploy"
hosts = ["web-1"]
clients = ["laptop"]
ask = "always"
`
})

// knownHosts is the known_hosts of brokerConfig.
var knownHosts = sync.OnceValue(func() string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return "web-1 " + string(ssh.MarshalAuthorizedKey(key))
})

// readConfig reads the config at p with the reader of the real broker. The
// paths in it are those of this machine, so a file that it names is found
// only through the folders and the links that are there now.
func (m *moveHost) readConfig(p string) (*config.Broker, error) {
	here := func(err error) error {
		return errors.New(strings.ReplaceAll(strings.ReplaceAll(err.Error(), m.scratch+"/config", p), m.Root, ""))
	}
	data, err := config.ReadConfigFile(p)
	if err != nil {
		return nil, here(err)
	}
	text := strings.NewReplacer("${CREDENTIALS_DIRECTORY}", m.Root+m.Doctor.CredDir,
		`"/etc/`, `"`+m.Root+`/etc/`, `"/var/`, `"`+m.Root+`/var/`, `"/usr/`, `"`+m.Root+`/usr/`, `"/run/`, `"`+m.Root+`/run/`).Replace(string(data))
	if err := os.WriteFile(m.scratch+"/config", []byte(text), 0o600); err != nil {
		return nil, err
	}
	cfg, err := config.ReadBroker(m.scratch + "/config")
	if err != nil {
		return nil, here(err)
	}
	sum := sha256.Sum256(data)
	cfg.Path, cfg.Sum, cfg.AuditLog = p, hex.EncodeToString(sum[:]), strings.TrimPrefix(cfg.AuditLog, m.Root)
	return cfg, nil
}

// checkFiles is the check of the real broker for the files of the config.
func (m *moveHost) checkFiles(b *config.Broker, self uint32, skip func(string) bool) error {
	cfg := *b
	cfg.AuditLog = m.Root + b.AuditLog
	err := cfg.CheckFilesAs(self, func(p string) bool { return skip(strings.TrimPrefix(p, m.Root)) })
	if err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), m.Root, ""))
	}
	return nil
}

// testFolder makes the one folder of this test run, with no folder on the
// way that others can write to: the audit log opens only there, and /tmp is
// not one. t.Cleanup does not run for the other tests when one panics, or when
// the run is killed. So a shell waits for the end of this process, and then
// removes the folder.
var testFolder = sync.OnceValues(func() (string, error) {
	bases := []string{os.Getenv("XDG_RUNTIME_DIR")}
	if d, err := os.UserCacheDir(); err == nil {
		bases = append(bases, d)
	}
	for _, base := range bases {
		if base == "" {
			continue
		}
		dir, err := os.MkdirTemp(base, "sealtap-test-")
		if err != nil {
			continue
		}
		wait := exec.Command("sh", "-c", `trap "" HUP INT TERM; cat; rm -rf -- "$1"`, "sh", dir) //nolint:gosec // G204: the test's own new folder.
		if untilTheEnd, err = wait.StdinPipe(); err == nil {
			err = wait.Start()
		}
		if err != nil {
			return "", errors.Join(err, os.Remove(dir))
		}
		if config.CheckParentDirs(dir+"/x") == nil {
			return dir, nil
		}
	}
	return "", fmt.Errorf("no folder passes the file checks of sealtap: tried %q", bases)
})

// untilTheEnd is what the shell of testFolder reads. A variable keeps it open.
var untilTheEnd io.Closer

// privateDir returns a new folder in testFolder.
func privateDir(t *testing.T) string {
	t.Helper()
	all, err := testFolder()
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	dir, err := os.MkdirTemp(all, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) //nolint:gosec // G703: the test's own new folder.
	return dir
}

func newMoveHost(t *testing.T) *moveHost {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("the fake broker's user must not be root")
	}
	m := &moveHost{fakeHost: newHostIn(t, privateDir(t)), loaded: map[string]fakeUnit{}, brokers: map[string]*fakeBroker{}, loops: map[string]bool{}, restarts: map[string]int{},
		scratch: privateDir(t), version: "systemd 257 (257.9-1)\n+PAM\n",
		journal: map[string]*bytes.Buffer{}, pid: 1000, alone: true, lockPID: "4242", show: map[string]string{}, mounts: "20 1 0:1 / / rw - ext4 /dev/sda1 rw\n"}
	h := m.Host
	h.Version = "0.16.0"
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	h.Doctor.CredDir = "/run/credentials/" + doctor.Unit
	h.Doctor.ReadConfig = m.readConfig
	h.Doctor.CheckFiles = m.checkFiles
	h.Doctor.SystemdVersion = func() (string, error) { return m.version, nil }
	h.Doctor.ReadFile = func(p string) ([]byte, error) {
		if p == "/proc/self/mountinfo" {
			return []byte(m.mounts), nil
		}
		return nil, fs.ErrNotExist
	}
	h.Run = m.run
	h.MoveEnv = MoveEnv{Journal: m.readJournal, Processes: m.processes, Sleep: func(time.Duration) { m.tick() },
		Installed: func(p string) (string, error) {
			data, err := os.ReadFile(p) //nolint:gosec // G304: a file of the test.
			return string(data), err
		}}
	h.changed = func(what string) {
		if m.after != nil {
			m.after(what)
		}
	}
	h.synced = func(dir string) error {
		if dir == "/etc" {
			m.badSync--
		}
		if dir == m.badDisk || dir == "/var/lib" && m.badSync == 0 {
			return errors.New("input/output error")
		}
		if dir == "/etc" {
			m.synced = append(m.synced, m.disk())
		}
		return nil
	}
	h.Doctor.ReadDir = nil
	m.write(binaryPath, "sealtap 0.16.0\n", 0o755)
	m.write(oldBinary, "nodkey 0.15.0\n", 0o755)
	m.write("/usr/local/bin/bws", "bws\n", 0o755)
	m.write("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nnodkey:x:"+uid+":"+gid+"::/var/lib/nodkey:/usr/sbin/nologin\n"+
		"nodkeyx:x:4000:4000::/home/nodkeyx:/bin/sh\n", 0o644)
	// The broker's user is in another group too, for its TPM2 chip.
	m.write("/etc/group", "root:x:0:\ntss:x:4001:nodkey\nnodkey:x:"+gid+":\n", 0o644)
	m.write("/etc/shadow", "root:*:20000:0:99999:7:::\nnodkey:!:20000::::::\nnodkeyx:!:20000::::::\n", 0o600)
	m.write("/etc/.pwd.lock", "", 0o600)
	m.write("/etc/gshadow", "root:*::\ntss:!::nodkey\nnodkey:!::\n", 0o600)
	m.write(oldConfig, brokerConfig(), 0o644)
	m.write(oldEtc+"/known_hosts", knownHosts(), 0o644)
	m.write(oldEtc+"/credentials/broker-tls-key.cred", "sealed\n", 0o600)
	m.write(oldState+"/stores/main/state", "store\n", 0o600)
	m.write(oldUnitPath, oldStockUnit(t), 0o644)
	m.write(oldUnitPath+".d/local.conf", "[Service]\nMemoryMax=1G\nEnvironment=HTTPS_PROXY=http://user:made-up@192.0.2.1:3128\n"+
		"ReadOnlyPaths=/etc/nodkey /srv/etc/nodkey\n", 0o600)
	for _, dir := range []string{oldState, oldState + "/stores", oldState + "/stores/main", oldEtc + "/credentials"} {
		if err := os.Chmod(m.Root+dir, 0o700); err != nil { //nolint:gosec // G302: a folder.
			t.Fatal(err)
		}
	}
	for _, dir := range []string{multiUser, userWantsDir, "/etc/pullgate", "/home"} {
		if err := os.MkdirAll(m.Root+dir, 0o755); err != nil { //nolint:gosec // G301: like the real folders.
			t.Fatal(err)
		}
	}
	m.link("../"+oldUnit, multiUser+"/"+oldUnit)
	m.reload()
	m.mustStart(oldUnit)
	t.Cleanup(func() {
		for _, b := range m.brokers {
			_ = b.log.Close()
		}
	})
	return m
}

func oldStockUnit(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/nodkey-0.15.service")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (m *moveHost) link(target, path string) {
	m.t.Helper()
	if err := os.Symlink(target, m.Root+path); err != nil {
		m.t.Fatal(err)
	}
}

func (m *moveHost) remove(path string) {
	m.t.Helper()
	if err := os.RemoveAll(m.Root + path); err != nil {
		m.t.Fatal(err)
	}
}

func (m *moveHost) read(path string) string {
	m.t.Helper()
	data, err := os.ReadFile(m.Root + path) //nolint:gosec // G304: a file of the test.
	if err != nil {
		m.t.Fatal(err)
	}
	return string(data)
}

// journalWriter writes the lines of one unit.
type journalWriter struct {
	m    *moveHost
	unit string
}

func (w journalWriter) Write(p []byte) (int, error) {
	w.m.order = append(w.m.order, w.unit+" "+string(p))
	return len(p), nil
}

func (m *moveHost) readJournal(units []string) ([]audit.JournalLine, error) {
	m.calls = append(m.calls, journalOf+strings.Join(units, " "))
	if m.fail["journal"] {
		return nil, errors.New("failed")
	}
	var b strings.Builder
	for _, line := range m.order {
		if unit, text, _ := strings.Cut(line, " "); slices.Contains(units, unit) {
			b.WriteString(text)
		}
	}
	return audit.ReadJournal(strings.NewReader(b.String()))
}

func (m *moveHost) processes() ([]Process, error) {
	out := []Process{{PID: 1, Start: 1, Exe: "/usr/lib/systemd/systemd", Cgroup: "0::/init.scope"}}
	for _, b := range m.brokers {
		out = append(out, Process{PID: b.pid, UID: m.RootUID, Start: uint64(b.pid), Exe: b.exe, Cgroup: "0::/system.slice/" + b.unit}) //nolint:gosec // G115: small.
	}
	return append(out, m.procs...), nil
}

// load reads the files of a unit, as systemd does.
func (m *moveHost) load(unit string) fakeUnit {
	path := unitsDir + "/" + unit
	if lib := "/usr/lib/systemd/system/" + unit; !m.exists(path) && m.exists(lib) {
		path = lib
	}
	fi, err := os.Lstat(m.Root + path)
	switch {
	case err != nil:
		return fakeUnit{state: "not-found"}
	case m.isLink(path, "/dev/null"):
		return fakeUnit{state: "masked"}
	case !fi.Mode().IsRegular():
		return fakeUnit{state: "error"}
	}
	u := fakeUnit{state: "loaded", path: path, text: m.read(path)}
	for _, dir := range []string{unitsDir, "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system"} {
		for _, name := range []string{unit, "service"} {
			files, _ := filepath.Glob(m.Root + dir + "/" + name + ".d/*.conf")
			for _, f := range files {
				if data, err := os.ReadFile(f); err == nil { //nolint:gosec // G304: a file of the test.
					u.dropIns = append(u.dropIns, strings.TrimPrefix(f, m.Root))
					u.text += "\n" + string(data)
				}
			}
		}
	}
	return u
}

func (m *moveHost) reload() {
	for _, unit := range []string{oldUnit, doctor.Unit} {
		m.loaded[unit] = m.load(unit)
	}
}

// tick is one look of the move at a unit.
func (m *moveHost) tick() {
	for unit := range m.loops {
		m.restarts[unit]++
		_ = m.start(unit)
	}
	for unit, b := range m.brokers {
		if b.stopping > 0 {
			if b.stopping--; b.stopping == 0 {
				m.kill(unit)
				continue
			}
		}
		if b.starting > 0 && !m.notUp {
			if b.starting--; b.starting == 0 {
				m.status(b)
			}
		}
	}
}

func (m *moveHost) kill(unit string) {
	delete(m.loops, unit)
	if b := m.brokers[unit]; b != nil {
		_ = b.log.Close()
		delete(m.brokers, unit)
	}
}

// status writes the status file of a broker that is ready.
func (m *moveHost) status(b *fakeBroker) {
	pid, result, config := b.pid, "started", b.config
	if m.statusConfig != "" {
		config = m.statusConfig
	}
	if m.statusResult != "" {
		result = m.statusResult
	}
	if m.statusPID != 0 {
		pid = m.statusPID
	}
	data, _ := json.Marshal(map[string]any{"pid": pid, "start": b.pid, "result": result, "config_sha256": config})
	m.write(oldState+"/reload-status.json", string(data)+"\n", 0o600)
}

// start starts the broker of a unit. When the program ends at once, systemd
// starts it again later (Restart=on-failure).
func (m *moveHost) start(unit string) error {
	if state := m.loaded[unit].state; state != "loaded" {
		delete(m.loops, unit)
		return errors.New("the unit is " + state)
	}
	const isLink = "\nConditionPathIsSymbolicLink=!"
	if _, path, ok := strings.Cut(m.loaded[unit].text, isLink); ok {
		path, _, _ = strings.Cut(path, "\n")
		if fi, err := os.Lstat(m.Root + path); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			delete(m.loops, unit)
			return nil // systemd skips the start, and calls it done
		}
	}
	err := m.exec(unit)
	if m.loops[unit] = true; err == nil {
		delete(m.loops, unit)
	}
	return err
}

// exec starts the program of a unit: with the text that systemd has loaded,
// the user that is there, the audit log at its path, and its lock.
func (m *moveHost) exec(unit string) error {
	u := m.loaded[unit]
	if m.brokers[unit] != nil {
		return nil
	}
	if m.firewalled && m.table == "" && m.oldTable == "" {
		m.t.Errorf("the broker of %s starts with an open port", unit)
	}
	other := oldUnit
	if unit == oldUnit {
		other = doctor.Unit
	}
	for _, x := range []string{unit, other} { // Conflicts= works both ways
		if strings.Contains(m.loaded[x].text, "\nConflicts="+oldUnit+"\n") && x == doctor.Unit {
			m.kill(other)
		}
	}
	name := strings.TrimSuffix(unit, ".service")
	a, err := m.account(name)
	user := a.user
	if err != nil || !a.passwd {
		return errors.New("no user " + name + ": exit code 217")
	}
	switch dir := "/var/lib/" + name; {
	case !m.exists(dir): // StateDirectory= makes it
		if err := os.Mkdir(m.Root+dir, 0o700); err != nil {
			return err
		}
	case !m.isDir(dir) && !m.follows:
		return errors.New("StateDirectory= is a link: exit code 238")
	}
	m.stateOf = user.UID
	for _, s := range unitSettings(u.text) {
		for word := range strings.FieldsSeq(s.value) {
			switch s.key {
			case "[Service] SupplementaryGroups":
				if a, _ := m.account(word); !a.group {
					return errors.New("no group " + word + ": exit code 216")
				}
			case "[Service] EnvironmentFile":
				if word[0] != '-' && !m.exists(word) {
					return errors.New("no environment file " + word)
				}
			}
		}
	}
	cfg, err := m.readConfig(m.Root + "/etc/" + name + "/broker.toml")
	if err == nil {
		err = m.checkFiles(cfg, user.UID, func(p string) bool { return strings.HasPrefix(p, m.Doctor.CredDir+"/") })
	}
	if err != nil {
		return err
	}
	exe, err := filepath.EvalSymlinks(m.Root + "/usr/local/bin/" + name)
	if err != nil {
		return err
	}
	exe = strings.TrimPrefix(exe, m.Root)
	log, err := audit.Open(m.Root+cfg.AuditLog, audit.Options{Journal: journalWriter{m, unit}, Alert: func(audit.Recovery) {}})
	if err != nil {
		return err // such as the lock of another broker
	}
	version := strings.TrimSpace(strings.TrimPrefix(m.read(exe), filepath.Base(exe)))
	if _, err := log.Append(audit.BrokerStarted{Version: version}); err != nil {
		return err
	}
	m.pid++
	m.brokers[unit] = &fakeBroker{pid: m.pid, unit: unit, exe: exe, log: log, text: u.text, starting: 2, config: cfg.Sum}
	return nil
}

func (m *moveHost) mustStart(unit string) {
	m.t.Helper()
	if err := m.start(unit); err != nil {
		m.t.Fatalf("start %s: %v", unit, err)
	}
	m.tick()
	m.tick()
}

func (m *moveHost) enabled(unit string) bool {
	_, err := os.Lstat(m.Root + multiUser + "/" + unit)
	return err == nil
}

// reboot is a restart of the machine.
func (m *moveHost) reboot() {
	for _, unit := range []string{oldUnit, doctor.Unit} {
		m.kill(unit)
	}
	m.procs = nil
	m.reload()
	m.bootFirewall()
	for _, unit := range []string{oldUnit, doctor.Unit} {
		if m.enabled(unit) {
			_ = m.start(unit)
		}
	}
	m.tick()
	m.tick()
}

func (m *moveHost) run(name string, args []string, in []byte) ([]byte, error) {
	call := name + " " + strings.Join(args, " ")
	m.calls = append(m.calls, call)
	if m.failCall--; m.failCall == 0 {
		return nil, errors.New("failed")
	}
	if m.fail[name+" "+args[0]] {
		return nil, errors.New("failed")
	}
	if name == "nft" {
		return m.fakeHost.run(name, args, in)
	}
	unit := args[len(args)-1]
	switch name + " " + args[0] {
	case "usermod --help", "groupmod --help", "journalctl --sync":
		return nil, nil
	case "systemctl is-enabled": // only of the firewall
		return m.fakeHost.run(name, args, in)
	case "systemctl daemon-reload":
		m.reload()
		return nil, nil
	case "systemctl show":
		if slices.Contains(args, "--value") { // only of the firewall
			return m.fakeHost.run(name, args, in)
		}
		return m.showUnit(unit, strings.TrimPrefix(args[1], "--property=")), nil
	case "systemctl stop":
		delete(m.loops, unit)
		if b := m.brokers[unit]; b != nil {
			b.stopping = 2
			if m.onStop != nil {
				m.onStop(unit)
			}
		}
		return nil, nil
	case "systemctl start":
		m.restarts[unit] = 0
		if err := m.start(unit); err != nil && !m.loops[unit] {
			return nil, err
		}
		return nil, nil // with --no-block, it does not wait
	case "systemctl enable":
		if m.loaded[unit].state != "loaded" {
			return nil, errors.New("cannot enable")
		}
		if !m.enabled(unit) {
			m.link("../"+unit, multiUser+"/"+unit)
		}
		for _, alias := range m.aliases(unit) {
			m.remove(alias)
			m.link(unitsDir+"/"+unit, alias)
		}
		m.reload()
		return nil, nil
	case "systemctl disable":
		m.remove(multiUser + "/" + unit)
		for _, alias := range m.aliases(unit) {
			m.remove(alias)
		}
		for _, ext := range []string{"wants", "requires", "upholds"} { // also those of systemctl add-wants
			links, _ := filepath.Glob(m.Root + unitsDir + "/*." + ext + "/" + unit)
			for _, path := range links {
				m.remove(strings.TrimPrefix(path, m.Root))
			}
		}
		m.reload()
		return nil, nil
	case "usermod --login":
		if len(args) != 5 || args[2] != "--home" || m.busy {
			return nil, errors.New("wrong arguments")
		}
		m.holdsLock(name)
		return nil, m.rename4("usermod", args[4], args[1], args[3])
	case "groupmod --new-name":
		m.holdsLock(name)
		return nil, m.rename4("groupmod", args[2], args[1], "")
	}
	return nil, errors.New("no such program: " + call)
}

// aliases returns the paths of the other names of a unit, from [Install].
func (m *moveHost) aliases(unit string) []string {
	var out []string
	for _, s := range unitSettings(m.loaded[unit].text) {
		if s.key == "[Install] Alias" {
			out = append(out, unitsDir+"/"+s.value)
		}
	}
	return out
}

// holdsLock checks that a program that the move starts now has the lock of
// the setup: it goes on when the move is killed, and the next run must wait
// for it.
func (m *moveHost) holdsLock(name string) {
	m.t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		m.t.Fatal(err)
	}
	for _, e := range fds {
		// What a new program gets: a file without FD_CLOEXEC.
		fd, err := strconv.Atoi(e.Name())
		if target, lerr := os.Readlink("/proc/self/fd/" + e.Name()); err != nil || lerr != nil || target != m.Root+lockPath {
			continue
		}
		if flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno == 0 && flags&syscall.FD_CLOEXEC == 0 {
			return
		}
	}
	m.t.Errorf("%s does not get the lock %s", name, lockPath)
}

// rename4 is usermod --login or groupmod --new-name of the package shadow
// (4.13 in Debian 12 and Ubuntu 24.04, 4.17 in Debian 13 and Ubuntu 26.04). It
// takes the locks, writes one file after the other, and removes the locks.
// Only the first file must have the name: a file without it stays as it is.
// A test can stop it after each file: the locks stay then, and so do the
// files that it did not write.
func (m *moveHost) rename4(program, from, to, home string) error {
	files := []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"}
	if m.noShadow {
		files = []string{files[0], files[2]}
	}
	if program == "groupmod" {
		files = files[len(files)/2:]
	}
	for _, f := range files {
		if data, err := os.ReadFile(m.Root + f + ".lock"); err == nil { //nolint:gosec // G304: a file of the test.
			all, _ := m.processes()
			pid, err := strconv.Atoi(string(data))
			if err != nil || slices.ContainsFunc(all, func(p Process) bool { return p.PID == pid }) {
				return errors.New("cannot lock " + f)
			}
		}
	}
	if !strings.Contains("\n"+m.read(files[0]), "\n"+from+":") {
		return errors.New(from + " does not exist")
	}
	if strings.Contains("\n"+m.read(files[0]), "\n"+to+":") {
		return errors.New(to + " exists")
	}
	for _, f := range files {
		m.write(f+".lock", m.lockPID, 0o600)
	}
	for i, f := range files {
		if m.fail[program+" "+f] {
			for _, f := range files {
				m.remove(f + ".lock")
			}
			return errors.New("failure while writing changes to " + f)
		}
		m.write(f+"-", m.read(f), 0o600)
		m.remove(f + "-")
		var out []string
		for _, line := range strings.Split(strings.TrimSuffix(m.read(f), "\n"), "\n") {
			w := strings.Split(line, ":")
			members := w[len(w)-1]
			switch {
			case w[0] == from && (program == "groupmod" || i < len(files)/2):
				if w[0] = to; i == 0 && program == "usermod" {
					w[5] = home
				}
			case program == "usermod" && i >= len(files)/2:
				list := strings.Split(members, ",")
				if at := slices.Index(list, from); at >= 0 {
					list[at] = to
				}
				w[len(w)-1] = strings.Join(list, ",")
			}
			out = append(out, strings.Join(w, ":"))
		}
		fi, err := os.Stat(m.Root + f)
		if err != nil {
			return err
		}
		m.write(f, strings.Join(out, "\n")+"\n", fi.Mode().Perm())
		m.changed(program + " wrote " + f)
	}
	for _, f := range files {
		m.remove(f + ".lock")
	}
	return nil
}

// showUnit is systemctl show. The settings are those of the text that the
// fake systemd has loaded.
func (m *moveHost) showUnit(unit, properties string) []byte {
	if unit == "nftables.service" {
		state := map[bool]string{true: "enabled", false: "disabled"}[m.fakeHost.enabled[unit]]
		args := m.nftArgs
		if args == "" {
			args = "-f " + m.nftConf
		}
		return []byte("UnitFileState=" + state + "\nExecStart={ path=/usr/sbin/nft ; argv[]=/usr/sbin/nft " + args + " ; ignore_errors=no ; pid=0 }\n")
	}
	u, ok := m.loaded[unit]
	if !ok { // the units of the firewall
		u = m.load(unit)
	}
	m.shown++
	p := map[string]string{"LoadState": u.state, "ActiveState": "inactive", "MainPID": "0", "FragmentPath": u.path,
		"DropInPaths": strings.Join(u.dropIns, " "), "NeedDaemonReload": "no", "UnitFileState": ""}
	if u.state == "loaded" {
		p["UnitFileState"] = "disabled"
		if m.enabled(unit) {
			p["UnitFileState"] = "enabled"
		}
	}
	if disk := m.load(unit); disk.state != u.state || disk.text != u.text {
		p["NeedDaemonReload"] = "yes"
	}
	p["NRestarts"] = strconv.Itoa(m.restarts[unit])
	if m.loops[unit] {
		p["ActiveState"] = "activating"
	}
	if b := m.brokers[unit]; b != nil {
		p["ActiveState"], p["MainPID"] = "active", strconv.Itoa(b.pid)
		if b.stopping > 0 {
			p["ActiveState"] = "deactivating"
		}
	}
	var out strings.Builder
	more := map[string][]string{} // a line for each value
	for _, s := range unitSettings(u.text) {
		_, key, _ := strings.Cut(s.key, "] ")
		switch {
		case strings.HasPrefix(key, "Exec"):
			if s.value == "" { // it takes the lines before it back
				delete(more, key)
				delete(more, key+"Ex")
				break
			}
			// What stands before the path is only in the flags of the second one.
			argv := strings.TrimLeft(s.value, "@-:+!|")
			flags := s.value[:len(s.value)-len(argv)]
			for k, how := range map[string]string{key: "ignore_errors=" + map[bool]string{true: "yes", false: "no"}[strings.Contains(flags, "-")], key + "Ex": "flags=" + flags} {
				more[k] = append(more[k], "{ path="+strings.Fields(argv)[0]+" ; argv[]="+argv+" ; "+how+" ; start_time=[n/a] ; stop_time=[n/a] ; pid="+
					p["MainPID"]+" ; code=(null) ; status=0/0 }")
			}
		case key == "After":
			p[key] += " " + s.value // each line adds to the ones before
		case strings.HasPrefix(key, "LoadCredential"):
			// systemd 255 and 257 show no value of them.
			more[key] = []string{"[unprintable]"}
		case key == "IPAddressAllow":
			// systemd keeps a set, and prints it in another order each time.
			words := strings.Fields(p[key] + " " + s.value)
			for i, n := 0, m.shown%len(words); i < n; i++ {
				words = append(words[1:], words[0])
			}
			p[key] = strings.Join(words, " ")
		default:
			p[key] = s.value
		}
	}
	if !strings.HasPrefix(m.version, "systemd 252") {
		p["ImportCredentialEx"] = "" // a property that 252 does not know
	} else {
		delete(p, "MemoryZSwapMax")
	}
	for key, values := range more {
		p[key] = strings.Join(values, "\n"+key+"=")
	}
	for key, value := range m.show {
		if name, prop, _ := strings.Cut(key, " "); name == unit {
			p[prop] = value
		}
	}
	for _, key := range strings.Split(properties, ",") {
		if v, ok := p[key]; ok {
			out.WriteString(key + "=" + v + "\n")
		}
	}
	return []byte(out.String())
}

// tree returns every file, folder and link of the machine, with its mode
// and its content, but not what a running broker writes, /run, and the
// audit log.
func (m *moveHost) tree() map[string]string {
	m.t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(m.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		path := strings.TrimPrefix(p, m.Root)
		if strings.HasPrefix(path, "/run/") {
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		content := ""
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			content, err = os.Readlink(p)
		case fi.Mode().IsRegular() && !slices.Contains([]string{"reload-status.json", "audit.jsonl", "audit.jsonl.head"}, d.Name()):
			var data []byte
			data, err = os.ReadFile(p) //nolint:gosec // G304, G122: a file of the test.
			content = string(data)
			if path == moveMark { // it has a random name for the half written files
				content = regexp.MustCompile(`"temp": "[^"]*"`).ReplaceAllString(content, "")
			}
		}
		// The file system of the test can lack access control lists.
		names := make([]byte, 1024)
		n, _ := syscall.Listxattr(p, names)
		more := fmt.Sprintf("%d %q ", fileGroup(fi), names[:max(n, 0)])
		if fi.Mode()&fs.ModeSymlink != 0 {
			more = "" // the group of a link means nothing, and the list is that of the other end
		}
		out[path] = fi.Mode().String() + " " + more + content
		return err
	})
	if err != nil {
		m.t.Fatal(err)
	}
	return out
}

// diff returns the paths that are not the same.
func diff(a, b map[string]string) []string {
	var out []string
	for p, v := range a {
		if w, ok := b[p]; !ok {
			out = append(out, "- "+p)
		} else if v != w {
			// Only the first line that is not the same.
			old, now := strings.Split(v, "\n"), strings.Split(w, "\n")
			i := 0
			for i < min(len(old), len(now))-1 && old[i] == now[i] {
				i++
			}
			out = append(out, "! "+p+": "+old[i]+" and "+now[i])
		}
	}
	for p := range b {
		if _, ok := a[p]; !ok {
			out = append(out, "+ "+p)
		}
	}
	slices.Sort(out)
	return out
}

// disk is what is on the disk of the machine: every file, folder and link.
type disk struct {
	paths []string // in the order of WalkDir
	files map[string]diskFile
}

type diskFile struct {
	mode fs.FileMode
	data string // the content of a file, or where a link leads to
}

// disk reads the disk. The audit log is not part of it: the broker syncs
// each entry by itself.
func (m *moveHost) disk() *disk {
	m.t.Helper()
	d := &disk{files: map[string]diskFile{}}
	err := filepath.WalkDir(m.Root, func(p string, e fs.DirEntry, err error) error {
		if err != nil || p == m.Root || strings.HasPrefix(e.Name(), "audit.jsonl") {
			return err
		}
		path := strings.TrimPrefix(p, m.Root)
		if path == "/run" {
			return filepath.SkipDir
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		f := diskFile{mode: fi.Mode()}
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			f.data, err = os.Readlink(p)
		case fi.Mode().IsRegular():
			var data []byte
			data, err = os.ReadFile(p) //nolint:gosec // G304, G122: a file of the test.
			f.data = string(data)
		}
		d.paths = append(d.paths, path)
		d.files[path] = f
		return err
	})
	if err != nil {
		m.t.Fatal(err)
	}
	return d
}

// powerCut is a power cut that loses every change since the disk d, but not
// the mark file, which has its own sync, and not the audit log. Then the
// machine starts again.
func (m *moveHost) powerCut(d *disk) {
	m.t.Helper()
	for _, unit := range []string{oldUnit, doctor.Unit} {
		m.kill(unit)
	}
	mark, markErr := os.ReadFile(m.Root + moveMark)
	log := map[string]string{}
	for _, dir := range []string{oldState, stateDir} {
		names, _ := filepath.Glob(m.Root + dir + "/audit.jsonl*")
		for _, p := range names {
			log[filepath.Base(p)] = m.read(strings.TrimPrefix(p, m.Root))
		}
	}
	entries, err := os.ReadDir(m.Root)
	if err != nil {
		m.t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "run" {
			m.remove("/" + e.Name())
		}
	}
	for _, path := range d.paths {
		f := d.files[path]
		switch {
		case f.mode.IsDir():
			err = os.MkdirAll(m.Root+path, 0o700)
		case f.mode&fs.ModeSymlink != 0:
			err = os.Symlink(f.data, m.Root+path)
		default:
			err = os.WriteFile(m.Root+path, []byte(f.data), 0o600)
		}
		if err == nil && f.mode&fs.ModeSymlink == 0 {
			err = os.Chmod(m.Root+path, f.mode.Perm())
		}
		if err != nil {
			m.t.Fatal(err)
		}
	}
	if markErr == nil {
		if !m.isDir(moveDir) {
			if err := os.Mkdir(m.Root+moveDir, 0o700); err != nil {
				m.t.Fatal(err)
			}
		}
		m.write(moveMark, string(mark), 0o600)
	} else {
		m.remove(moveMark)
	}
	state := oldState
	if m.isDir(stateDir) {
		state = stateDir
	}
	for name, data := range log {
		m.write(state+"/"+name, data, 0o600)
	}
	m.reboot()
}

// role is the old Ansible role of nodkey 0.15.0: it makes the user and the
// group nodkey if they are not there, with new IDs, puts the stock unit in
// its place, also over a mask, and starts it.
func (m *moveHost) role() {
	m.t.Helper()
	if fi, err := os.Lstat(m.Root + oldBinary); err != nil || !fi.Mode().IsRegular() {
		return // it stops at a link
	}
	a, _ := m.account(oldName)
	if !a.group {
		m.write("/etc/group", m.read("/etc/group")+"nodkey:x:990:\n", 0o644)
	}
	if !a.passwd {
		m.write("/etc/passwd", m.read("/etc/passwd")+"nodkey:x:991:990::/var/lib/nodkey:/usr/sbin/nologin\n", 0o644)
	}
	if !m.exists(oldEtc) {
		m.write(oldEtc+"/credentials/x", "", 0o600)
	}
	if !m.isPlain(oldUnitPath) {
		m.remove(oldUnitPath)
	}
	m.write(oldUnitPath, oldStockUnit(m.t), 0o644)
	m.reload()
	if !m.enabled(oldUnit) {
		m.link("../"+oldUnit, multiUser+"/"+oldUnit)
	}
	_ = m.start(oldUnit)
	m.tick()
	m.tick()
}

// edit changes the field n of the line of sealtap in /etc/passwd or
// /etc/group.
func (m *moveHost) edit(path string, n int, value string) error {
	lines := strings.Split(m.read(path), "\n")
	i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, userName+":") })
	if i < 0 {
		return errors.New("no such name")
	}
	f := strings.Split(lines[i], ":")
	f[n] = value
	lines[i] = strings.Join(f, ":")
	m.write(path, strings.Join(lines, "\n"), 0o644)
	return nil
}

// kept returns the path of the copy whose name ends with end.
func (m *moveHost) kept(end string) string {
	m.t.Helper()
	names, err := m.dirNames(keptDir)
	i := slices.IndexFunc(names, func(n string) bool { return strings.HasSuffix(n, end) })
	if err != nil || i < 0 {
		m.t.Fatalf("no copy %s in %q, %v", end, names, err)
	}
	return keptDir + "/" + names[i]
}
