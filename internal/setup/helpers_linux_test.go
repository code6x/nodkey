package setup

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"sealtap.dev/sealtap/contrib/systemd"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
)

// fakeCred is the start of an encrypted credential of the fake
// systemd-creds: the value follows, each byte changed, so that a search
// for a canary finds no value in the file.
const fakeCred = "FAKE-CRED "

func scramble(b []byte) []byte {
	out := slices.Clone(b)
	for i := range out {
		out[i] ^= 0x55
	}
	return out
}

// fakeHost is a broker host in a folder, with fake programs.
type fakeHost struct {
	*Host
	t     *testing.T
	calls []string          // each program with its arguments
	fail  map[string]bool   // "NAME ARG0" of the runs that fail
	users map[string]User   // the users of the host
	said  []string          // what the last run of Make said
	files map[string]string // what the fake doctor reads in /proc and /sys
	state string            // of the service

	journald   string   // the config of journald
	tpm2       string   // the first line of systemd-creds has-tpm2
	badSeal    bool     // systemd-creds encrypt writes what does not open
	tokens     []string // what the person types, hidden
	answers    []string // what the person types
	questions  []string
	download   []byte
	bwsToken   string // the token that the fake bws takes
	bwsSecrets string // its answer
	botToken   string // the token that the fake Telegram knows
	status     int    // its status, 0 for 200
	updates    string // the answer of getUpdates; CODE is the code of the setup
	needReload bool   // systemd did not read the unit yet
	group      bool   // the group is there before the user
	dropIn     string // what systemctl cat adds to the unit

	nft       bool            // nft is installed
	table     string          // the loaded table inet sealtap, as nft lists it
	oldTable  string          // the loaded table inet nodkey
	badLoad   bool            // nft loads something else than the file has
	firewalld string          // the state of firewalld.service
	enabled   map[string]bool // the enabled units
	active    map[string]bool // the active units
	failed    bool            // the unit of the firewall failed
	nftConf   string          // the file that nftables.service loads

	sum    string // the SHA-256 of the config that the running broker uses, "" when none runs
	sumErr error  // the error of the look at it

	statusPID int    // the process of the broker that wrote the status file
	mainPID   string // the MainPID of sealtap.service, as systemctl says it
}

// newHost returns a new, empty machine: sealtap is installed, nothing else.
func newHost(t *testing.T) *fakeHost {
	t.Helper()
	return newHostIn(t, t.TempDir())
}

func newHostIn(t *testing.T, root string) *fakeHost {
	t.Helper()
	f := &fakeHost{t: t, statusPID: 4242, mainPID: "4242", fail: map[string]bool{}, users: map[string]User{}, state: "inactive", firewalld: "inactive", enabled: map[string]bool{}, active: map[string]bool{}, nftConf: "/etc/nftables.conf",
		files: map[string]string{"/proc/swaps": "Filename\n", "/proc/sys/kernel/core_pattern": "|/usr/lib/systemd/systemd-coredump\n"}}
	stat := func(p string) (fs.FileInfo, error) {
		if p == "/sys/fs/cgroup/cgroup.controllers" {
			return os.Stat(root)
		}
		return os.Stat(root + p)
	}
	f.Host = &Host{
		Root: root, RootUID: uint32(os.Getuid()), Version: "1.2.3", Unit: systemd.BrokerUnit, //nolint:gosec // G115: a user ID fits.
		LookupUser: func(name string) (User, bool, error) {
			u, ok := f.users[name]
			if !ok {
				u.HasGroup = f.group
			}
			return u, ok, nil
		},
		RunningSum: func(*config.Broker) (string, int, error) {
			if f.sum == "" || f.sumErr != nil {
				return "", 0, f.sumErr
			}
			return f.sum, f.statusPID, nil
		},
		Run:         f.run,
		RootProgram: func(p string) (string, error) { return p, nil },
		Ask: func(string) ([]byte, error) {
			if len(f.tokens) == 0 {
				return nil, errors.New("no more input")
			}
			v := f.tokens[0]
			f.tokens = f.tokens[1:]
			return []byte(v), nil
		},
		Line: func(q string) (string, error) {
			f.questions = append(f.questions, q)
			if len(f.answers) == 0 {
				return "", errors.New("no more input")
			}
			v := f.answers[0]
			f.answers = f.answers[1:]
			return v, nil
		},
		Download: func(string) ([]byte, error) { return f.download, nil },
		RunAs:    f.runAs,
		Telegram: f.telegram,
		Addresses: func() []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("203.0.113.7")}
		},
		BWSVersion: func(string) (string, error) { return "bws 2.1.0\n", nil },
		Doctor: doctor.BrokerEnv{
			ConfigPath: "/etc/sealtap/broker.toml", CredDir: "/run/credentials/sealtap.service",
			ReadConfig: func(string) (*config.Broker, error) { return nil, errors.New("no config in this test") },
			UnitText: func() (string, error) {
				data, err := os.ReadFile(root + unitPath) //nolint:gosec // G304: a file of the test.
				if err != nil && f.dropIn != "" {
					err = nil
				}
				return string(data) + f.dropIn, err
			},
			LookupUser: func(name string) (uint32, error) {
				if u, ok := f.users[name]; ok {
					return u.UID, nil
				}
				return 0, errors.New("unknown user")
			},
			CheckFiles: func(*config.Broker, uint32, func(string) bool) error { return nil },
			Stat:       stat,
			ReadFile: func(p string) ([]byte, error) {
				if s, ok := f.files[p]; ok {
					return []byte(s), nil
				}
				return nil, fs.ErrNotExist
			},
			ReadDir:        func(string) ([]string, error) { return nil, fs.ErrNotExist },
			SystemdVersion: func() (string, error) { return "systemd 257 (257)", nil },
			Service:        func() (string, []string, error) { return f.state, nil, nil },
		},
	}
	f.write(binaryPath, "binary", 0o755)
	for _, dir := range []string{"/run/systemd/system", "/etc/systemd/system"} {
		if err := os.MkdirAll(root+dir, 0o755); err != nil { //nolint:gosec // G301: like the real folders.
			t.Fatal(err)
		}
	}
	return f
}

// run is the fake of systemd-creds and nft.
func (f *fakeHost) run(name string, args []string, in []byte) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if f.fail[name+" "+args[0]] {
		return nil, errors.New("failed")
	}
	if name == "systemd-creds" && args[0] == "decrypt" {
		data := in
		if args[2] != "-" {
			var err error
			if data, err = os.ReadFile(args[2]); err != nil {
				return nil, err
			}
		}
		head := fakeCred + strings.TrimPrefix(args[1], "--name=") + "\n"
		if !bytes.HasPrefix(data, []byte(head)) {
			return nil, errors.New("wrong name")
		}
		return scramble(data[len(head):]), nil
	}
	switch c := name + " " + args[0]; c {
	case "systemd-creds encrypt":
		if f.badSeal {
			return []byte(fakeCred + "other\n"), nil
		}
		return []byte(fakeCred + strings.TrimPrefix(args[1], "--name=") + "\n" + string(scramble(in))), nil
	case "systemd-creds has-tpm2":
		return []byte(f.tpm2 + "\n+firmware\n"), nil
	case "useradd --system":
		f.users[userName] = User{UID: f.RootUID, GID: f.RootUID, Home: args[2], HasGroup: slices.Contains(args, "--gid") == f.group}
		return nil, nil
	case "systemctl daemon-reload":
		f.needReload = false
		return nil, nil
	case "systemctl is-enabled":
		if f.enabled[args[2]] {
			return []byte("enabled\n"), nil
		}
		return nil, errors.New("exit status 1")
	case "systemctl enable":
		unit := args[len(args)-1]
		if _, err := os.Stat(f.Root + "/etc/systemd/system/" + unit); err != nil || f.needReload {
			return nil, errors.New("no such unit")
		}
		f.enabled[unit], f.active[unit] = true, slices.Contains(args, "--now")
		if strings.HasSuffix(unit, "-firewall.service") {
			f.failed = false
		}
		return nil, nil
	case "systemctl show":
		if args[1] == "--property=ExecStart" {
			return []byte("{ path=/usr/sbin/nft ; argv[]=/usr/sbin/nft -f " + f.nftConf + " ; ignore_errors=no ; pid=0 }\n"), nil
		}
		if args[1] == "--property=MainPID" {
			return []byte(f.mainPID + "\n"), nil
		}
		if args[1] == "--property=ActiveState" {
			if args[len(args)-1] == "firewalld.service" {
				return []byte(f.firewalld + "\n"), nil
			}
			if strings.HasSuffix(args[len(args)-1], "-firewall.service") && f.failed {
				return []byte("failed\n"), nil
			}
			if f.active[args[len(args)-1]] {
				return []byte("active\n"), nil
			}
			return []byte("inactive\n"), nil
		}
		if f.needReload {
			return []byte("yes\n"), nil
		}
		return []byte("no\n"), nil
	}
	if name == "nft" && f.nft {
		return f.runNft(args, in)
	}
	if name == "systemd-analyze" {
		return []byte(f.journald), nil
	}
	return nil, errors.New("no such program: " + name)
}

// loadedAs returns the loaded table with this name.
func (f *fakeHost) loadedAs(name string) *string {
	if name == oldName {
		return &f.oldTable
	}
	return &f.table
}

// tableHead finds the head and the table in a file of the rules.
var tableHead = regexp.MustCompile(`\ntable inet (\w+)\ndelete table inet (\w+)\n+(table inet (\w+) [\s\S]*)$`)

// runNft is the fake of nft. The tests never run the real one: only
// TestSetupFirewall does, in a container in CI.
func (f *fakeHost) runNft(args []string, in []byte) ([]byte, error) {
	switch call := strings.Join(args, " "); call {
	case "list tables inet":
		out := "table inet other\n"
		for _, name := range []string{oldName, userName} {
			if *f.loadedAs(name) != "" {
				out += "table inet " + name + "\n"
			}
		}
		return []byte(out), nil
	case "list table inet sealtap", "list table inet nodkey":
		text := *f.loadedAs(args[3])
		if text == "" {
			return nil, errors.New("no such table")
		}
		return []byte(text), nil
	case "-c -f -":
	case "-c -f " + firewallPath, "-f " + firewallPath:
		var err error
		if in, err = os.ReadFile(f.Root + firewallPath); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("another command")
	}
	if args[0] == "-c" && !strings.Contains(string(in), "table inet sealtap") && !strings.Contains(string(in), "table inet nodkey") {
		return nil, nil // a file of the person
	}
	m := tableHead.FindStringSubmatch(string(in))
	if m == nil || m[1] != m[2] || m[1] != m[4] {
		return nil, errors.New("a load would add to the old table")
	}
	if args[0] == "-f" {
		// nft writes tabs, and the addresses in one line.
		text := strings.ReplaceAll(strings.TrimSpace(m[3]), "  ", "\t")
		text = regexp.MustCompile(`\{\s+([0-9a-f.:]+)`).ReplaceAllString(text, "{ $1")
		text = regexp.MustCompile(`,\s+`).ReplaceAllString(text, ", ")
		if f.badLoad {
			text = strings.Replace(text, "\t\ttcp dport 7743 drop\n", "", 1)
		}
		*f.loadedAs(m[1]) = text + "\n"
	}
	return nil, nil
}

// oldNames makes the firewall one of nodkey setup broker, as a move leaves it:
// the table, the unit and the text of the file have the old name, and
// /etc/nodkey is a link.
func (f *fakeHost) oldNames() {
	f.t.Helper()
	old := func(s string) string { return strings.ReplaceAll(s, userName, oldName) }
	if fi, err := os.Lstat(f.Root + firewallPath); err == nil {
		f.write(firewallPath, strings.ReplaceAll(f.read(firewallPath), "table inet sealtap", "table inet nodkey"), fi.Mode().Perm())
	}
	f.table, f.oldTable = "", old(f.table)
	for _, dir := range []string{"/etc/systemd/system/", "/usr/lib/systemd/system/"} {
		for _, name := range []string{firewallUnitName, firewallUnitName + ".d"} {
			if _, err := os.Lstat(f.Root + dir + name); err != nil {
				continue
			}
			if err := os.Rename(f.Root+dir+name, f.Root+dir+old(name)); err != nil {
				f.t.Fatal(err)
			}
			if !strings.HasSuffix(name, ".d") {
				f.write(dir+old(name), old(f.read(dir+old(name))), 0o644)
			}
		}
	}
	for _, units := range []map[string]bool{f.enabled, f.active} {
		if on, ok := units[firewallUnitName]; ok {
			delete(units, firewallUnitName)
			units[old(firewallUnitName)] = on
		}
	}
	if err := os.Symlink(userName, f.Root+oldEtc); err != nil {
		f.t.Fatal(err)
	}
}

var codePattern = regexp.MustCompile(`message: ([0-9]{8})`)

// telegram is the fake of the Bot API.
func (f *fakeHost) telegram(token []byte, method string, _ []byte) (int, []byte, error) {
	f.calls = append(f.calls, "telegram "+method)
	switch {
	case string(token) != f.botToken:
		return 401, []byte(`{"ok":false}`), nil
	case method == "getMe":
		return 200, []byte(`{"ok":true,"result":{"id":1,"is_bot":true,"first_name":"My\u001b broker","username":"my_bot"}}`), nil
	case f.status != 0:
		return f.status, []byte(`{"ok":false,"description":"` + f.botToken + `"}`), nil
	}
	code := ""
	if m := codePattern.FindStringSubmatch(strings.Join(f.said, "\n")); m != nil {
		code = m[1]
	}
	return 200, []byte(`{"ok":true,"result":[` + strings.ReplaceAll(f.updates, "CODE", code) + `]}`), nil
}

// runAs is the fake of bws and mkdir.
func (f *fakeHost) runAs(u User, program string, args []string, home string, env []string) ([]byte, error) {
	f.calls = append(f.calls, "as "+u.Home+": "+filepath.Base(program)+" "+strings.Join(args, " "))
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		return nil, errors.New("no home")
	}
	switch filepath.Base(program) + " " + args[0] {
	case "mkdir -m":
		return nil, os.Mkdir(args[2], 0o700)
	case "bws config":
		return nil, nil
	case "bws secret":
		if len(env) != 1 || env[0] != "BWS_ACCESS_TOKEN="+f.bwsToken {
			return nil, errors.New("wrong token")
		}
		return []byte(f.bwsSecrets), nil
	}
	return nil, errors.New("no such program: " + program)
}

func (f *fakeHost) write(path, data string, mode fs.FileMode) {
	f.t.Helper()
	p := f.Root + path
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // G301: like the real folders.
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), mode); err != nil { //nolint:gosec // G703: a path of the test, below its root folder.
		f.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeHost) cred(name, value string) {
	f.t.Helper()
	f.write(credDir+"/"+name+".cred", fakeCred+name+"\n"+string(scramble([]byte(value))), 0o600)
}

func canary() string { return "made-up-canary-" + rand.Text() }

// snapshot returns the name, mode, size and time of change of every file.
func (f *fakeHost) snapshot() string {
	f.t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(f.Root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		b.WriteString(p + " " + fi.Mode().String() + " " + strconv.FormatInt(fi.Size(), 10) + " " + fi.ModTime().String() + "\n")
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return b.String()
}

func step(t *testing.T, steps []Step, name string) Step {
	t.Helper()
	for _, s := range steps {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no step %q in %+v", name, steps)
	return Step{}
}

func text(t *testing.T, steps []Step) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, steps); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
