package setup

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
)

// make runs the setup and returns what it said.
func (f *fakeHost) make(opts Options) (string, error) {
	f.said = nil
	err := f.Make(opts, func(s string) { f.said = append(f.said, s) })
	return strings.Join(f.said, "\n"), err
}

// names returns the names of the files in dir.
func (f *fakeHost) names(dir string) []string {
	f.t.Helper()
	entries, err := os.ReadDir(f.Root + dir)
	if err != nil {
		f.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func (f *fakeHost) read(path string) string {
	f.t.Helper()
	data, err := os.ReadFile(f.Root + path) //nolint:gosec // G304: a file of the test.
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

func TestMakeNewMachine(t *testing.T) {
	f := newHost(t)
	said, err := f.make(Options{})
	if err != nil {
		t.Fatal(err)
	}
	steps := f.Check()
	for _, name := range []string{"user sealtap", "folder /etc/sealtap", "folder /etc/sealtap/credentials", "credential broker-tls-key", "unit"} {
		if s := step(t, steps, name); s.State != Done {
			t.Errorf("%s: %+v", name, s)
		}
	}
	// The pin that it said is the pin of the key in the credential.
	_, pin, _ := strings.Cut(step(t, steps, "credential broker-tls-key").Detail, "clients: ")
	if !strings.HasPrefix(pin, "sha256:") || !strings.Contains(said, pin) {
		t.Errorf("the pin %q is not in %q", pin, said)
	}
	_, creds := doctor.ParseUnit(f.read(unitPath))
	if len(creds) != 1 || creds[tlsKeyName] != credDir+"/broker-tls-key.cred" {
		t.Errorf("the unit loads %q", creds)
	}
	for path, mode := range map[string]os.FileMode{unitPath: 0o644, credDir + "/broker-tls-key.cred": 0o600} {
		if fi, err := os.Stat(f.Root + path); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v", path, fi.Mode(), err)
		}
	}
	if !slices.Contains(f.calls, "systemctl daemon-reload") {
		t.Error("systemd did not read the unit")
	}

	// A second run changes nothing and says nothing.
	before := f.snapshot()
	f.calls = nil
	if said, err := f.make(Options{}); err != nil || said != "" {
		t.Errorf("the second run: %q, %v", said, err)
	}
	if f.snapshot() != before {
		t.Error("the second run changed a file")
	}
	for _, c := range f.calls {
		if strings.Contains(c, "encrypt") || strings.Contains(c, "daemon-reload") || strings.HasPrefix(c, "useradd") {
			t.Errorf("the second run ran %q", c)
		}
	}
}

// TestMakeHidesTheKey: no part of the key is in what the setup says, in an
// argument of a program, or in a file.
func TestMakeHidesTheKey(t *testing.T) {
	f := newHost(t)
	var key string
	real := f.Run
	f.Run = func(name string, args []string, in []byte) ([]byte, error) {
		if args[0] == "encrypt" {
			key = string(in)
		}
		return real(name, args, in)
	}
	said, err := f.make(Options{})
	if err != nil || key == "" {
		t.Fatal(err, "or no key")
	}
	all := said + strings.Join(f.calls, "\n") + text(t, f.Check())
	_ = filepath.WalkDir(f.Root, func(p string, d os.DirEntry, _ error) error {
		if d.Type().IsRegular() {
			all += f.read(strings.TrimPrefix(p, f.Root))
		}
		return nil
	})
	for line := range strings.Lines(key) {
		if len(line) > 10 && strings.Contains(all, strings.TrimSpace(line)) {
			t.Fatal("a line of the key file is in the output, an argument or a file")
		}
	}
}

func TestMakeWithKey(t *testing.T) {
	for tpm2, want := range map[string]string{"yes": "--with-key=host+tpm2", "partial": "--with-key=host", "": "--with-key=host"} {
		f := newHost(t)
		f.tpm2 = tpm2
		said, err := f.make(Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(f.calls, "systemd-creds encrypt --name=broker-tls-key "+want+" - -") {
			t.Errorf("has-tpm2 %q: calls %q", tpm2, f.calls)
		}
		if strings.Contains(said, "full copy of the disk") != (tpm2 != "yes") {
			t.Errorf("has-tpm2 %q: said %q", tpm2, said)
		}
	}
}

// TestMakeStops: a step that cannot be done stops the setup. Nothing is
// half there, and a new run goes on once the cause is gone.
func TestMakeStops(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		breakIt    func(f *fakeHost)
		fixIt      func(f *fakeHost)
	}{
		{"no sealtap", "sealtap: ", func(f *fakeHost) { _ = os.Remove(f.Root + binaryPath) }, func(f *fakeHost) { f.write(binaryPath, "x", 0o755) }},
		{"useradd fails", "useradd failed", func(f *fakeHost) { f.fail["useradd --system"] = true }, nil},
		{"another user", "home directory", func(f *fakeHost) { f.users[userName] = User{UID: 5, Home: "/"} }, func(f *fakeHost) { clear(f.users) }},
		{"a folder of another mode", "mode 0777", func(f *fakeHost) {
			f.write(etcDir+"/x", "", 0o600)
			_ = os.Chmod(f.Root+etcDir, 0o777) //nolint:gosec // G302: the bad mode is the test.
		}, func(f *fakeHost) { _ = os.Chmod(f.Root+etcDir, 0o755) }}, //nolint:gosec // G302: the mode of the folder.
		{"swap on a disk", "swap", func(f *fakeHost) { f.files["/proc/swaps"] = "Filename\n/dev/sda2 partition\n" }, func(f *fakeHost) { f.files["/proc/swaps"] = "Filename\n" }},
		{"encrypt fails", "cannot encrypt", func(f *fakeHost) { f.fail["systemd-creds encrypt"] = true }, nil},
		{"the credential does not open again", "does not open again", func(f *fakeHost) { f.badSeal = true }, func(f *fakeHost) { f.badSeal = false }},
		{"daemon-reload fails", "daemon-reload failed", func(f *fakeHost) { f.fail["systemctl daemon-reload"] = true; f.needReload = true }, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newHost(t)
			tt.breakIt(f)
			_, err := f.make(Options{})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("%v, want %q", err, tt.want)
			}
			if tt.fixIt != nil {
				tt.fixIt(f)
			}
			clear(f.fail)
			if _, err := f.make(Options{}); err != nil {
				t.Fatalf("a new run: %v", err)
			}
			if s := step(t, f.Check(), "unit"); s.State != Done || f.needReload {
				t.Errorf("after a new run: %+v, reload needed %v", s, f.needReload)
			}
			for _, dir := range []string{"/etc", etcDir, credDir, "/etc/systemd/system"} {
				for _, n := range f.names(dir) {
					if strings.HasPrefix(n, tempPrefix) {
						t.Errorf("%s/%s was left", dir, n)
					}
				}
			}
		})
	}
}

// TestMakeUserWithGroup: the group is there, the user is not.
func TestMakeUserWithGroup(t *testing.T) {
	f := newHost(t)
	f.group = true
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
}

// TestMakeWithDropIn: a drop-in for something else is there before the
// unit.
func TestMakeWithDropIn(t *testing.T) {
	f := newHost(t)
	f.write(unitPath+".d/memory.conf", "[Service]\nMemoryMax=2G\n", 0o644)
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
}

// TestMakeRemovesLeftFiles: a setup that was killed left files.
func TestMakeRemovesLeftFiles(t *testing.T) {
	f := newHost(t)
	if err := os.Mkdir(f.Root+"/etc/"+tempPrefix+"1", 0o700); err != nil {
		t.Fatal(err)
	}
	f.write("/etc/systemd/system/"+tempPrefix+"2", "half", 0o600)
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	// Its folder is there only after the first run.
	f.write("/etc/sealtap/"+tempPrefix+"3", "half", 0o600)
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	if got := slices.Concat(f.names("/etc"), f.names("/etc/systemd/system"), f.names("/etc/sealtap")); strings.Contains(strings.Join(got, " "), tempPrefix) {
		t.Errorf("left: %q", got)
	}
}

// TestMakeNeverReplacesACredential: a credential that does not open stops
// the setup, and stays as it is.
func TestMakeNeverReplacesACredential(t *testing.T) {
	f := newHost(t)
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	path := credDir + "/broker-tls-key.cred"
	f.write(path, "of another machine", 0o600)
	if _, err := f.make(Options{ReplaceUnit: true}); err == nil || !strings.Contains(err.Error(), "new pin") {
		t.Errorf("%v", err)
	}
	if f.read(path) != "of another machine" {
		t.Error("the credential was replaced")
	}
	if err := f.writeFile(path, []byte("x"), 0o600, false); err == nil || f.read(path) != "of another machine" {
		t.Errorf("writeFile replaced a file: %v", err)
	}
}

func TestMakeReplacesAUnitOnlyWithTheFlag(t *testing.T) {
	f := newHost(t)
	c := canary()
	old := strings.Replace(f.Unit, "LimitCORE=1", "LimitCORE=0\nEnvironment=HTTPS_PROXY=http://u:"+c+"@proxy.example.com", 1)
	f.write(unitPath, old, 0o644)
	said, err := f.make(Options{})
	if err == nil || !strings.Contains(err.Error(), "LimitCORE") || !strings.Contains(err.Error(), "--replace-unit") {
		t.Fatalf("%v", err)
	}
	if f.read(unitPath) != old {
		t.Fatal("the unit was changed without the flag")
	}
	said2, err2 := f.make(Options{ReplaceUnit: true})
	if err2 != nil {
		t.Fatal(err2)
	}
	if strings.Contains(said+said2+err.Error(), c) {
		t.Fatal("a value of the old unit was shown")
	}
	if s := step(t, f.Check(), "unit"); s.State != Done {
		t.Errorf("%+v", s)
	}
	kept := unitPath + ".old-1"
	if f.read(kept) != old {
		t.Error("the old unit was not kept")
	}
	if fi, err := os.Stat(f.Root + kept); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the old unit: %v, %v", fi, err)
	}
	// A masked unit is not replaced, also with the flag.
	if err := os.Remove(f.Root + unitPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", f.Root+unitPath); err != nil {
		t.Fatal(err)
	}
	if _, err := f.make(Options{ReplaceUnit: true}); err == nil || !strings.Contains(err.Error(), "masked") {
		t.Errorf("a masked unit: %v", err)
	}
}

// TestMakeAddsCredentialLines: a credential of the example unit that was
// made by hand gets its line; another file, such as the age identity, does
// not, and a unit with a drop-in for the credentials stays as it is.
func TestMakeAddsCredentialLines(t *testing.T) {
	f := newHost(t)
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	f.cred("bws-token", "x")
	f.cred("age-identity", "x")
	before := f.read(unitPath)
	f.dropIn = "\n[Service]\nLoadCredentialEncrypted=\nLoadCredentialEncrypted=broker-tls-key:" + credDir + "/broker-tls-key.cred\n"
	if _, err := f.make(Options{}); err != nil || f.read(unitPath) != before {
		t.Errorf("with a drop-in: %v, or the unit changed", err)
	}
	f.dropIn = ""
	// With a config that does not load, or does not use it, no line comes.
	f.write("/etc/sealtap/broker.toml", "x = 1\n", 0o644)
	if _, err := f.make(Options{}); err != nil || f.read(unitPath) != before {
		t.Errorf("with a config that does not load: %v, or the unit changed", err)
	}
	read := f.Doctor.ReadConfig
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{TLSKey: f.Doctor.CredDir + "/broker-tls-key"}, nil
	}
	if _, err := f.make(Options{}); err != nil || f.read(unitPath) != before {
		t.Errorf("with a config that does not use it: %v, or the unit changed", err)
	}
	f.Doctor.ReadConfig = read
	if err := os.Remove(f.Root + "/etc/sealtap/broker.toml"); err != nil {
		t.Fatal(err)
	}
	said, err := f.make(Options{})
	if err != nil || !strings.Contains(said, "bws-token") {
		t.Fatalf("%q, %v", said, err)
	}
	if _, creds := doctor.ParseUnit(f.read(unitPath)); len(creds) != 2 || creds["bws-token"] == "" {
		t.Errorf("the unit loads %q", creds)
	}
	if s := step(t, f.Check(), "unit"); s.State != Done {
		t.Errorf("%+v", s)
	}
	// One that does not open never gets a line: systemd would not start.
	f.write(credDir+"/op-token.cred", "of another machine", 0o600)
	before = f.read(unitPath)
	if _, err := f.make(Options{}); err == nil || f.read(unitPath) != before {
		t.Errorf("a credential that does not open: %v, or the unit changed", err)
	}
}

// TestReplaceKeepsCredentials: the new unit loads what the old one loads,
// from the same place, and no second TLS key is made.
func TestReplaceKeepsCredentials(t *testing.T) {
	f := newHost(t)
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	_ = os.Mkdir(f.Root+"/etc/credstore.encrypted", 0o700)
	if err := os.Rename(f.Root+credDir+"/broker-tls-key.cred", f.Root+"/etc/credstore.encrypted/broker-tls-key"); err != nil {
		t.Fatal(err)
	}
	f.write("/srv/creds/web.cred", "x", 0o600)
	lines := []string{"LoadCredentialEncrypted=broker-tls-key", "LoadCredentialEncrypted=ssh-web:/srv/creds/web.cred",
		"LoadCredential=other:/srv/creds/web.cred", "LoadCredentialEncrypted=w:%E/sealtap/w.cred", "LoadCredentialEncrypted=keys:/srv/creds",
		"LoadCredential=bws-token:/srv/creds/web.cred"}
	f.cred("bws-token", "old")
	f.cred("infisical-secret", "not used")
	f.write("/etc/sealtap/broker.toml", "x = 1\n", 0o644) // it does not load
	f.write(unitPath, strings.Replace(unitWith(f.Unit, append(lines, credentialLine("op-token"))), "LimitCORE=1", "LimitCORE=0", 1), 0o644)
	f.calls = nil
	for _, opts := range []Options{{ReplaceUnit: true}, {}} {
		said, err := f.make(opts)
		if err != nil {
			t.Fatal(err)
		}
		if opts.ReplaceUnit && !strings.Contains(said, "op-token") {
			t.Errorf("the lost credential is not named in %q", said)
		}
	}
	got := f.read(unitPath)
	for _, l := range lines {
		if !strings.Contains(got, "\n"+l+"\n") {
			t.Errorf("the new unit has no %q", l)
		}
	}
	if strings.Contains(got, "op-token") || strings.Contains(got, "infisical") || strings.Contains(got, credDir+"/bws-token") || strings.Contains(got, "LimitCORE=0") {
		t.Errorf("the new unit is wrong:\n%s", got)
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "encrypt --name") {
		t.Error("a second TLS key was made")
	}
}

// TestMakeNoSecondTLSKey: when the broker may have its key in another
// place, no key is made.
func TestMakeNoSecondTLSKey(t *testing.T) {
	for _, tt := range []struct {
		name    string
		wantErr string // "" when the setup goes on
		prepare func(f *fakeHost)
	}{
		{"a unit with another file that is lost", "/srv/k.cred", func(f *fakeHost) {
			f.write(unitPath, unitWith(f.Unit, []string{"LoadCredentialEncrypted=broker-tls-key:/srv/k.cred"}), 0o644)
		}},
		{"the same, and systemctl fails", "/srv/k.cred", func(f *fakeHost) {
			f.write(unitPath, unitWith(f.Unit, []string{"LoadCredentialEncrypted=broker-tls-key:/srv/k.cred"}), 0o644)
			f.Doctor.UnitText = func() (string, error) { return "", os.ErrPermission }
		}},
		{"a unit with a plain file", "", func(f *fakeHost) {
			f.write(unitPath, unitWith(f.Unit, []string{"LoadCredential=broker-tls-key:/etc/sealtap/broker.key"}), 0o644)
		}},
		{"a unit with a plain credential of the store", "", func(f *fakeHost) {
			f.write(unitPath, unitWith(f.Unit, []string{"LoadCredential=broker-tls-key"}), 0o644)
		}},
		{"a unit with a pattern", "", func(f *fakeHost) {
			f.write(unitPath, unitWith(f.Unit, []string{"ImportCredential=broker-*"}), 0o644)
		}},
		{"a unit with a specifier", "", func(f *fakeHost) {
			f.write(unitPath, unitWith(f.Unit, []string{"LoadCredentialEncrypted=broker-tls-key:%E/k.cred"}), 0o644)
		}},
		{"a plain file, and an empty line of another kind", "", func(f *fakeHost) {
			f.write(unitPath, unitWith(f.Unit, []string{"LoadCredential=broker-tls-key:/etc/sealtap/broker.key", "ImportCredential="}), 0o644)
		}},
		{"a unit in another folder", "is not in /etc/systemd/system", func(f *fakeHost) { f.dropIn = f.Unit }},
		{"drop-ins, and systemctl fails", "a drop-in in", func(f *fakeHost) {
			f.write(unitPath, unitWith(f.Unit, nil), 0o644)
			f.write(unitPath+".d/key.conf", "[Service]\nLoadCredentialEncrypted=broker-tls-key:/srv/k.cred\n", 0o644)
			f.Doctor.UnitText = func() (string, error) { return "", os.ErrPermission }
		}},
		{"a config with another key", "", func(f *fakeHost) {
			f.write("/etc/sealtap/broker.toml", "x = 1\n", 0o644)
			f.Doctor.ReadConfig = func(string) (*config.Broker, error) { return &config.Broker{TLSKey: "/etc/sealtap/broker.key"}, nil }
		}},
		{"a config that does not load", "config: ", func(f *fakeHost) { f.write("/etc/sealtap/broker.toml", "x = 1\n", 0o644) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newHost(t)
			tt.prepare(f)
			for _, opts := range []Options{{}, {ReplaceUnit: true}} {
				_, err := f.make(opts)
				if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
					t.Errorf("%+v: %v, want %q", opts, err, tt.wantErr)
				}
			}
			if strings.Contains(strings.Join(f.calls, "\n"), "encrypt --name") {
				t.Error("a second TLS key was made")
			}
		})
	}
}

func TestMakeOneAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHost(t)
		lock, err := f.lock()
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := f.make(Options{}); err == nil || !strings.Contains(err.Error(), "another sealtap setup") {
			t.Errorf("%v", err)
		}
		if d := time.Since(start); d < lockWait || d > lockWait+time.Second {
			t.Errorf("refused after %v, want %v", d, lockWait)
		}
		if len(f.calls) > 0 {
			t.Errorf("the refused setup ran %q", f.calls)
		}
		// A setup that ends in time, as a killed one does.
		time.AfterFunc(lockWait/2, func() { _ = lock.Close() })
		if _, err := f.make(Options{}); err != nil {
			t.Error(err)
		}
	})
}

// TestUseraddKeepsLock: a useradd that goes on after a SIGKILL of its setup
// keeps the next setup out until it ends. After a setup that ended by
// itself, it does not. No other program gets the lock.
func TestUseraddKeepsLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHost(t)
		ended := leaveRunning(f)
		// What a SIGKILL leaves: the kernel closes the file of the setup.
		lock, err := f.lock()
		if err != nil {
			t.Fatal(err)
		}
		if err := f.makeUser(lock, func(string) {}); err != nil {
			t.Fatal(err)
		}
		_ = lock.Close()
		if _, err := f.make(Options{}); err == nil || !strings.Contains(err.Error(), "another sealtap setup") {
			t.Errorf("while useradd runs: %v", err)
		}
		ended("useradd")
		if _, err := f.make(Options{}); err != nil {
			t.Errorf("after useradd: %v", err)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		f := newHost(t)
		leaveRunning(f)
		for range 2 {
			if _, err := f.make(Options{}); err != nil {
				t.Errorf("a program that a finished setup left keeps the lock: %v", err)
			}
		}
	})
}

// leaveRunning makes each program of f leave a process that runs until
// ended is called with its name. It checks that only useradd has the lock
// file open.
func leaveRunning(f *fakeHost) (ended func(name string)) {
	f.t.Helper()
	run, end := f.Run, map[string]func(){}
	f.Run = func(name string, args []string, in []byte) ([]byte, error) {
		if end[name] == nil {
			program := exec.CommandContext(f.t.Context(), "cat") // it runs until its stdin is closed
			stdin, err := program.StdinPipe()
			if err == nil {
				err = program.Start()
			}
			if err != nil {
				f.t.Fatal(err)
			}
			end[name] = sync.OnceFunc(func() {
				_ = stdin.Close()
				_ = program.Wait()
			})
			f.t.Cleanup(end[name])
			if has := f.hasLock(program.Process.Pid); has != (name == "useradd") {
				f.t.Errorf("%s has the lock file open: %v", name, has)
			}
		}
		return run(name, args, in)
	}
	f.t.Cleanup(func() {
		if len(end) < 2 {
			f.t.Errorf("only %d programs ran", len(end))
		}
	})
	return func(name string) { end[name]() }
}

// hasLock says whether the process pid has the lock file open.
func (f *fakeHost) hasLock(pid int) bool {
	f.t.Helper()
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	fds, err := os.ReadDir(dir)
	if err != nil {
		f.t.Fatal(err)
	}
	return slices.ContainsFunc(fds, func(fd os.DirEntry) bool {
		target, _ := os.Readlink(filepath.Join(dir, fd.Name()))
		return target == f.Root+lockPath
	})
}
