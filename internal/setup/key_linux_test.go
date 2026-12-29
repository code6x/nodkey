package setup

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"sealtap.dev/sealtap/internal/config"
)

// keyHost returns a host where sealtap setup broker did its part.
func keyHost(t *testing.T) *fakeHost {
	t.Helper()
	f := newHost(t)
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	return f
}

// makeKey runs MakeKey and returns what it said.
func (f *fakeHost) makeKey(name string) (string, error) {
	f.said = nil
	err := f.MakeKey(name, func(s string) { f.said = append(f.said, s) })
	return strings.Join(f.said, "\n"), err
}

// opened returns the private key in the credential of the key name.
func (f *fakeHost) opened(name string) string {
	f.t.Helper()
	data, err := f.run("systemd-creds", []string{"decrypt", "--name=ssh-" + name, f.Root + credDir + "/ssh-" + name + ".cred", "-"}, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

const deployLine = "LoadCredentialEncrypted=ssh-deploy:/etc/sealtap/credentials/ssh-deploy.cred"

// TestMakeKey: the credential, the public key and the line of the unit are
// there after one run, and it says what is left to do. A second run changes
// nothing and says the same key.
func TestMakeKey(t *testing.T) {
	f := keyHost(t)
	said, err := f.makeKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(f.opened("deploy")))
	if err != nil {
		t.Fatal("the credential holds no key")
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " sealtap-deploy"
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 || f.read(etcDir+"/ssh-deploy.pub") != line+"\n" {
		t.Errorf("the public key file is %q, want %q", f.read(etcDir+"/ssh-deploy.pub"), line)
	}
	for path, mode := range map[string]os.FileMode{credDir + "/ssh-deploy.cred": 0o600, etcDir + "/ssh-deploy.pub": 0o644} {
		if fi, err := os.Stat(f.Root + path); err != nil || fi.Mode() != mode {
			t.Errorf("%s: %v, %v", path, fi, err)
		}
	}
	if n := strings.Count(f.read(unitPath), "\n"+deployLine+"\n"); n != 1 {
		t.Errorf("the unit has the line %d times", n)
	}
	last := func(s string) string { return s[strings.Index(s, "The public key"):] }
	for _, want := range []string{line, ssh.FingerprintSHA256(signer.PublicKey()), "\n[key.deploy]\n",
		"\nfile = \"${CREDENTIALS_DIRECTORY}/ssh-deploy\"\n", "systemctl restart sealtap"} {
		if !strings.Contains(said, want) {
			t.Errorf("the output has no %q:\n%s", want, said)
		}
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "systemctl daemon-reload") || strings.Contains(strings.Join(f.calls, "\n"), "restart") {
		t.Errorf("calls %q, want a reload and no restart", f.calls)
	}

	before := f.snapshot()
	again, err := f.makeKey("deploy")
	if err != nil || f.snapshot() != before {
		t.Errorf("the second run: %v, or it changed a file", err)
	}
	if !strings.HasPrefix(again, "The public key") || again != last(said) {
		t.Errorf("the second run said:\n%s", again)
	}
	// The setup of the broker keeps the line, also of a key that the unit of
	// the release does not name.
	if _, err := f.makeKey("web"); err != nil {
		t.Fatal(err)
	}
	unit := f.read(unitPath)
	if _, err := f.make(Options{}); err != nil || f.read(unitPath) != unit || !strings.Contains(unit, "\nLoadCredentialEncrypted=ssh-web:"+credDir+"/ssh-web.cred\n") {
		t.Errorf("the setup of the broker: %v, or it changed the lines", err)
	}
}

// TestMakeKeyHidesTheKey: no part of the private key is in the output, an
// argument, the environment or a file, also when a step fails.
func TestMakeKeyHidesTheKey(t *testing.T) {
	for _, fail := range []string{"", "systemd-creds encrypt", "systemd-creds decrypt", "systemctl daemon-reload"} {
		f := keyHost(t)
		var key string
		real := f.Run
		f.Run = func(name string, args []string, in []byte) ([]byte, error) {
			if args[0] == "encrypt" {
				key = string(in)
			}
			return real(name, args, in)
		}
		f.fail[fail] = true
		said, err := f.makeKey("deploy")
		if (err != nil) != (fail != "") || key == "" {
			t.Fatalf("%q fails: %v, or no key was made", fail, err)
		}
		all := said + strings.Join(f.calls, "\n") + strings.Join(os.Environ(), "\n")
		if err != nil {
			all += err.Error()
		}
		_ = filepath.WalkDir(f.Root, func(p string, d os.DirEntry, _ error) error {
			if d.Type().IsRegular() {
				all += f.read(strings.TrimPrefix(p, f.Root))
			}
			return nil
		})
		block, _ := pem.Decode([]byte(key))
		if block == nil || !strings.Contains(key, "OPENSSH PRIVATE KEY") {
			t.Fatal("what goes to systemd-creds is no private key")
		}
		// The first line is the same in each key; the seed is raw too.
		lines := strings.Split(strings.TrimSpace(key), "\n")
		raw, err := ssh.ParseRawPrivateKey([]byte(key))
		if err != nil {
			t.Fatal("what goes to systemd-creds is no private key")
		}
		for _, part := range append(lines[2:len(lines)-1], string(raw.(*ed25519.PrivateKey).Seed())) {
			if strings.Contains(all, part) {
				t.Fatalf("%q fails: a part of the private key is in the output, an argument or a file", fail)
			}
		}
	}
}

// TestMakeKeyGoesOn: after a stop or an error at each step, nothing is
// half there, and the next run goes on. A key that is there stays.
func TestMakeKeyGoesOn(t *testing.T) {
	failWrite := func(dir string) func(f *fakeHost) func() {
		return func(f *fakeHost) func() {
			if err := os.Chmod(f.Root+dir, 0o500); err != nil { //nolint:gosec // G302: a folder.
				f.t.Fatal(err)
			}
			mode := os.FileMode(0o755)
			if dir == credDir {
				mode = 0o700
			}
			return func() { _ = os.Chmod(f.Root+dir, mode) }
		}
	}
	program := func(name string) func(f *fakeHost) func() {
		return func(f *fakeHost) func() {
			f.fail[name] = true
			return func() { delete(f.fail, name) }
		}
	}
	for _, tt := range []struct {
		name    string
		breakIt func(f *fakeHost) func()
		made    bool // the key is there after the error
	}{
		{"encrypt", program("systemd-creds encrypt"), false},
		{"the credential does not open", func(f *fakeHost) func() { f.badSeal = true; return func() { f.badSeal = false } }, false},
		{"the write of the public key", func(f *fakeHost) func() {
			// The folder gets read-only only after the credential is there.
			real, repair := f.Run, func() {}
			f.Run = func(name string, args []string, in []byte) ([]byte, error) {
				if args[0] == "decrypt" {
					if _, err := os.Stat(f.Root + credDir + "/ssh-deploy.cred"); err == nil {
						repair = failWrite(etcDir)(f)
					}
				}
				return real(name, args, in)
			}
			return func() { f.Run = real; repair() }
		}, true},
		{"the write of the unit", failWrite("/etc/systemd/system"), true},
		{"the reload", program("systemctl daemon-reload"), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := keyHost(t)
			repair := tt.breakIt(f)
			_, err := f.makeKey("deploy")
			repair()
			if err == nil {
				t.Fatal("no error")
			}
			f.needReload = true
			key := ""
			if _, serr := os.Stat(f.Root + credDir + "/ssh-deploy.cred"); (serr == nil) != tt.made {
				t.Fatalf("the credential is there: %v, want %v", serr == nil, tt.made)
			}
			if tt.made {
				key = f.opened("deploy")
			}
			for _, dir := range []string{etcDir, credDir, filepath.Dir(unitPath)} {
				for _, n := range f.names(dir) {
					if strings.HasPrefix(n, tempPrefix) {
						t.Errorf("%s is left in %s", n, dir)
					}
				}
			}
			if _, err := f.makeKey("deploy"); err != nil {
				t.Fatalf("the next run: %v", err)
			}
			if tt.made && f.opened("deploy") != key {
				t.Error("the next run replaced the key")
			}
			if strings.Count(f.read(unitPath), deployLine) != 1 || f.needReload || f.read(etcDir+"/ssh-deploy.pub") == "" {
				t.Error("the next run did not finish")
			}
		})
	}
	// Stopped by a kill after the credential, with a temporary file.
	f := keyHost(t)
	if _, err := f.makeKey("deploy"); err != nil {
		t.Fatal(err)
	}
	key, pub := f.opened("deploy"), f.read(etcDir+"/ssh-deploy.pub")
	if err := os.Remove(f.Root + etcDir + "/ssh-deploy.pub"); err != nil {
		t.Fatal(err)
	}
	left := []string{etcDir, credDir, filepath.Dir(unitPath)}
	for _, dir := range left {
		f.write(dir+"/"+tempPrefix+"1", "half", 0o600)
	}
	if _, err := f.makeKey("deploy"); err != nil || f.opened("deploy") != key || f.read(etcDir+"/ssh-deploy.pub") != pub {
		t.Errorf("after a stop: %v, or another key", err)
	}
	for _, dir := range left {
		if _, err := os.Stat(f.Root + dir + "/" + tempPrefix + "1"); err == nil {
			t.Error("the temporary file is left in " + dir)
		}
	}
}

// TestMakeKeyRefuses: when something is not as the setup needs it, no key
// is made, and nothing changes.
func TestMakeKeyRefuses(t *testing.T) {
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(other)
	if err != nil {
		t.Fatal(err)
	}
	unitLine := func(line string) func(f *fakeHost) {
		return func(f *fakeHost) {
			f.write(unitPath, strings.Replace(f.read(unitPath), "\n[Service]\n", "\n[Service]\n"+line+"\n", 1), 0o644)
		}
	}
	for _, tt := range []struct {
		name, key, want string
		prepare         func(f *fakeHost)
	}{
		{"a name with a path", "../deploy", "the name of a section", func(*fakeHost) {}},
		{"an empty name", "", "the name of a section", func(*fakeHost) {}},
		{"a name with a line", "a\nb", "the name of a section", func(*fakeHost) {}},
		{"no folder", "deploy", "run sealtap setup broker first", func(f *fakeHost) { _ = os.RemoveAll(f.Root + etcDir) }},
		{"no unit", "deploy", "run sealtap setup broker first", func(f *fakeHost) { _ = os.Remove(f.Root + unitPath) }},
		{"another unit", "deploy", "not the unit of this version", func(f *fakeHost) {
			f.write(unitPath, strings.Replace(f.read(unitPath), "LimitCORE=1", "LimitCORE=0", 1), 0o644)
		}},
		{"another credential with the name", "deploy", "in another way", unitLine("LoadCredentialEncrypted=ssh-deploy:/srv/k.cred")},
		{"a plain file with the name", "deploy", "in another way", unitLine("LoadCredential=ssh-deploy:/srv/k")},
		{"a pattern with the name", "deploy", "in another way", unitLine("ImportCredential=ssh-*")},
		{"the drop-in of the Ansible role", "deploy", "sealtap_ssh_keys", func(f *fakeHost) {
			f.dropIn = "\n[Service]\nLoadCredentialEncrypted=ssh-web:/etc/sealtap/credentials/ssh-web.cred\n"
			f.cred("ssh-web", "x")
		}},
		{"a drop-in, and systemctl fails", "deploy", "a drop-in in", func(f *fakeHost) {
			f.write(unitPath+".d/ssh-keys.conf", "[Service]\nLoadCredentialEncrypted=ssh-web:/srv/k.cred\n", 0o644)
			f.Doctor.UnitText = func() (string, error) { return "", os.ErrPermission }
		}},
		{"a credential of another machine", "deploy", "never replaced", func(f *fakeHost) {
			f.write(credDir+"/ssh-deploy.cred", "of another machine", 0o600)
		}},
		{"a credential that holds no key", "deploy", "holds no SSH key", func(f *fakeHost) { f.cred("ssh-deploy", canary()) }},
		{"a public key alone", "deploy", "its private key", func(f *fakeHost) { f.write(etcDir+"/ssh-deploy.pub", "x", 0o644) }},
		{"a section with another file", "deploy", "with another file", func(f *fakeHost) {
			f.write("/etc/sealtap/broker.toml", "x = 1\n", 0o644)
			f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
				return &config.Broker{Keys: map[string]config.Key{"deploy": {Name: "deploy", File: "/srv/key"}}}, nil
			}
		}},
		{"another section with this file", "deploy", "[key.prod]", func(f *fakeHost) {
			f.write("/etc/sealtap/broker.toml", "x = 1\n", 0o644)
			f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
				return &config.Broker{Keys: map[string]config.Key{"prod": {Name: "prod", File: f.Doctor.CredDir + "/ssh-deploy"}}}, nil
			}
		}},
		{"an older unit has its way out", "deploy", "sealtap setup broker --replace-unit", func(f *fakeHost) {
			f.write(unitPath, strings.Replace(f.read(unitPath), "LimitCORE=1", "LimitCORE=0", 1), 0o644)
		}},
		{"a [Service] line with a space", "deploy", "no line that is only [Service]", func(f *fakeHost) {
			f.write(unitPath, strings.Replace(f.read(unitPath), "\n[Service]\n", "\n[Service] \n", 1), 0o644)
		}},
		{"swap", "deploy", "swap", func(f *fakeHost) {
			f.files["/proc/swaps"] = "Filename Type Size Used Priority\n/dev/sda2 partition 1 0 -2\n"
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := keyHost(t)
			tt.prepare(f)
			before := f.snapshot()
			f.calls = nil
			said, err := f.makeKey(tt.key)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %v, want %q", err, tt.want)
			}
			if f.snapshot() != before || strings.Contains(strings.Join(f.calls, "\n"), "encrypt --name") || said != "" {
				t.Errorf("the setup changed something, or said %q; calls %q", said, f.calls)
			}
			if strings.Contains(err.Error(), "canary") {
				t.Error("the error holds the value of the credential")
			}
		})
	}
	// The public key of another key is never replaced.
	f := keyHost(t)
	if _, err := f.makeKey("deploy"); err != nil {
		t.Fatal(err)
	}
	f.write(etcDir+"/ssh-deploy.pub", string(ssh.MarshalAuthorizedKey(otherSigner.PublicKey())), 0o644)
	before := f.snapshot()
	if _, err := f.makeKey("deploy"); err == nil || !strings.Contains(err.Error(), "is not the public key") || f.snapshot() != before {
		t.Errorf("another public key: %v, or it changed", err)
	}
}

// TestMakeKeyBesideADropIn: a key that the drop-in of the Ansible role
// loads already is said again, and nothing changes. A line that the person
// added to a drop-in is enough for a new key.
func TestMakeKeyBesideADropIn(t *testing.T) {
	f := keyHost(t)
	f.dropIn = "\n[Service]\n" + deployLine + "\n"
	unit := f.read(unitPath)
	first, err := f.makeKey("deploy")
	if err != nil || f.read(unitPath) != unit {
		t.Fatalf("a new key: %v, or the unit changed", err)
	}
	before := f.snapshot()
	if said, err := f.makeKey("deploy"); err != nil || f.snapshot() != before || !strings.HasPrefix(said, "The public key") || !strings.Contains(first, said) {
		t.Errorf("the second run: %v, or it changed something", err)
	}
}

// TestMakeKeyOfTheConfig: when the config has the section, the setup does
// not say it again. A name with a dot is in quotes.
func TestMakeKeyOfTheConfig(t *testing.T) {
	f := keyHost(t)
	said, err := f.makeKey("web.1")
	if err != nil || !strings.Contains(said, "\n[key.\"web.1\"]\n") {
		t.Errorf("%v, said %q", err, said)
	}
	f.write("/etc/sealtap/broker.toml", "x = 1\n", 0o644)
	f.Doctor.ReadConfig = func(p string) (*config.Broker, error) {
		if p != f.Root+"/etc/sealtap/broker.toml" {
			return nil, errors.New("another path")
		}
		return &config.Broker{Keys: map[string]config.Key{"web.1": {Name: "web.1", File: f.Doctor.CredDir + "/ssh-web.1"}}}, nil
	}
	if said, err = f.makeKey("web.1"); err != nil || strings.Contains(said, "file = ") || !strings.Contains(said, "has [key.\"web.1\"]") {
		t.Errorf("%v, said %q", err, said)
	}
	// The key is there, and the config names another file, or does not load.
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{Keys: map[string]config.Key{"web.1": {Name: "web.1", File: "/srv/key"}}}, nil
	}
	if said, err = f.makeKey("web.1"); err != nil || strings.Contains(said, "Add this section") || !strings.Contains(said, "with another file") {
		t.Errorf("%v, said %q", err, said)
	}
	// Another section uses the key.
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{Keys: map[string]config.Key{"prod": {Name: "prod", File: f.Doctor.CredDir + "/ssh-web.1"}}}, nil
	}
	if said, err = f.makeKey("web.1"); err != nil || strings.Contains(said, "Add this section") || !strings.Contains(said, "has [key.prod] for this key") {
		t.Errorf("%v, said %q", err, said)
	}
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) { return nil, errors.New("line 1: made up") }
	if said, err = f.makeKey("web.1"); err != nil || !strings.Contains(said, "does not load now") || !strings.Contains(said, "line 1: made up") {
		t.Errorf("%v, said %q", err, said)
	}
}
