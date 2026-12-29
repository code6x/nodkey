package setup

import (
	"errors"
	"os"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/transport"
)

// doneHost is a host on which every step is done.
func doneHost(t *testing.T) (f *fakeHost, secrets []string, pin string) {
	t.Helper()
	f = newHost(t)
	f.users[userName] = User{UID: 990, Home: stateDir, HasGroup: true}
	f.state, f.sum = "active", "saved"
	p, key := makeKey(t)
	secrets = []string{canary(), canary(), key}
	f.cred(tlsKeyName, key)
	f.cred(telegramTokenName, secrets[0])
	f.cred("bws-token", secrets[1])
	for path, mode := range map[string]os.FileMode{etcDir: 0o755, credDir: 0o700} {
		if err := os.Chmod(f.Root+path, mode); err != nil {
			t.Fatal(err)
		}
	}
	f.write(bwsPath, "binary", 0o755)
	f.write("/etc/sealtap/broker.toml", "listen = \"10.0.0.1:7743\"\n", 0o644)
	creds := f.Doctor.CredDir
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{Sum: f.sum, TLSKey: creds + "/broker-tls-key", Telegram: config.Telegram{TokenFile: creds + "/telegram-token"},
			Stores: map[string]config.Store{"main": {Name: "main", Type: config.StoreBWS, Program: bwsPath, TokenFile: creds + "/bws-token"}}}, nil
	}
	f.Unit = unitWith(f.Unit, []string{credentialLine(tlsKeyName), credentialLine(telegramTokenName), credentialLine("bws-token")})
	f.write(unitPath, f.Unit, 0o644)
	if err := os.MkdirAll(f.Root+journalDir, 0o755); err != nil { //nolint:gosec // G301: like the real folder.
		t.Fatal(err)
	}
	return f, secrets, p
}

// makeKey makes a TLS key and returns its pin and its file.
func makeKey(t *testing.T) (pin, key string) {
	t.Helper()
	data, p, err := transport.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return p.String(), string(data)
}

func TestCheckNewMachine(t *testing.T) {
	f := newHost(t)
	steps := f.Check()
	if Complete(steps) {
		t.Fatal("a new machine is complete")
	}
	for _, name := range []string{"user sealtap", "folder /etc/sealtap", "folder /etc/sealtap/credentials",
		"credential broker-tls-key", "credential telegram-token", "bws", "config", "unit", "service", "journal"} {
		if s := step(t, steps, name); s.State != Missing || s.Fix == "" || s.Docs == "" {
			t.Errorf("%s: %+v, want missing, with a fix", name, s)
		}
	}
	if s := step(t, steps, "sealtap"); s.State != Done {
		t.Errorf("sealtap: %+v", s)
	}
	// A person follows the steps in their order: the port has its rules before
	// the broker starts, and all that the broker needs comes before a restart.
	if n := len(steps); steps[n-3].Name != "firewall" || steps[n-2].Name != "service" || steps[n-1].Name != "journal" {
		t.Errorf("the last steps are %+v", steps[n-3:])
	}
}

func TestCheckDone(t *testing.T) {
	f, secrets, pin := doneHost(t)
	before := f.snapshot()
	steps := f.Check()
	out := text(t, steps)
	if !Complete(steps) {
		t.Fatalf("not complete:\n%s", out)
	}
	if !strings.Contains(out, pin) || !strings.Contains(out, "bws 2.1.0") {
		t.Errorf("no pin or no version of bws in:\n%s", out)
	}
	if s := step(t, steps, "firewall"); s.State != Missing || !s.Optional {
		t.Errorf("firewall: %+v, want missing and optional", s)
	}
	if f.snapshot() != before {
		t.Error("the check changed a file")
	}
	for _, s := range secrets {
		for _, part := range strings.Split(strings.TrimSpace(s), "\n") {
			if strings.Contains(out, part) || strings.Contains(strings.Join(f.calls, "\n"), part) {
				t.Fatal("a secret value is in the output or in the arguments of a program")
			}
		}
	}
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "systemd-creds decrypt ") && !strings.HasPrefix(c, "nft list ") && !strings.HasPrefix(c, "systemctl show ") && !strings.HasPrefix(c, "systemd-analyze cat-config ") {
			t.Errorf("the check ran %q", c)
		}
	}
}

func TestCheckDifferent(t *testing.T) {
	for _, tt := range []struct {
		name, step, want string
		change           func(f *fakeHost)
	}{
		{"binary others can write", "sealtap", "mode 0775", func(f *fakeHost) { f.write(binaryPath, "x", 0o775) }},
		{"binary of another owner", "sealtap", "not owned by root", func(f *fakeHost) { f.RootUID++ }},
		{"user is root", "user sealtap", "of root", func(f *fakeHost) { f.users[userName] = User{Home: stateDir} }},
		{"user with another home", "user sealtap", "home directory", func(f *fakeHost) { f.users[userName] = User{UID: 5, Home: "/"} }},
		{"user without a group", "user sealtap", "no group", func(f *fakeHost) { f.users[userName] = User{UID: 5, Home: stateDir} }},
		{"unit that loads what is not there", "unit", "op-token", func(f *fakeHost) {
			f.write(unitPath, f.Unit+"\n[Service]\n"+credentialLine("op-token")+"\n", 0o644)
		}},
		{"open credentials folder", "folder /etc/sealtap/credentials", "mode 0755", func(f *fakeHost) { _ = os.Chmod(f.Root+credDir, 0o755) }}, //nolint:gosec // G302: the bad mode is the test.
		{"credential of another name", "credential telegram-token", "does not open", func(f *fakeHost) { f.write(credDir+"/telegram-token.cred", fakeCred+"other\nx", 0o600) }},
		{"empty credential", "credential telegram-token", "is empty", func(f *fakeHost) { f.cred(telegramTokenName, "") }},
		{"TLS key that is no key", "credential broker-tls-key", "holds no key", func(f *fakeHost) { f.cred(tlsKeyName, "x") }},
		{"a credential no config uses", "credential old", "does not open", func(f *fakeHost) { f.write(credDir+"/old.cred", "x", 0o600) }},
		{"bws others can write", "bws", "mode 0777", func(f *fakeHost) { f.write(bwsPath, "x", 0o777) }},
		{"the way to bws others can change", "bws", "a bad folder", func(f *fakeHost) {
			f.RootProgram = func(string) (string, error) { return "", errors.New("a bad folder") }
			f.BWSVersion = func(string) (string, error) { panic("bws was started") }
		}},
		{"another program as bws", "bws", "--version", func(f *fakeHost) {
			f.BWSVersion = func(string) (string, error) { return "hello", nil }
		}},
		{"config with placeholders", "config", "in line 1, 3", func(f *fakeHost) {
			f.write("/etc/sealtap/broker.toml", "listen = \"192.0.2.10:7743\"\nid = 5123456789 # 123456789\nuser_id = 123456789\n", 0o644)
		}},
		{"config that does not load", "config", "bad key", func(f *fakeHost) {
			f.Doctor.ReadConfig = func(string) (*config.Broker, error) { return nil, errors.New("bad key") }
		}},
		{"unit with a changed setting", "unit", "[Service] LimitCORE", func(f *fakeHost) {
			f.write(unitPath, strings.Replace(f.Unit, "LimitCORE=1", "LimitCORE=0", 1), 0o644)
		}},
		{"unit in another order", "unit", "another order", func(f *fakeHost) {
			f.write(unitPath, strings.Replace(f.Unit, "User=sealtap\nGroup=sealtap", "Group=sealtap\nUser=sealtap", 1), 0o644)
		}},
		{"credential that the unit misses", "unit credentials", "bws-token", func(f *fakeHost) {
			f.write(unitPath, strings.Replace(f.Unit, "LoadCredentialEncrypted=bws-token:", "#", 1), 0o644)
		}},
		{"unit others can write", "unit", "mode 0666", func(f *fakeHost) { f.write(unitPath, f.Unit, 0o666) }},
		{"config with the example vault", "config", "in line 1", func(f *fakeHost) {
			f.write("/etc/sealtap/broker.toml", "vault = \"abcdefghijklmnopqrstuvwxyz\"\n", 0o644)
		}},
		{"journal in memory", "journal", "volatile", func(f *fakeHost) { f.journald = "#Storage=auto\nStorage=persistent\nStorage = volatile\n" }},
		{"journald config that cannot be read", "journal", "cannot read", func(f *fakeHost) { f.fail["systemd-analyze cat-config"] = true }},
		{"masked unit", "unit", "masked", func(f *fakeHost) {
			_ = os.Remove(f.Root + unitPath)
			_ = os.Symlink("/dev/null", f.Root+unitPath)
		}},
		{"the way to the unit others can change", "unit", "a bad folder", func(f *fakeHost) {
			f.RootProgram = func(string) (string, error) { return "", errors.New("a bad folder") }
		}},
		{"the way to sealtap others can change", "sealtap", "a bad folder", func(f *fakeHost) {
			f.RootProgram = func(string) (string, error) { return "", errors.New("a bad folder") }
		}},
		{"a second bws others can write", "bws", "/opt/bws has mode 0777", func(f *fakeHost) {
			f.write("/opt/bws", "x", 0o777)
			cfg, _ := f.Doctor.ReadConfig("")
			cfg.Stores["b"] = config.Store{Name: "b", Type: config.StoreBWS, Program: "/opt/bws", TokenFile: f.Doctor.CredDir + "/bws-token"}
			f.Doctor.ReadConfig = func(string) (*config.Broker, error) { return cfg, nil }
		}},
		{"swap", "swap", "not encrypted", func(f *fakeHost) { f.files["/proc/swaps"] = "Filename\n/dev/sda2 partition\n" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, _, _ := doneHost(t)
			tt.change(f)
			steps := f.Check()
			if s := step(t, steps, tt.step); s.State != Different || !strings.Contains(s.Detail, tt.want) || s.Fix == "" || s.Docs == "" {
				t.Errorf("%+v, want different with %q and a fix", s, tt.want)
			}
			if Complete(steps) {
				t.Error("the setup is complete")
			}
		})
	}
}

// TestCheckLocalSettings: the settings that the comments of the unit tell
// the owner to change are no difference.
func TestCheckLocalSettings(t *testing.T) {
	f, _, _ := doneHost(t)
	f.write(unitPath, strings.NewReplacer("MemoryMax=1G", "MemoryMax=2G", "#Environment=", "Environment=").Replace(f.Unit), 0o644)
	if s := step(t, f.Check(), "unit"); s.State != Done {
		t.Errorf("%+v", s)
	}
}

// TestCheckCredstore: a line with no path takes the credential from the
// directories of systemd.
func TestCheckCredstore(t *testing.T) {
	f, _, _ := doneHost(t)
	f.write(unitPath, strings.Replace(f.Unit, "telegram-token:/etc/sealtap/credentials/telegram-token.cred", "telegram-token", 1), 0o644)
	if err := os.Mkdir(f.Root+"/etc/credstore.encrypted", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.Root+credDir+"/telegram-token.cred", f.Root+"/etc/credstore.encrypted/telegram-token"); err != nil {
		t.Fatal(err)
	}
	if steps := f.Check(); !Complete(steps) {
		t.Errorf("not complete:\n%s", text(t, steps))
	}
}

// TestCheckHidesUnitValues: a unit can hold a proxy with a password, also
// on a continued line. No part of a value is shown.
func TestCheckHidesUnitValues(t *testing.T) {
	c := canary()
	for _, add := range []string{
		"Environment=HTTPS_PROXY=http://u:" + c + "@proxy.example.com",
		"ExecStartPre=/bin/true \\\n# a comment\n" + c + "=x",
		c + "=x",
		c,
		"[" + c + "]\nA=b",
	} {
		f, _, _ := doneHost(t)
		f.write(unitPath, f.Unit+"\n[Service]\nNice=1\n"+add+"\n", 0o644)
		out := text(t, f.Check())
		if strings.Contains(out, c) {
			t.Fatalf("the check shows a part of the unit for %q", strings.ReplaceAll(add, c, "CANARY"))
		}
		if !strings.Contains(out, "[Service] Nice") {
			t.Errorf("the check does not name the setting:\n%s", out)
		}
	}
}

func TestWriteHidesControl(t *testing.T) {
	out := text(t, []Step{{Name: "a\x1b[2J", State: Different, Detail: "b\nc", Fix: "d\re", Docs: "docs"}})
	if strings.ContainsAny(out, "\x1b\r") || strings.Count(out, "\n") != 3 {
		t.Errorf("%q", out)
	}
}
