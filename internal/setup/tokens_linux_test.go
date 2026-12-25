package setup

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/doctor"
)

// bwsHost is a new machine with bws, a person at the terminal and an
// organization with two secrets.
func bwsHost(t *testing.T) (f *fakeHost, token, value string) {
	t.Helper()
	f = newHost(t)
	f.Interactive = true
	f.write(bwsPath, "binary", 0o755)
	f.write("/var/lib/x", "", 0o600)
	token, value = canary(), canary()
	f.bwsToken = token
	f.bwsSecrets = `[{"id":"11111111-2222-3333-4444-555555555555","key":"github-token","value":"` + value + `","note":"` + value + `"},
		{"id":"21111111-2222-3333-4444-555555555555","key":"bad\u001b[2J\nname","value":"` + value + `"}]`
	return f, token, value
}

// everything returns all that a person, a process list or a disk could
// show of the setup.
func (f *fakeHost) everything(said string) string {
	all := said + strings.Join(f.calls, "\n") + strings.Join(f.questions, "\n") + text(f.t, f.Check())
	_ = filepath.WalkDir(f.Root, func(p string, d os.DirEntry, _ error) error {
		if d != nil && d.Type().IsRegular() {
			all += f.read(strings.TrimPrefix(p, f.Root))
		}
		return nil
	})
	return all
}

func TestMakeBWS(t *testing.T) {
	f, token, value := bwsHost(t)
	wrong := canary()
	f.answers = []string{"y", "eu"}
	f.tokens = []string{wrong, "has a space", " " + token + " ", ""} // the last one skips Telegram
	said, err := f.make(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"does not work", "not a token", "can read 2 secrets", "11111111-2222-3333-4444-555555555555  github-token"} {
		if !strings.Contains(said, want) {
			t.Errorf("no %q in:\n%s", want, said)
		}
	}
	if strings.Contains(said, "\x1b") {
		t.Error("a name of a secret moved the cursor")
	}
	all := f.everything(said)
	for _, c := range []string{token, value, wrong} {
		if strings.Contains(all, c) {
			t.Fatal("a token or a value is in the output, an argument or a file")
		}
	}
	if s := step(t, f.Check(), "credential bws-token"); s.State != Done {
		t.Errorf("%+v", s)
	}
	if _, creds := doctor.ParseUnit(f.read(unitPath)); creds["bws-token"] == "" {
		t.Error("the unit does not load the token")
	}
	if !slices.Contains(f.calls, "as "+stateDir+": bws config server-base https://vault.bitwarden.eu") {
		t.Errorf("the server was not set as the user of the broker: %q", f.calls)
	}
	if fi, err := os.Stat(f.Root + stateDir + "/stores/main"); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the home of the store: %v, %v", fi, err)
	}
	// The second run asks nothing and changes nothing.
	before := f.snapshot()
	f.tokens = []string{""}
	if said, err := f.make(Options{}); err != nil || strings.Contains(said, "bws") || f.snapshot() != before {
		t.Errorf("the second run: %q, %v", said, err)
	}
}

// TestMakeBWSStores: no token is stored, and the setup stops or goes on as
// it should.
func TestMakeBWSStoresNothing(t *testing.T) {
	for _, tt := range []struct {
		name    string
		wantErr string
		change  func(f *fakeHost)
	}{
		{"no bws wanted", "", func(f *fakeHost) { f.answers, f.tokens = []string{"n"}, []string{""} }},
		{"no terminal", "", func(f *fakeHost) { f.Interactive = false }},
		{"skipped", "", func(f *fakeHost) { f.tokens = []string{"", ""} }},
		{"three wrong tokens", "no token worked", func(f *fakeHost) { f.tokens = []string{"a", "b", "c", f.bwsToken} }},
		{"stopped", "no more input", func(f *fakeHost) { f.tokens = nil }},
		{"an answer that is no list", "no token worked", func(f *fakeHost) {
			f.bwsSecrets = `{"error":"` + canary() + `"}`
			f.tokens = []string{f.bwsToken, f.bwsToken, f.bwsToken}
		}},
		{"a server that is none", "no address of a server", func(f *fakeHost) {
			f.answers = []string{"y", "http://x.example.com", "https://u:p@x.example.com", "--help"}
		}},
		{"swap on a disk", "swap", func(f *fakeHost) {
			// The key is there already, so only the token needs the check.
			f.Interactive = false
			if _, err := f.make(Options{}); err != nil {
				f.t.Fatal(err)
			}
			f.Interactive = true
			f.files["/proc/swaps"] = "Filename\n/dev/sda2 partition\n"
		}},
		{"a home of the store that others can read", "mode 0700", func(f *fakeHost) {
			f.write(stateDir+"/stores/main/x", "", 0o600)
		}},
		{"a config with another store", "", func(f *fakeHost) {
			f.write("/etc/nodkey/broker.toml", "x = 1\n", 0o644)
			f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
				return &config.Broker{TLSKey: f.Doctor.CredDir + "/broker-tls-key"}, nil
			}
			f.answers = nil
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, token, _ := bwsHost(t)
			f.answers = []string{"y", ""}
			f.tokens = []string{token}
			tt.change(f)
			said, err := f.make(Options{})
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("%v, want %q", err, tt.wantErr)
			}
			if slices.Contains(f.names(credDir), "bws-token.cred") {
				t.Error("a token was stored")
			}
			if strings.Contains(f.everything(said), "made-up-canary") {
				t.Error("a token is in the output, an argument or a file")
			}
		})
	}
}

// TestMakeBWSOfTheConfig: the setup asks for the token of each store of the
// config that has none.
func TestMakeBWSOfTheConfig(t *testing.T) {
	f, token, _ := bwsHost(t)
	f.write("/etc/nodkey/broker.toml", "x = 1\n", 0o644)
	creds := f.Doctor.CredDir
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{TLSKey: creds + "/broker-tls-key", Stores: map[string]config.Store{
			"backup": {Name: "backup", Type: config.StoreBWS, Program: bwsPath, TokenFile: creds + "/bws-token-backup"},
			"second": {Name: "second", Type: config.StoreBWS, Program: bwsPath, TokenFile: creds + "/bws-token-backup"},
			"other":  {Name: "other", Type: config.StoreBWS, Program: "/opt/bws", TokenFile: creds + "/bws-token-other"},
			"plain":  {Name: "plain", Type: config.StoreBWS, Program: bwsPath, TokenFile: "/etc/nodkey/token"}, //nolint:gosec // G101: a path.
		}}, nil
	}
	// The config names the TLS key, which is not there yet.
	f.write("/opt/bws", "binary", 0o755)
	f.answers, f.tokens = []string{"", "us", ""}, []string{token, token}
	// The unit has the line already, but the file is gone.
	f.write(unitPath, unitWith(f.Unit, []string{credentialLine("bws-token-backup")}), 0o644)
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	if got := f.names(credDir); !slices.Equal(got, []string{"broker-tls-key.cred", "bws-token-backup.cred", "bws-token-other.cred"}) {
		t.Errorf("the credentials are %q", got)
	}
	if len(f.questions) != 3 {
		t.Errorf("the questions are %q", f.questions)
	}
}

// TestInstallBWS: only the pinned file is installed.
func TestInstallBWS(t *testing.T) {
	f, _, _ := bwsHost(t)
	if err := os.Remove(f.Root + bwsPath); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("bws")
	_, _ = w.Write([]byte("another program"))
	_ = z.Close()
	f.download = b.Bytes()
	f.answers = []string{"y", "y"}
	if _, err := f.make(Options{}); err == nil || !strings.Contains(err.Error(), "another SHA-256") {
		t.Errorf("%v", err)
	}
	if _, err := os.Lstat(f.Root + bwsPath); err == nil {
		t.Error("a file with another SHA-256 was installed")
	}
	if got, err := unzipBWS(b.Bytes()); err != nil || string(got) != "another program" {
		t.Errorf("%q, %v", got, err)
	}
	for _, bad := range [][]byte{nil, []byte("no zip"), b.Bytes()[:20]} {
		if _, err := unzipBWS(bad); err == nil {
			t.Error("a bad zip file passed")
		}
	}
	// Without a yes, nothing is downloaded.
	f.answers, f.tokens = []string{"y", ""}, []string{""}
	f.Download = func(string) ([]byte, error) { t.Error("a download without a yes"); return nil, nil }
	if _, err := f.make(Options{}); err != nil {
		t.Error(err)
	}
}

// TestRefusedBWS: a no to the install skips only the stores that need it.
func TestRefusedBWS(t *testing.T) {
	f, token, _ := bwsHost(t)
	if err := os.Remove(f.Root + bwsPath); err != nil {
		t.Fatal(err)
	}
	f.write("/opt/bws", "binary", 0o755)
	f.write("/etc/nodkey/broker.toml", "x = 1\n", 0o644)
	creds := f.Doctor.CredDir
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{TLSKey: creds + "/broker-tls-key", Stores: map[string]config.Store{
			"a": {Name: "a", Type: config.StoreBWS, Program: bwsPath, TokenFile: creds + "/bws-a"},
			"b": {Name: "b", Type: config.StoreBWS, Program: bwsPath, TokenFile: creds + "/bws-b"},
			"c": {Name: "c", Type: config.StoreBWS, Program: "/opt/bws", TokenFile: creds + "/bws-c"},
		}}, nil
	}
	f.answers, f.tokens = []string{"n", ""}, []string{token}
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	if got := f.names(credDir); !slices.Equal(got, []string{"broker-tls-key.cred", "bws-c.cred"}) {
		t.Errorf("the credentials are %q", got)
	}
}
