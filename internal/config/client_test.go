package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newClientHome makes a home directory with a private TLS key at
// ~/.config/sealtap/client.key, and returns the home and the key's path.
func newClientHome(t *testing.T) (home, key string) {
	t.Helper()
	home = privateTempDir(t)
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".config", "sealtap")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return home, writeFile(t, dir, "client.key", "made-up key\n", 0o600)
}

func TestLoadClient(t *testing.T) {
	home, _ := newClientHome(t)
	pin := testPin("broker")
	dir := privateTempDir(t)
	path := writeFile(t, dir, "client.toml", `# A client config for tests.
broker = "192.0.2.10:7743"
broker_pin = "`+pin.String()+`"
tls_key = "~/.config/sealtap/client.key"
`, 0o600)
	c, err := LoadClient(path)
	if err != nil {
		t.Fatalf("LoadClient: %v", err)
	}
	want := ClientConfig{Broker: "192.0.2.10:7743", BrokerPin: pin, TLSKey: home + "/.config/sealtap/client.key"}
	if *c != want {
		t.Errorf("LoadClient = %+v, want %+v", *c, want)
	}
}

func TestLoadClientErrors(t *testing.T) {
	pin := testPin("broker").String()
	valid := map[string]string{
		"broker":     `broker = "192.0.2.10:7743"`,
		"broker_pin": `broker_pin = "` + pin + `"`,
		"tls_key":    `tls_key = "~/.config/sealtap/client.key"`,
	}
	tests := []struct {
		name    string
		change  map[string]string // replaces the line of a key; "" removes it
		extra   string            // added at the end
		unset   string            // an environment variable to unset
		keyMode os.FileMode       // the mode of the TLS key file, when not 0
		noKey   bool              // remove the TLS key file
		setup   func(t *testing.T, key string)
		want    string
		notWant string
	}{
		{name: "broker missing", change: map[string]string{"broker": ""}, want: "broker: is missing"},
		{name: "broker_pin missing", change: map[string]string{"broker_pin": ""}, want: "broker_pin: is missing"},
		{name: "broker_pin not valid", change: map[string]string{"broker_pin": `broker_pin = "sha256:SECRETxyz"`},
			want: `broker_pin: must be "sha256:" and 43 base64 characters`, notWant: "SECRET"},
		{name: "tls_key missing", change: map[string]string{"tls_key": ""}, want: "tls_key: is missing"},
		{name: "tls_key relative", change: map[string]string{"tls_key": `tls_key = "client.key"`},
			want: "tls_key: must be an absolute path"},
		{name: "tls_key with another user's home", change: map[string]string{"tls_key": `tls_key = "~dev/client.key"`},
			want: `tls_key: only "~/" is expanded at the start of a path`},
		{name: "tls_key with $HOME", change: map[string]string{"tls_key": `tls_key = "$HOME/client.key"`},
			want: `tls_key: only "${CREDENTIALS_DIRECTORY}/" at the start of a path is expanded`},
		{name: "tls_key with ~/ and no home", change: map[string]string{"tls_key": `tls_key = "~/client.key"`}, unset: "HOME",
			want: "tls_key: starts with ~/, but the home directory is not known"},
		{name: "unknown key", extra: `brokr = "192.0.2.11:7743"`, want: `unknown key "brokr"`},
		{name: "key in upper case", extra: `Broker = "192.0.2.11:7743"`, want: "1 unknown key;", notWant: "Broker"},
		{name: "table instead of a value", change: map[string]string{"tls_key": ""}, extra: "[tls_key]\npath = \"/x\"",
			want: "incompatible types"},
		{name: "key defined twice", extra: `broker = "192.0.2.11:7743"`, want: "line 4, column", notWant: "broker"},
		{name: "tls_key readable by others", keyMode: 0o644, want: "tls_key: ", notWant: "made-up"},
		{name: "tls_key readable by group", keyMode: 0o640, want: "client.key: its group has access (mode 0640)"},
		{name: "tls_key file missing", noKey: true, want: "tls_key: lstat "},
		{name: "tls_key is a symbolic link", setup: func(t *testing.T, key string) {
			if err := os.Rename(key, key+".real"); err != nil {
				t.Fatal(err)
			}
			symlink(t, key+".real", key)
		}, want: "client.key: is a symbolic link", notWant: "made-up"},
		{name: "tls_key in a directory writable by group", setup: func(t *testing.T, key string) {
			chmod(t, filepath.Dir(key), 0o770)
		}, want: "/.config/sealtap: group or others can write to this directory (mode 0770)", notWant: "made-up"},
		{name: "tls_key below a directory writable by others", setup: func(t *testing.T, key string) {
			chmod(t, filepath.Dir(filepath.Dir(key)), 0o707)
		}, want: "/.config: group or others can write to this directory (mode 0707)"},
		{name: "syntax error", extra: "token = SECRET", want: "line 4, column 9: not valid TOML", notWant: "SECRET"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, keyFile := newClientHome(t)
			if tt.keyMode != 0 {
				if err := os.Chmod(keyFile, tt.keyMode); err != nil {
					t.Fatal(err)
				}
			}
			if tt.noKey {
				if err := os.Remove(keyFile); err != nil {
					t.Fatal(err)
				}
			}
			if tt.setup != nil {
				tt.setup(t, keyFile)
			}
			if tt.unset != "" {
				t.Setenv(tt.unset, "")
				if err := os.Unsetenv(tt.unset); err != nil {
					t.Fatal(err)
				}
			}
			var lines []string
			for _, key := range []string{"broker", "broker_pin", "tls_key"} {
				line := valid[key]
				if l, ok := tt.change[key]; ok {
					line = l
				}
				if line != "" {
					lines = append(lines, line)
				}
			}
			if tt.extra != "" {
				lines = append(lines, tt.extra)
			}
			path := writeFile(t, privateTempDir(t), "client.toml", strings.Join(lines, "\n")+"\n", 0o600)
			c, err := LoadClient(path)
			if c != nil {
				t.Errorf("LoadClient returned a config with the error")
			}
			checkError(t, err, "config "+path+": ", "")
			checkError(t, err, tt.want, tt.notWant)
		})
	}
}

func TestLoadClientMissingFile(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "client.toml")
	_, err := LoadClient(path)
	checkError(t, err, "config: lstat "+path+": no such file or directory; make the client config as in docs/setup.md, section 11 \"A client on the agent machine\"", "")
}

// TestLoadClientBrokenLink: when the path goes through a link that leads
// nowhere, the error names the path that was asked for, and not only the
// place where the link leads. A folder that is not there is no link.
func TestLoadClientBrokenLink(t *testing.T) {
	dir := privateTempDir(t)
	link := filepath.Join(dir, "sealtap")
	if err := os.Symlink("missing", link); err != nil {
		t.Fatal(err)
	}
	broken := ": a link in this path leads to " + dir + "/missing, which is not there; correct the link " +
		"(docs/setup.md, section 11 \"A client on the agent machine\")"
	missing := "config: lstat " + dir + "/no: no such file or directory; make the client config as in docs/setup.md, " +
		"section 11 \"A client on the agent machine\""
	for _, c := range []struct {
		path, want string
		notExist   bool
	}{
		{filepath.Join(link, "client.toml"), "config " + link + "/client.toml" + broken, false},
		{link, "config " + link + broken, false},
		{filepath.Join(dir, "no", "client.toml"), missing, true},
		{dir + "/./no//client.toml", missing, true},
	} {
		if _, err := LoadClient(c.path); err == nil || err.Error() != c.want || errors.Is(err, fs.ErrNotExist) != c.notExist {
			t.Errorf("%s: %v\nwant %s", c.path, err, c.want)
		}
	}
}

// TestLoadClientHealthyLink: a link that leads to something is never the
// fault when there is no config yet: the text says to make the config. Only
// a link whose target is not there is one to correct, also behind a healthy
// link. On macOS each temporary directory is behind a healthy link, /var.
func TestLoadClientHealthyLink(t *testing.T) {
	const docs = `docs/setup.md, section 11 "A client on the agent machine"`
	for _, c := range []struct {
		name string
		dirs []string          // in the real home directory
		link map[string]string // path in the real home directory: target
		dead string            // where a dead link leads, in the real home directory; "" when no link is dead
		miss string            // the first part that is not there, for no dead link
	}{
		{"no .config", nil, nil, "", ".config"},
		{"no sealtap folder", []string{".config"}, nil, "", ".config/sealtap"},
		{"no file", []string{".config/sealtap"}, nil, "", ".config/sealtap/client.toml"},
		{"a healthy link as .config", []string{"dotfiles"}, map[string]string{".config": "dotfiles"}, "", "dotfiles/sealtap"},
		{"a healthy link as sealtap", []string{".config", "dotfiles"}, map[string]string{".config/sealtap": "../dotfiles"}, "",
			"dotfiles/client.toml"},
		{"a dead link as .config", nil, map[string]string{".config": "gone"}, "gone", ""},
		{"a dead link as sealtap", []string{".config"}, map[string]string{".config/sealtap": "gone"}, ".config/gone", ""},
		{"a dead link as client.toml", []string{".config/sealtap"}, map[string]string{".config/sealtap/client.toml": "gone.toml"},
			".config/sealtap/gone.toml", ""},
		{"a link to a dead link", []string{".config"}, map[string]string{".config/sealtap": "next", ".config/next": "gone"},
			".config/gone", ""},
		{"a healthy link, then a dead one", []string{"dotfiles"}, map[string]string{".config": "dotfiles", "dotfiles/sealtap": "gone"},
			"dotfiles/gone", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			top := privateTempDir(t)
			home, link := filepath.Join(top, "home"), filepath.Join(top, "link")
			if err := errors.Join(os.Mkdir(home, 0o700), os.Symlink("home", link)); err != nil {
				t.Fatal(err)
			}
			for _, dir := range c.dirs {
				if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for name, target := range c.link {
				if err := os.Symlink(target, filepath.Join(home, name)); err != nil {
					t.Fatal(err)
				}
			}
			for _, base := range []string{home, link} {
				path := filepath.Join(base, ".config", "sealtap", "client.toml")
				want := "config: lstat " + filepath.Join(home, c.miss) + ": no such file or directory; make the client config as in " + docs
				if c.dead != "" {
					want = "config " + path + ": a link in this path leads to " + filepath.Join(home, c.dead) +
						", which is not there; correct the link (" + docs + ")"
				}
				_, err := LoadClient(path)
				if err == nil || err.Error() != want || errors.Is(err, fs.ErrNotExist) != (c.dead == "") {
					t.Errorf("%s: %v\nwant %s", path, err, want)
				}
			}
		})
	}
}

// TestLoadClientChecksTheFile: the client config is read as the broker
// reads its config (ReadConfigFile). broker_pin is the client's only trust
// in the broker, so a file or a directory on the way that others can
// write to is refused. Anyone may read the file, and it may be a symbolic
// link.
func TestLoadClientChecksTheFile(t *testing.T) {
	config := "broker = \"192.0.2.10:7743\"\nbroker_pin = \"" + testPin("broker").String() +
		"\"\ntls_key = \"~/.config/sealtap/client.key\"\n"
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string) string // returns the path to load
		want  string                                // "" when the config loads
	}{
		{"private", func(t *testing.T, dir string) string {
			return writeFile(t, dir, "client.toml", config, 0o600)
		}, ""},
		{"readable by others", func(t *testing.T, dir string) string {
			return writeFile(t, dir, "client.toml", config, 0o644)
		}, ""},
		{"a symbolic link", func(t *testing.T, dir string) string {
			target := writeFile(t, dir, "real.toml", config, 0o600)
			return symlink(t, target, filepath.Join(dir, "client.toml"))
		}, ""},
		{"writable by the group", func(t *testing.T, dir string) string {
			return writeFile(t, dir, "client.toml", config, 0o620)
		}, "client.toml: group or others can write to it (mode 0620)"},
		{"writable by others", func(t *testing.T, dir string) string {
			return writeFile(t, dir, "client.toml", config, 0o602)
		}, "client.toml: group or others can write to it (mode 0602)"},
		{"in a directory that others can write to", func(t *testing.T, dir string) string {
			open := mkdir(t, dir, "open", 0o777)
			return writeFile(t, open, "client.toml", config, 0o600)
		}, "/open: group or others can write to this directory (mode 0777)"},
		{"a link in a directory that others can write to", func(t *testing.T, dir string) string {
			target := writeFile(t, dir, "real.toml", config, 0o600)
			open := mkdir(t, dir, "open", 0o777)
			return symlink(t, target, filepath.Join(open, "client.toml"))
		}, "/open: group or others can write to this directory (mode 0777)"},
		{"a directory", func(t *testing.T, dir string) string {
			return mkdir(t, dir, "client.toml", 0o700)
		}, "client.toml: is not a regular file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newClientHome(t)
			path := tt.setup(t, privateTempDir(t))
			c, err := LoadClient(path)
			if tt.want == "" {
				if err != nil || c == nil || c.BrokerPin != testPin("broker") {
					t.Errorf("LoadClient = %+v, %v; want the config", c, err)
				}
				return
			}
			if c != nil {
				t.Errorf("LoadClient returned a config with the error")
			}
			checkError(t, err, tt.want, "")
		})
	}
}
