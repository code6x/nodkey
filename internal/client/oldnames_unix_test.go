//go:build linux || darwin

package client

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/audit"
)

// homeWith makes a home directory with files: a path in it that ends with
// "/" is a directory, and any other one a file with mode 0600.
func homeWith(t *testing.T, home string, files ...string) string {
	t.Helper()
	for _, f := range files {
		path := filepath.Join(home, f)
		if strings.HasSuffix(f, "/") {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("# "+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// TestConfigPathOfBothFolders: ~/.config/sealtap wins over the old folder
// ~/.config/nodkey each time both have the same kind of file. A client
// with its files in the old folder stays there: sealtap pair writes to the
// same path, so one client is never in two folders. XDG_CONFIG_HOME is not
// read, as before.
func TestConfigPathOfBothFolders(t *testing.T) { // not parallel: it sets HOME
	const vNew, vOld = ".config/sealtap/", ".config/nodkey/"
	for _, c := range []struct {
		name  string
		files []string
		want  string
	}{
		{"nothing", nil, vNew},
		{"only .config", []string{".config/"}, vNew},
		{"the new config", []string{vNew + "client.toml"}, vNew},
		{"the old config", []string{vOld + "client.toml"}, vOld},
		{"both configs", []string{vNew + "client.toml", vOld + "client.toml"}, vNew},
		// sealtap keygen --out made the key; the config comes next.
		{"the old key", []string{vOld + "client.key"}, vOld},
		{"the new key", []string{vNew + "client.key"}, vNew},
		{"both keys", []string{vNew + "client.key", vOld + "client.key"}, vNew},
		{"the new key and the old config", []string{vNew + "client.key", vOld + "client.toml"}, vOld},
		{"the new config and the old key", []string{vNew + "client.toml", vOld + "client.key"}, vNew},
		{"an empty new folder and the old config", []string{vNew, vOld + "client.toml"}, vOld},
		{"an empty new folder and the old key", []string{vNew, vOld + "client.key"}, vOld},
		{"only the old folder", []string{vOld}, vOld},
		{"two empty folders", []string{vNew, vOld}, vNew},
		{"the old folder has other files", []string{vOld + "known_hosts"}, vOld},
		// What cannot be looked at counts as there: the other folder never
		// takes its place.
		{"the new folder is a file", []string{".config/sealtap", vOld + "client.toml"}, vNew},
		{"the new config is a directory", []string{vNew + "client.toml/", vOld + "client.toml"}, vNew},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := homeWith(t, t.TempDir(), c.files...)
			t.Setenv("HOME", home)
			for _, xdg := range []string{"", filepath.Join(home, "elsewhere")} {
				t.Setenv("XDG_CONFIG_HOME", xdg)
				got, err := ConfigPath()
				if want := filepath.Join(home, c.want, "client.toml"); err != nil || got != want {
					t.Errorf("XDG_CONFIG_HOME=%q: %q, %v; want %q", xdg, got, err, want)
				}
			}
		})
	}
	t.Run("a dangling link as the new config", func(t *testing.T) {
		home := homeWith(t, t.TempDir(), vNew, vOld+"client.toml")
		t.Setenv("HOME", home)
		link := filepath.Join(home, vNew, "client.toml")
		if err := os.Symlink("missing.toml", link); err != nil {
			t.Fatal(err)
		}
		if got, err := ConfigPath(); err != nil || got != link {
			t.Errorf("%q, %v; want %q", got, err, link)
		}
	})
	// A new folder that is a link which leads nowhere is there, but broken,
	// such as a link into a disk that is not mounted. The old folder must
	// not take its place without a word.
	for name, target := range map[string]string{"a link to a missing folder": "missing", "a link to itself": "sealtap"} {
		t.Run(name+" as the new folder", func(t *testing.T) {
			home := homeWith(t, t.TempDir(), vOld+"client.toml", vOld+"client.key")
			t.Setenv("HOME", home)
			if err := os.Symlink(target, filepath.Join(home, ".config", "sealtap")); err != nil {
				t.Fatal(err)
			}
			if got, err := ConfigPath(); err != nil || got != filepath.Join(home, vNew, "client.toml") {
				t.Errorf("%q, %v; want the new path, so that the command fails and names it", got, err)
			}
			if got := UnusedConfig(); got != filepath.Join(home, vOld, "client.toml") {
				t.Errorf("UnusedConfig = %q, want the old config", got)
			}
		})
	}
	t.Run("a link to a real folder as the new folder", func(t *testing.T) {
		home := homeWith(t, t.TempDir(), "dotfiles/", vOld+"client.toml")
		t.Setenv("HOME", home)
		if err := os.Symlink("../dotfiles", filepath.Join(home, ".config", "sealtap")); err != nil {
			t.Fatal(err)
		}
		// It is empty, as any empty new folder.
		if got, err := ConfigPath(); err != nil || got != filepath.Join(home, vOld, "client.toml") {
			t.Errorf("%q, %v; want the old path", got, err)
		}
		homeWith(t, home, "dotfiles/client.toml")
		if got, err := ConfigPath(); err != nil || got != filepath.Join(home, vNew, "client.toml") {
			t.Errorf("%q, %v; want the new path", got, err)
		}
	})
	t.Run("a new folder that cannot be read", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can read every folder")
		}
		home := homeWith(t, t.TempDir(), vNew+"client.toml", vOld+"client.toml")
		t.Setenv("HOME", home)
		dir := filepath.Join(home, vNew)
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // G302: a directory needs the execute bit.
		if got, err := ConfigPath(); err != nil || got != filepath.Join(dir, "client.toml") {
			t.Errorf("%q, %v; want the new path, so that the command fails and says why", got, err)
		}
	})
}

// TestUnusedConfig: UnusedConfig names the old config only when the new
// folder has one too, and they are two files.
func TestUnusedConfig(t *testing.T) { // not parallel: it sets HOME
	const vNew, vOld = ".config/sealtap/client.toml", ".config/nodkey/client.toml"
	for _, c := range []struct {
		name  string
		files []string
		want  string
	}{
		{"nothing", nil, ""},
		{"the new one", []string{vNew}, ""},
		{"the old one", []string{vOld}, ""},
		{"both", []string{vNew, vOld}, vOld},
	} {
		home := homeWith(t, t.TempDir(), c.files...)
		t.Setenv("HOME", home)
		want := c.want
		if want != "" {
			want = filepath.Join(home, want)
		}
		if got := UnusedConfig(); got != want {
			t.Errorf("%s: %q, want %q", c.name, got, want)
		}
	}
	home := homeWith(t, t.TempDir(), vNew, ".config/nodkey/")
	t.Setenv("HOME", home)
	if err := os.Symlink(filepath.Join(home, vNew), filepath.Join(home, vOld)); err != nil {
		t.Fatal(err)
	}
	if got := UnusedConfig(); got != "" {
		t.Errorf("a link to the new one: %q, want none", got)
	}
	t.Setenv("HOME", "relative")
	if got := UnusedConfig(); got != "" {
		t.Errorf("no home directory: %q", got)
	}
}

// TestRunWithTheOldFolder runs Run as sealtap does with the config and the
// TLS key in ~/.config/nodkey. The checks of the owner and the modes are
// the ones of the new folder. A config in the new folder that does not
// pass them is an error that names it: the old folder does not take its
// place, and the broker gets no request.
func TestRunWithTheOldFolder(t *testing.T) { // not parallel: it sets HOME
	home := checkedDir(t)
	tb := newTestBroker(t)
	tb.approver.Auto(audit.AnswerDeny)
	write := func(dir, addr string) (cfg, key string) {
		t.Helper()
		dir = filepath.Join(home, dir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg, key = filepath.Join(dir, "client.toml"), filepath.Join(dir, "client.key")
		text := fmt.Sprintf("broker = %q\nbroker_pin = %q\ntls_key = %q\n", addr, tb.key.pin.String(), key)
		if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, tb.laptop.file, 0o600); err != nil {
			t.Fatal(err)
		}
		return cfg, key
	}
	chmod := func(path string, mode fs.FileMode) {
		t.Helper()
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv(ConfigVar, "")
	t.Setenv(OldConfigVar, "")
	run := func() (int, string) {
		t.Helper()
		var stderr syncBuffer
		code := Run([]string{"--secret", "GH_TOKEN=github-token", "--", self(t)}, &stderr, "dev")
		return code, stderr.String()
	}
	oldCfg, oldKey := write(".config/nodkey", tb.addr)
	if code, stderr := run(); code != exitDenied || len(tb.approver.Asked()) != 1 {
		t.Fatalf("exit code %d, %d messages, stderr %q; want a request that the person denies", code,
			len(tb.approver.Asked()), stderr)
	}
	// The checks hold in the old folder.
	chmod(oldCfg, 0o666)
	if code, stderr := run(); code != exitUnavailable || !strings.Contains(stderr, oldCfg) ||
		!strings.Contains(stderr, "group or others can write") {
		t.Errorf("an old config that others can change: exit code %d, stderr %q", code, stderr)
	}
	chmod(oldCfg, 0o600)
	chmod(oldKey, 0o640)
	if code, stderr := run(); code != exitUnavailable || !strings.Contains(stderr, oldKey) {
		t.Errorf("an old key that the group can read: exit code %d, stderr %q", code, stderr)
	}
	chmod(oldKey, 0o600)
	chmod(filepath.Dir(oldCfg), 0o777)
	if code, stderr := run(); code != exitUnavailable || !strings.Contains(stderr, filepath.Dir(oldCfg)) {
		t.Errorf("an old folder that others can change: exit code %d, stderr %q", code, stderr)
	}
	chmod(filepath.Dir(oldCfg), 0o700)
	// The new folder wins, also when its config cannot be used.
	newCfg, _ := write(".config/sealtap", tb.addr)
	chmod(newCfg, 0o666)
	if code, stderr := run(); code != exitUnavailable || !strings.Contains(stderr, newCfg) || strings.Contains(stderr, oldCfg) {
		t.Errorf("a new config that others can change: exit code %d, stderr %q", code, stderr)
	}
	if err := os.WriteFile(newCfg, []byte("broker = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chmod(newCfg, 0o600)
	if code, stderr := run(); code != exitUnavailable || !strings.Contains(stderr, newCfg) || strings.Contains(stderr, oldCfg) {
		t.Errorf("a new config with a mistake: exit code %d, stderr %q", code, stderr)
	}
	// The new folder is a link to a folder that is not there.
	if err := errors.Join(os.RemoveAll(filepath.Dir(newCfg)), os.Symlink("missing", filepath.Dir(newCfg))); err != nil {
		t.Fatal(err)
	}
	if code, stderr := run(); code != exitUnavailable || !strings.Contains(stderr, newCfg) || strings.Contains(stderr, oldCfg) {
		t.Errorf("a new folder that is a broken link: exit code %d, stderr %q", code, stderr)
	}
	if n := len(tb.approver.Asked()); n != 1 {
		t.Errorf("%d messages, want 1: a config that cannot be used sends no request", n)
	}
}
