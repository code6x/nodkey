package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/client"
	"sealtap.dev/sealtap/internal/doctor"
)

// TestDoctorBrokenNewFolder: ~/.config/sealtap is a link to a folder that
// is not there. sealtap doctor names the new config, which it cannot read,
// and the old one, which sealtap does not use. It does not say to remove
// the old one.
func TestDoctorBrokenNewFolder(t *testing.T) { // not parallel: it sets HOME
	home := privateTestDir(t)
	oldCfg, newDir := filepath.Join(home, ".config", "nodkey", "client.toml"), filepath.Join(home, ".config", "sealtap")
	if err := errors.Join(os.MkdirAll(filepath.Dir(oldCfg), 0o700), os.WriteFile(oldCfg, []byte("# old\n"), 0o600),
		os.Symlink("missing", newDir)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv(client.ConfigVar, "")
	t.Setenv(client.OldConfigVar, "")
	env := realDoctorEnv(true, "")
	env.Version = "dev"
	var out bytes.Buffer
	_ = doctor.Run(doctor.ClientChecks(context.Background(), env)).WriteText(&out)
	text := out.String()
	if !strings.Contains(text, "FAIL config: config "+filepath.Join(newDir, "client.toml")+": a link in this path leads to ") ||
		!strings.Contains(text, "fix: fix the client config or the key file as the error says") ||
		!strings.Contains(text, `sealtap does not use "`+oldCfg+`"`) || strings.Contains(text, "remove") {
		t.Errorf("the output:\n%s", text)
	}
}

// TestDoctorNoConfigBehindALink: the home directory is behind a healthy
// link, and there is no config yet. sealtap doctor says to make one, and
// not to correct a link.
func TestDoctorNoConfigBehindALink(t *testing.T) { // not parallel: it sets HOME
	top := privateTestDir(t)
	home := filepath.Join(top, "link")
	if err := errors.Join(os.Mkdir(filepath.Join(top, "home"), 0o700), os.Symlink("home", home)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv(client.ConfigVar, "")
	t.Setenv(client.OldConfigVar, "")
	env := realDoctorEnv(true, "")
	env.Version = "dev"
	var out bytes.Buffer
	_ = doctor.Run(doctor.ClientChecks(context.Background(), env)).WriteText(&out)
	text := out.String()
	if !strings.Contains(text, "fix: make the client config and the key with sealtap keygen") || strings.Contains(text, "correct the link") {
		t.Errorf("the output:\n%s", text)
	}
}
