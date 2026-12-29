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
