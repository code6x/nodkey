package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of the [access.*] blocks in the commands (issue #264).

func runMigrate(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runBroker(append([]string{"config-migrate"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestConfigMigrate: the command prints a config with blocks that
// config-diff finds the same in access, and changes no file. Its usage
// errors are one line.
func TestConfigMigrate(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	e := newBrokerEnv(t, brokerOptions{})
	before, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runMigrate(t, "--config", e.cfgPath)
	if code != exitOK || errOut != "" || !strings.Contains(out, "[access.laptop-always]") ||
		!strings.Contains(out, `access = ["laptop-always"]`) {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, errOut, out)
	}
	after, err := os.ReadFile(e.cfgPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the config changed: %v", err)
	}
	oldDir, newDir := diffDirs(t, e)
	writeTestFile(t, filepath.Join(newDir, "broker.toml"), []byte(out), 0o600)
	code, diff, errOut := runDiff(t, oldDir, newDir)
	if code != exitFailure || errOut != "" || strings.Contains(diff, "⚠") || !strings.Contains(diff, "now through access") {
		t.Errorf("config-diff of the migrated config: exit %d, stderr %q, stdout:\n%s", code, errOut, diff)
	}

	// Usage and the deny paths.
	if code, out, _ := runMigrate(t, "--help"); code != exitOK || !strings.Contains(out, "Usage: nodkey broker config-migrate") {
		t.Errorf("--help: exit %d, stdout %q", code, out)
	}
	code, out, errOut = runMigrate(t, "--config", e.cfgPath, "extra")
	if code != exitUsage || out != "" || strings.Count(errOut, "\n") != 1 || !strings.Contains(errOut, "--config FILE") {
		t.Errorf("an extra argument: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	bad := filepath.Join(e.dir, "bad.toml")
	writeTestFile(t, bad, []byte("listen = 1\n"), 0o600)
	code, out, errOut = runMigrate(t, "--config", bad)
	if code != exitFailure || out != "" || strings.Count(errOut, "\n") != 1 || !strings.Contains(errOut, "nodkey broker check") {
		t.Errorf("a bad config: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// TestBrokerAccessWarnings: the broker logs the deprecation warning of
// each section in the old form at the start, and the warnings of the new
// config at a reload.
func TestBrokerAccessWarnings(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, "nodkey broker: warning: [key.deploy]: clients and the rule keys on the section are deprecated")
	e.stderr.wait(t, lineListening)
	e.waitReloadStatus(t)
	orig, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, e.cfgPath, append(orig, []byte("\n[access.spare]\nclients = [\"laptop\"]\nask = \"always\"\n")...), 0o600)
	code, out, errOut := runReload(e)
	if code != exitOK || errOut != "" {
		t.Fatalf("reload: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	e.stderr.wait(t, "nodkey broker: warning: [access.spare]: no section lists this block")
}
