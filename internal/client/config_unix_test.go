//go:build linux || darwin

package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/audit"
)

// TestChosenConfigFileChecks: a file from --config or SEALTAP_CONFIG gets
// the checks of the default file. A missing file and a file that others
// can change are errors that name the path and what chose it.
func TestChosenConfigFileChecks(t *testing.T) {
	t.Parallel()
	dir := checkedDir(t)
	missing := filepath.Join(dir, "missing.toml")
	writable := filepath.Join(dir, "writable.toml")
	if err := os.WriteFile(writable, []byte("broker = \"192.0.2.10:7743\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o666); err != nil { //nolint:gosec // G302: the test needs a file that others can change.
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, first, want string
	}{
		{missing, "the client config does not exist: %q (from %s)", "check the path"},
		{writable, "the client config %q (from %s) cannot be used", "group or others can write"},
	} {
		for _, src := range []ConfigSource{FromFlag, FromVar} {
			_, err := loadChosen(Load, ConfigChoice{Path: c.path, Source: src}, noWarning(t))
			if err == nil || !strings.HasPrefix(err.Error(), fmt.Sprintf(c.first, c.path, src)) ||
				!strings.Contains(err.Error(), c.want) {
				t.Errorf("%s from %v: %v", c.path, src, err)
			}
		}
	}
	if _, err := loadChosen(Load, ConfigChoice{Path: missing}, noWarning(t)); err == nil || strings.Contains(err.Error(), "(from ") {
		t.Errorf("the default file: %v", err)
	}
}

// noWarning returns a warn that fails the test.
func noWarning(t *testing.T) func(string) {
	return func(text string) { t.Errorf("the warning %q, want none", text) }
}

// TestTwoBrokers: one machine, two brokers. Each client config has its
// own broker and its own TLS key. sealtap run with --config or
// SEALTAP_CONFIG asks the broker of that config, and only that one. The
// command is not started: exec is a fake.
func TestTwoBrokers(t *testing.T) {
	dir := checkedDir(t)
	own, team := newTestBroker(t), newTestBroker(t)
	own.approver.Auto(audit.AnswerApproveOnce)
	team.approver.Auto(audit.AnswerApproveOnce)
	write := func(name string, tb *testBroker) string {
		key := filepath.Join(dir, name+".key")
		if err := os.WriteFile(key, tb.laptop.file, 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".toml")
		cfg := fmt.Sprintf("broker = %q\nbroker_pin = %q\ntls_key = %q\n", tb.addr, tb.key.pin.String(), key)
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ownPath, teamPath := write("own", own), write("team", team)
	runs := 0
	run := func(env []string, args ...string) int {
		runs++
		args = append(args, "--reason", fmt.Sprintf("run %d", runs))
		r := testRunner(nil, env, &fakeExec{})
		r.load = Load
		code, stderr := runIn(t.Context(), r, append(args, "--secret", "GH_TOKEN=github-token", "--", self(t))...)
		if code != exitOK {
			t.Errorf("exit %d, want 0; stderr %q", code, safe(stderr))
		}
		return code
	}
	run(nil, "--config", teamPath)
	if len(team.approver.Asked()) != 1 || len(own.approver.Asked()) != 0 {
		t.Fatalf("--config team: the team broker asked %d times, the own broker %d times",
			len(team.approver.Asked()), len(own.approver.Asked()))
	}
	run([]string{ConfigVar + "=" + teamPath}, "--config", ownPath)
	if len(team.approver.Asked()) != 1 || len(own.approver.Asked()) != 1 {
		t.Fatal("--config did not win over SEALTAP_CONFIG")
	}
	run([]string{ConfigVar + "=" + teamPath})
	if len(team.approver.Asked()) != 2 || len(own.approver.Asked()) != 1 {
		t.Fatalf("SEALTAP_CONFIG did not choose the team broker: %d, %d", len(team.approver.Asked()), len(own.approver.Asked()))
	}
}
