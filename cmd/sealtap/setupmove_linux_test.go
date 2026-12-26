package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/setup"
)

// moveEnv is a machine with nodkey and no broker, in a folder.
func moveEnv(t *testing.T) (env setupEnv, root string) {
	t.Helper()
	root = t.TempDir()
	for path, data := range map[string]string{ //nolint:gosec // G101: no credential.
		"/usr/local/bin/sealtap": "sealtap 0.16.0\n", "/usr/local/bin/nodkey": "nodkey 0.15.0\n",
		"/etc/passwd": "root:x:0:0::/root:/bin/sh\n", "/run/x": "", "/var/lib/x": "",
	} {
		if err := os.MkdirAll(filepath.Dir(root+path), 0o755); err != nil { //nolint:gosec // G301: like the real folders.
			t.Fatal(err)
		}
		if err := os.WriteFile(root+path, []byte(data), 0o755); err != nil { //nolint:gosec // G306: like a program.
			t.Fatal(err)
		}
	}
	host := &setup.Host{Root: root, RootUID: uint32(os.Getuid()), Version: "0.16.0", //nolint:gosec // G115: a user ID fits.
		RootProgram: func(p string) (string, error) { return p, nil },
		MoveEnv: setup.MoveEnv{
			Journal:   func([]string) ([]audit.JournalLine, error) { return nil, errors.New("no journal") },
			Processes: func() ([]setup.Process, error) { return nil, nil },
			Installed: func(p string) (string, error) {
				data, err := os.ReadFile(p) //nolint:gosec // G304: a file of the test.
				return string(data), err
			},
			Sleep: func(time.Duration) {},
		}}
	return setupEnv{harden: func() error { return nil }, host: func() *setup.Host { return host }}, root
}

func runMove(t *testing.T, env setupEnv, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runSetup(append([]string{"move"}, args...), &out, &errOut, env)
	return code, out.String(), errOut.String()
}

func TestSetupMove(t *testing.T) {
	env, root := moveEnv(t)
	old := filepath.Join(root, "usr/local/bin/nodkey")

	code, stdout, stderr := runMove(t, env, "--check")
	if code != exitOK || !strings.Contains(stdout, "nodkey 0.15.0, and no broker") || stderr != "" {
		t.Errorf("--check: %d, %q, %q", code, stdout, stderr)
	}
	if fi, err := os.Lstat(old); err != nil || !fi.Mode().IsRegular() {
		t.Error("--check moved something")
	}
	if code, stdout, stderr = runMove(t, env); code != exitOK || !strings.Contains(stdout, "The move is done. ") || stderr != "" {
		t.Errorf("the move: %d, %q, %q", code, stdout, stderr)
	}
	if target, err := os.Readlink(old); err != nil || target != "sealtap" {
		t.Errorf("nodkey leads to %q, %v", target, err)
	}
	if code, stdout, _ = runMove(t, env); code != exitOK || !strings.Contains(stdout, "nothing to do") {
		t.Errorf("a second run: %d, %q", code, stdout)
	}
	if code, stdout, stderr = runMove(t, env, "--back"); code != exitOK || !strings.Contains(stdout, "back at nodkey") {
		t.Errorf("--back: %d, %q, %q", code, stdout, stderr)
	}
	if code, _, stderr = runMove(t, env, "--back"); code != exitFailure || !strings.Contains(stderr, "no move to undo") {
		t.Errorf("a second --back: %d, %q", code, stderr)
	}
}

// TestSetupMoveRefuses: each refusal has its own line and its fix, and the
// last line says that nothing changed.
func TestSetupMoveRefuses(t *testing.T) {
	env, root := moveEnv(t)
	if err := os.Chmod(filepath.Join(root, "usr/local/bin/nodkey"), 0o777); err != nil { //nolint:gosec // G302: the case.
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "usr/local/bin/sealtap")); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runMove(t, env)
	if code != exitFailure || stdout != "" || strings.Count(stderr, "\nrefused: ") != 2 || strings.Count(stderr, "\n    fix: ") != 2 ||
		!strings.HasSuffix(stderr, "nothing was changed; fix each of these, then run the command again (exit 1)\n") {
		t.Errorf("the move: %d, %q, %q", code, stdout, stderr)
	}
	code, stdout, stderr = runMove(t, env, "--check")
	if code != exitFailure || strings.Count(stdout, "\nrefused: ") != 2 || stderr != "" {
		t.Errorf("--check: %d, %q, %q", code, stdout, stderr)
	}
}

func TestSetupMoveNeedsRootAndHardening(t *testing.T) {
	for want, env := range map[string]setupEnv{
		"must run as root": {uid: 1000, harden: func() error { return nil }},
		"core dumps":       {harden: func() error { return errors.New("core dumps are on") }},
	} {
		env.host = func() *setup.Host { t.Error("the move looked at the host"); return nil }
		if code, stdout, stderr := runMove(t, env); code != exitFailure || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%d, %q, %q, want %q", code, stdout, stderr, want)
		}
	}
}

func TestProcesses(t *testing.T) {
	all, err := processes("/proc")
	if err != nil {
		t.Skipf("this user cannot read all processes: %v", err)
	}
	start, err := procStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(all, func(p setup.Process) bool {
		return p.PID == os.Getpid() && int(p.UID) == os.Getuid() && p.Start == start && p.Exe == exe && strings.Contains(p.Cgroup, ":/")
	}) {
		t.Errorf("this process is not in %d processes", len(all))
	}
	if _, err := processes(t.TempDir()); err == nil {
		t.Error("an empty /proc passed")
	}
	// A process that cannot be read is an error: it could be one of the
	// broker's user.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "7"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"stat": "7 (a) b) S 1", "status": "Name:\tx\n", "cgroup": "0::/\n"} {
		if err := os.WriteFile(filepath.Join(dir, "7", name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := processes(dir); err == nil {
		t.Error("a process that cannot be read passed")
	}
}

// TestPullgateWritesConfig: the instance of the old recipe counts too, and
// what cannot be looked at counts as there.
func TestPullgateWritesConfig(t *testing.T) {
	dir := t.TempDir()
	if pullgateWritesConfig([]string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}) {
		t.Error("no folder is there, and it says yes")
	}
	if err := os.Mkdir(filepath.Join(dir, "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !pullgateWritesConfig([]string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}) {
		t.Error("the second folder does not count")
	}
	if !pullgateWritesConfig([]string{"/dev/null/x"}) {
		t.Error("an error does not count as yes")
	}
	if !slices.ContainsFunc(pullgateBrokers, func(d string) bool { return strings.HasSuffix(d, "/nodkey-broker") }) {
		t.Errorf("pullgateBrokers = %q", pullgateBrokers)
	}
}
