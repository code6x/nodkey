package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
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
			Sync:  func() {},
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

// TestRealSetupHost: the real host has every part that the move needs, and
// each one is the real one.
func TestRealSetupHost(t *testing.T) { // not parallel: it sets the umask and the environment
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	umask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(umask) })
	env := realSetupHost().MoveEnv
	same := func(name string, got, want any) {
		if reflect.ValueOf(got).Pointer() != reflect.ValueOf(want).Pointer() {
			t.Errorf("MoveEnv.%s is not the real one", name)
		}
	}
	same("Journal", env.Journal, auditJournal)
	same("Sleep", env.Sleep, time.Sleep)
	same("Sync", env.Sync, syncDisks)
	if env.Processes == nil || env.Installed == nil {
		t.Error("a part of MoveEnv is missing")
	}
}

// TestJournalOfBothUnits: the move reads the journal of both units, all of
// it, and an error of journalctl is an error.
func TestJournalOfBothUnits(t *testing.T) {
	dir := t.TempDir()
	journalctl := filepath.Join(dir, "journalctl")
	script := func(end string) {
		text := "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"" + dir + "/args\"\necho 'audit anchor 1:" + strings.Repeat("a", 64) + "'\n" + end
		if err := os.WriteFile(journalctl, []byte(text), 0o700); err != nil { //nolint:gosec // G306: a program of the test.
			t.Fatal(err)
		}
	}
	script("")
	lines, err := readJournalOf(journalctl, []string{"nodkey.service", "sealtap.service"})
	if err != nil || len(lines) != 1 {
		t.Errorf("%d lines, %v", len(lines), err)
	}
	args, err := os.ReadFile(filepath.Join(dir, "args")) //nolint:gosec // G304: a file of the test.
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(args))
	slices.Sort(got)
	if want := []string{"--no-pager", "--output=cat", "--quiet", "--unit=nodkey.service", "--unit=sealtap.service"}; !slices.Equal(got, want) {
		t.Errorf("journalctl got %q, want %q", got, want)
	}
	script("exit 1\n")
	if _, err := readJournalOf(journalctl, []string{"nodkey.service"}); err == nil {
		t.Error("a journalctl that fails passes")
	}
}

// TestDoctorOldBroker: sealtap doctor broker looks for nodkey on the
// machine, and then says only what to do about it.
func TestDoctorOldBroker(t *testing.T) { // not parallel: it sets moveRoot
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	old := moveRoot
	t.Cleanup(func() { moveRoot = old })
	moveRoot = t.TempDir()
	if p := realBrokerDoctorEnv("/nonexistent/broker.toml").OldBroker(); p != nil {
		t.Fatalf("no nodkey, and it says %+v", p)
	}
	doctor := func() (int, string) {
		var out, errOut bytes.Buffer
		code := run([]string{"doctor", "broker"}, strings.NewReader(""), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if err := os.MkdirAll(filepath.Join(moveRoot, "etc/nodkey"), 0o755); err != nil { //nolint:gosec // G301: like the real folder.
		t.Fatal(err)
	}
	if code, out := doctor(); code != exitFailure || !strings.Contains(out, "this machine has a broker of nodkey") || !strings.Contains(out, "sealtap setup move --check") {
		t.Errorf("with nodkey: %d, %q", code, out)
	}
	if err := os.Remove(filepath.Join(moveRoot, "etc/nodkey")); err != nil {
		t.Fatal(err)
	}
	// Without root, a mark that cannot be read says nothing about the move.
	markMove(t, "moved")
	dir := filepath.Join(moveRoot, "var/lib/sealtap-move")
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // G302: a folder.
	if code, out := doctor(); os.Getuid() != 0 && (code != exitFailure || !strings.Contains(out, "run this as root") || strings.Contains(out, "--back")) {
		t.Errorf("a mark that cannot be read: %d, %q", code, out)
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
