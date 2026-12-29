package client

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"sealtap.dev/sealtap/internal/audit"
)

// dumpable returns the dumpable flag of the process (prctl
// PR_GET_DUMPABLE): 0, 1 or 2.
func dumpable() int {
	d, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	return int(d)
}

// makeDumpable undoes notDumpable for the test process.
func makeDumpable(t *testing.T) {
	t.Helper()
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 1, 0); errno != 0 {
		t.Errorf("cannot make the test process dumpable again: %v", errno)
	}
}

// memFDs counts the files of newMemFile that the process pid holds.
// It counts 0 when it may not look at the process.
func memFDs(pid string) int {
	n := 0
	links, _ := filepath.Glob("/proc/" + pid + "/fd/*")
	for _, l := range links {
		if to, err := os.Readlink(l); err == nil && strings.HasPrefix(to, "/memfd:sealtap") {
			n++
		}
	}
	return n
}

// TestRunKeepsSIGPIPE: the command starts with the default handling of
// SIGPIPE: not ignored, not blocked. An ignored signal stays ignored
// after execve, so sealtap run must never ignore it. cat shows the
// signals of its own process (/proc/self/status); a Go program would
// install its own handler first.
func TestRunKeepsSIGPIPE(t *testing.T) {
	t.Parallel()
	cat := needProgram(t, "cat")
	tb := newTestBroker(t)
	tb.approver.Auto(audit.AnswerApproveOnce)
	stdout, stderr, code := runChild(t, tb.child(t, nil, "--secret", "GH_TOKEN=github-token", "--no-mask", "--", cat,
		"/proc/self/status"))
	mustNotLeak(t, tb.values["github-token"], stdout, stderr)
	if code != 0 {
		t.Fatalf("exit code %d; stderr %q", code, safe(stderr))
	}
	pipe := uint64(1) << (uint(syscall.SIGPIPE) - 1)
	for _, field := range []string{"SigIgn", "SigBlk"} {
		mask, ok := statusMask(stdout, field)
		if !ok {
			t.Fatalf("no %s line in /proc/self/status", field)
		}
		if mask&pipe != 0 {
			t.Errorf("%s of the command has SIGPIPE (%s: %016x)", field, field, mask)
		}
	}
}

// TestRunInheritedSIGPIPE: the shell of the agent ignores SIGPIPE
// (trap ” PIPE) before it starts sealtap run. The command still starts
// with the default handling of SIGPIPE: Go installs its own handler in
// sealtap, which execve resets, and sealtap never ignores SIGPIPE. (From
// the security review of issue #12.)
func TestRunInheritedSIGPIPE(t *testing.T) {
	t.Parallel()
	cat, sh := needProgram(t, "cat"), needProgram(t, "sh")
	pipe := uint64(1) << (uint(syscall.SIGPIPE) - 1)
	// The trap works: without sealtap, cat starts with SIGPIPE ignored.
	plain := exec.CommandContext(t.Context(), sh, "-c", `trap '' PIPE; exec "$0" "$@"`, cat, "/proc/self/status") //nolint:gosec // G204: cat through sh, as the shell of an agent would start it.
	if stdout, _, code := runChild(t, plain); code != 0 {
		t.Fatalf("sh: exit code %d", code)
	} else if mask, ok := statusMask(stdout, "SigIgn"); !ok || mask&pipe == 0 {
		t.Fatalf("the trap does not ignore SIGPIPE (SigIgn %016x)", mask)
	}
	tb := newTestBroker(t)
	tb.approver.Auto(audit.AnswerApproveOnce)
	inner := tb.child(t, nil, "--secret", "GH_TOKEN=github-token", "--no-mask", "--", cat, "/proc/self/status")
	cmd := exec.CommandContext(t.Context(), sh, append([]string{"-c", `trap '' PIPE; exec "$0" "$@"`}, inner.Args...)...) //nolint:gosec // G204: the test runs its own binary again, through sh.
	cmd.Env = inner.Env
	stdout, stderr, code := runChild(t, cmd)
	mustNotLeak(t, tb.values["github-token"], stdout, stderr)
	if code != 0 {
		t.Fatalf("exit code %d, stderr %q", code, safe(stderr))
	}
	mask, ok := statusMask(stdout, "SigIgn")
	if !ok || mask&pipe != 0 {
		t.Errorf("the command starts with SIGPIPE ignored (SigIgn %016x)", mask)
	}
}

// statusMask returns a signal mask of /proc/PID/status, such as SigIgn.
func statusMask(status, field string) (uint64, bool) {
	for line := range strings.Lines(status) {
		if v, ok := strings.CutPrefix(line, field+":"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return mask, err == nil
		}
	}
	return 0, false
}

// TestRunNotDumpable: sealtap run marks itself as not dumpable before it
// asks for the values (prctl PR_SET_DUMPABLE 0). While the request waits,
// another process of the same user cannot read its /proc files. Right
// before execve it is still not dumpable (checkedExec makes it exit with
// 126 otherwise), and execve makes the command dumpable again.
func TestRunNotDumpable(t *testing.T) {
	t.Parallel()
	tb := newTestBroker(t)
	// The helper exits with 5: the race detector pauses for a second when
	// a program exits with 0.
	cmd := tb.child(t, nil, "--secret", "GH_TOKEN=github-token", "--no-mask", "--", self(t), helperArg, "dumpable",
		"exit", "5")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	id := tb.waitAsked(t, 1)[0].Prompt.RequestID
	// sealtap waits for the person now. Only root may read the /proc files
	// of a process that is not dumpable.
	if os.Getuid() != 0 {
		environ := "/proc/" + strconv.Itoa(cmd.Process.Pid) + "/environ"
		if _, err := os.ReadFile(environ); !errors.Is(err, fs.ErrPermission) { //nolint:gosec // G304: the file of the child process.
			t.Errorf("reading %s while sealtap waits: %v; want permission denied", environ, err)
		}
	}
	if err := tb.approver.Tap(id, audit.AnswerApproveOnce); err != nil {
		t.Fatal(err)
	}
	err := cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 5 {
		t.Fatalf("%v; stderr %q; want the exit code 5 of the command", err, safe(stderr.String()))
	}
	if stdout.String() != "dumpable 1\n" {
		t.Errorf("the command prints %q, want \"dumpable 1\"", safe(stdout.String()))
	}
	mustNotLeak(t, tb.values["github-token"], stdout.String(), stderr.String())
}
