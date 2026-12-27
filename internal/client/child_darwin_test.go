package client

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/code6x/nodkey/internal/audit"
)

// dumpable reports whether this process may still write a core file: 0 when
// notDumpable turned that off. macOS has no flag as Linux has.
func dumpable() int {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil || lim.Cur != 0 {
		return 1
	}
	return 0
}

// makeDumpable does nothing: a debugger stays denied for good, and no test
// needs a core file.
func makeDumpable(*testing.T) {}

// memFDs counts no files: macOS has no private files in memory.
func memFDs(string) int { return 0 }

// TestRunTurnsOffCoreDumps: nodkey run turns off its core dumps and denies
// a debugger before it starts the command, also when the caller allows core
// dumps. The command inherits the limit of 0, and still runs.
func TestRunTurnsOffCoreDumps(t *testing.T) {
	t.Parallel()
	tb := newTestBroker(t)
	tb.approver.Auto(audit.AnswerApproveOnce)
	sh := needProgram(t, "sh")
	for _, flag := range []string{"--no-mask", "--mask"} {
		cmd := tb.child(t, nil, "--secret", "GH_TOKEN=github-token", flag, "--", sh, "-c", `ulimit -S -c; ulimit -S -c 1 && echo raised`)
		// The shell raises the limit first, then becomes nodkey run.
		cmd.Args = append([]string{"sh", "-c", `ulimit -S -c 1 && exec "$0" "$@"`, cmd.Path}, cmd.Args[1:]...)
		cmd.Path = sh
		stdout, stderr, code := runChild(t, cmd)
		if code != 0 || strings.TrimSpace(stdout) != "0\nraised" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want a soft limit of 0 that the command can raise", flag, code, stdout, stderr)
		}
	}
}

// TestSecretFileNeedsLinux: on macOS, --secret-file stops before anyone is
// asked.
func TestSecretFileNeedsLinux(t *testing.T) {
	t.Parallel()
	tb := newTestBroker(t)
	cmd := tb.child(t, nil, "--secret-file", "KUBECONFIG=github-token", "--", needProgram(t, "true"))
	stdout, stderr, code := runChild(t, cmd)
	if code != exitUnavailable || stdout != "" || strings.Contains(stderr, "waiting for approval") ||
		!strings.Contains(stderr, "cannot make a private file in memory: this system has none") {
		t.Errorf("exit %d, stdout %q, stderr %q; want the refusal before a request", code, stdout, stderr)
	}
}
