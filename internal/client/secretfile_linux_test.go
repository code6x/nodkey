//go:build linux && (amd64 || arm64)

package client

import (
	"bytes"
	"io"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/audit"
)

// TestSecretFile: the command, and a program that it starts, read the
// value from the path in the variable, masked and with execve. The value
// is not in the environment, and the file is a private, sealed file in
// memory, with no name in any directory.
func TestSecretFile(t *testing.T) {
	t.Parallel()
	sh := needProgram(t, "sh")
	for _, prog := range []string{"sha256sum", "stat", "readlink"} {
		needProgram(t, prog)
	}
	const script = `sha256sum <"$F"
sh -c 'cat "$F"' | sha256sum
stat -L -c '%a %F' "$F"
readlink "$F"
(chmod 600 "$F" && echo more >"$F") 2>/dev/null || echo sealed
sha256sum <"$F"
echo "path $F"`
	for _, flag := range []string{"--mask", "--no-mask"} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()
			tb := newTestBroker(t)
			tb.approver.Auto(audit.AnswerApproveOnce)
			value := tb.values["github-token"]
			out, stderr, code := runChild(t, tb.child(t, []string{"F=old"}, flag, "--secret-file", "F=github-token",
				"--", sh, "-c", script))
			mustNotLeak(t, value, out, stderr)
			if code != 0 {
				t.Fatalf("exit code %d; stderr %q", code, safe(stderr))
			}
			sum := sha256Hex(value) + "  -"
			lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
			want := []string{sum, sum, "400 regular file", "/memfd:nodkey (deleted)", "sealed", sum}
			if len(lines) != len(want)+1 || !slices.Equal(lines[:len(want)], want) {
				t.Errorf("the command saw %q, want %q", lines, want)
			}
			if !strings.HasPrefix(lines[len(lines)-1], "path /proc/self/fd/1") {
				t.Errorf("the variable is %q", lines[len(lines)-1])
			}
			if p := tb.approver.Asked()[0].Prompt; p.Claim.Vars != "F (file)" {
				t.Errorf("the message shows the variables %q, want %q", p.Claim.Vars, "F (file)")
			}
		})
	}
}

// TestSecretFileAndEnv: --secret and --secret-file in one command. Only
// the file's variable is a path. The mask covers the content of the file.
func TestSecretFileAndEnv(t *testing.T) {
	t.Parallel()
	sh := needProgram(t, "sh")
	tb := newTestBroker(t)
	tb.approver.Auto(audit.AnswerApproveOnce)
	out, stderr, code := runChild(t, tb.child(t, nil, "--mask", "--secret", "A=npm-token",
		"--secret-file=F=github-token", "--", sh, "-c", `printf '%s\n' "$A"; cat "$F"; echo; test -f "$F"`))
	mustNotLeak(t, tb.values["github-token"], out, stderr)
	mustNotLeak(t, tb.values["npm-token"], out, stderr)
	if code != 0 || out != "***\n***\n" {
		t.Errorf("exit code %d, output %q; want 0 and two masked values", code, safe(out))
	}
}

// TestSecretFileMaskTrimmed: a tool that prints the file without its last
// line break is masked too.
func TestSecretFileMaskTrimmed(t *testing.T) {
	t.Parallel()
	ans := &api.SecretsAnswer{Secrets: []api.SecretValue{
		{Var: "F", Value: []byte("a\nb\n")}, {Var: "E", Value: []byte("e\n")}, {Var: "G", Value: []byte("\n")}}}
	got := secretFiles{"F": {}, "G": {}}.maskValues(ans)
	want := [][]byte{[]byte("a\nb\n"), []byte("a\nb"), []byte("e\n"), []byte("\n")}
	if !slices.EqualFunc(got, want, bytes.Equal) {
		t.Errorf("masks %q, want %q", got, want)
	}
}

// TestSecretFileKilled: SIGKILL of the command, or of nodkey while it
// masks, leaves no file: the file never had a name, and no process holds
// it any more.
func TestSecretFileKilled(t *testing.T) {
	t.Parallel()
	sh := needProgram(t, "sh")
	for _, flag := range []string{"--mask", "--no-mask"} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()
			tb := newTestBroker(t)
			tb.approver.Auto(audit.AnswerApproveOnce)
			dir := t.TempDir()
			cmd := tb.child(t, []string{"TMPDIR=" + dir, "XDG_RUNTIME_DIR=" + dir}, flag, "--secret-file", "F=github-token",
				"--", sh, "-c", `test -r "$F" || exit 1; echo "$$"; read -r _; :`)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 32)
			n, err := stdout.Read(buf)
			if err != nil {
				t.Fatalf("the command did not start, or cannot read its file: %v", err)
			}
			pid := strings.TrimSpace(string(buf[:n]))
			held := memFDs(pid)
			if held != 1 {
				t.Errorf("the command holds %d files of nodkey, want 1", held)
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = stdin.Close() // a masked command goes on after nodkey dies; it ends now
			_ = cmd.Wait()
			for deadline := time.Now().Add(10 * time.Second); memFDs(pid) != 0; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("a process still holds the file")
				}
			}
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || path != dir {
					t.Errorf("nodkey left %q (%v)", path, err)
				}
				return nil
			})
		})
	}
}

// TestSecretFileCannot: when the system cannot make the file, nodkey says
// so before anyone is asked, and the command does not run. Here no file
// descriptor from 100 on is allowed, or the longest value is over the file
// size limit.
func TestSecretFileCannot(t *testing.T) {
	t.Parallel()
	sh := needProgram(t, "sh")
	for limit, want := range map[string]string{
		"ulimit -n 90": "no file descriptor from 100 on is free (ulimit -n)",
		"ulimit -f 1":  "the file size limit (ulimit -f) is under 64 KiB, the longest value; raise this limit",
	} {
		t.Run(limit, func(t *testing.T) {
			t.Parallel()
			tb := newTestBroker(t)
			tb.approver.Auto(audit.AnswerApproveOnce) // a request must fail the test, not wait
			child := tb.child(t, nil, "--secret-file", "F=github-token", "--", "/bin/echo", "ran")
			cmd := exec.CommandContext(t.Context(), sh, append([]string{"-c", limit + `; exec "$@"`, "sh"}, //nolint:gosec // G204: the test's own command.
				child.Args...)...)
			cmd.Env = child.Env
			out, stderr, code := runChild(t, cmd)
			if code != exitUnavailable || out != "" ||
				!strings.Contains(stderr, "--secret-file F=...: cannot make a private file in memory: "+want) ||
				!strings.Contains(stderr, "docs/setup.md, section 11") {
				t.Errorf("exit code %d, output %q, stderr %q; want %d and an error", code, safe(out), safe(stderr),
					exitUnavailable)
			}
			if n := len(tb.approver.Asked()); n != 0 {
				t.Errorf("%d messages, want none", n)
			}
		})
	}
}

// TestSecretFileAfterNotDumpable: nodkey makes no file before it is marked
// as not dumpable. Until then, another process of the user could open the
// file through /proc/PID/fd, and read the value from it later.
func TestSecretFileAfterNotDumpable(t *testing.T) {
	t.Parallel()
	tb := newTestBroker(t)
	tb.approver.Auto(audit.AnswerApproveOnce) // a request must fail the test, not wait
	child := tb.child(t, []string{childCannotHide + "=1"}, "--secret-file", "F=github-token", "--", "/bin/echo", "ran")
	out, stderr, code := runChild(t, child)
	if code != exitUnavailable || out != "" || !strings.Contains(stderr, "0 files in memory") {
		t.Errorf("exit code %d, output %q, stderr %q; want %d and no file", code, safe(out), safe(stderr), exitUnavailable)
	}
	if n := len(tb.approver.Asked()); n != 0 {
		t.Errorf("%d messages, want none", n)
	}
}

// TestSecretFileNotFilled: a file that cannot be written stops the command,
// and the error does not hold the value.
func TestSecretFileNotFilled(t *testing.T) {
	t.Parallel()
	refs := []api.SecretRef{{Var: "F", Name: "f", Kind: api.KindFile}}
	files, err := newSecretFiles(refs)
	if err != nil {
		t.Fatal(err)
	}
	defer files.close()
	value := madeUp("value")
	ans := &api.SecretsAnswer{Secrets: []api.SecretValue{{Var: "F", Value: []byte(value)}}}
	if _, err := commandEnv(nil, refs, ans, files); err != nil {
		t.Fatal(err)
	}
	// The file is sealed now: a second write fails.
	env, err := commandEnv(nil, refs, ans, files)
	if err == nil || env != nil {
		t.Fatal("a file that cannot be written did not stop the command")
	}
	mustNotLeak(t, value, err.Error())
}

// TestSecretFileCloseOnExec: a new file closes on execve, has a high number,
// and its offset stays 0 when it is filled.
func TestSecretFileCloseOnExec(t *testing.T) {
	t.Parallel()
	m, err := newMemFile()
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	flags, err := fcntl(m.f.Fd(), syscall.F_GETFD, 0)
	if err != nil || flags&syscall.FD_CLOEXEC == 0 {
		t.Errorf("flags %d, %v; want close-on-exec", flags, err)
	}
	if fd := m.f.Fd(); fd < minMemFD {
		t.Errorf("file descriptor %d, want at least %d", fd, minMemFD)
	}
	if err := m.fill([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(m.f); err != nil || string(b) != "x" {
		t.Errorf("read %q, %v", b, err)
	}
}
