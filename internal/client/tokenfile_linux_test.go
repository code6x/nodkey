package client

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// openTokenDir returns a token file that is safe itself, in a directory
// that is safe itself, below a directory that everyone can write to. It
// also returns that directory, and the token.
func openTokenDir(t *testing.T) (file, open, token string) {
	t.Helper()
	open = filepath.Join(t.TempDir(), "open")
	dir := filepath.Join(open, "private")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	token = newToken(t).Reveal()
	file = writeToken(t, dir, token)
	if err := os.Chmod(open, 0o777); err != nil { //nolint:gosec // G302: the test makes a bad mode.
		t.Fatal(err)
	}
	return file, open, token
}

// mustNameTheRepair checks that text names the directory open and the fix,
// and does not hold the token.
func mustNameTheRepair(t *testing.T, text, open, token string) {
	t.Helper()
	mustNotLeak(t, token, text)
	if !strings.Contains(text, open+": group or others can write to this directory") || !strings.Contains(text, "chmod go-w") {
		t.Errorf("got %q, want an error that names %s and the fix", text, open)
	}
}

// TestTokenFileOpenDirectory: a token file is refused when another user can
// write to a directory on the way to it, and it stays as it is. After the
// fix that the error names, it passes.
func TestTokenFileOpenDirectory(t *testing.T) {
	t.Parallel()
	file, open, token := openTokenDir(t)
	_, readErr := readGrantToken(file)
	for name, err := range map[string]error{
		"the check": CheckGrantTokenFile(file), "the read": readErr, "the write": SaveGrantToken(file, newToken(t)),
	} {
		if !errors.Is(err, ErrTokenFile) {
			t.Errorf("%s: got %v, want ErrTokenFile", name, err)
			continue
		}
		mustNameTheRepair(t, err.Error(), open, token)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != token+"\n" { //nolint:gosec // G304: the test's own file.
		t.Errorf("the token file changed: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Dir(file)); err != nil || len(entries) != 1 {
		t.Errorf("the directory holds %v, %v; want only the token file", entries, err)
	}
	if err := os.Chmod(open, 0o755); err != nil { //nolint:gosec // G302: chmod go-w.
		t.Fatal(err)
	}
	if got, err := readGrantToken(file); err != nil || got.Reveal() != token {
		t.Errorf("after the fix: %v", err)
	}
}

// TestTokenFileStickyDirectory: a token file in a sticky directory of the
// user, or of root such as /tmp, passes, and can be replaced.
func TestTokenFileStickyDirectory(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "shared")
	if err := errors.Join(os.Mkdir(dir, 0o700), os.Chmod(dir, fs.ModeSticky|0o777)); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "token")
	tok := newToken(t)
	if err := errors.Join(SaveGrantToken(file, newToken(t)), SaveGrantToken(file, tok)); err != nil {
		t.Fatal(err)
	}
	if got, err := readGrantToken(file); err != nil || got != tok {
		t.Errorf("the token: %v", err)
	}
}

// TestCommandsRefuseAnOpenDirectory: each command with --grant-token stops
// with exit code 64 before it asks the broker.
func TestCommandsRefuseAnOpenDirectory(t *testing.T) {
	t.Parallel()
	file, open, token := openTokenDir(t)
	t.Run("run", func(t *testing.T) {
		t.Parallel()
		gb, fx := newGrantRunBroker(t, newToken(t).Reveal()), &fakeExec{}
		code, stderr := runGrant(t, gb, fx, "--grant-token", file)
		mustNameTheRepair(t, stderr, open, token)
		if code != exitUsage || len(gb.seen()) != 0 || len(fx.ran()) != 0 {
			t.Errorf("exit %d, %d requests, %d commands; want 64 and none", code, len(gb.seen()), len(fx.ran()))
		}
	})
	t.Run("preapprove", func(t *testing.T) {
		t.Parallel()
		fb := newFakeBroker(t, func(w http.ResponseWriter, _ *http.Request) {
			t.Error("the broker was asked")
			w.WriteHeader(http.StatusForbidden)
		})
		code, stdout, stderr := preIn(t.Context(), testGranter(fb.b, nil), standingArgs(file)...)
		mustNameTheRepair(t, stdout+stderr, open, token)
		if code != exitUsage {
			t.Errorf("exit %d, want 64", code)
		}
	})
	t.Run("ssh-agent", func(t *testing.T) {
		t.Parallel()
		var out syncBuffer
		r := agentRunner{getenv: func(string) string { return "" }}
		sock := filepath.Join(shortTempDir(t), "a.sock")
		code := r.run(t.Context(), []string{"--socket", sock, "--grant-token", file}, &out)
		mustNameTheRepair(t, out.String(), open, token)
		if _, err := os.Lstat(sock); code != exitUsage || err == nil {
			t.Errorf("exit %d, socket %v; want 64 and no socket", code, err)
		}
	})
}
