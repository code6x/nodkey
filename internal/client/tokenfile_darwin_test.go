package client

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestTokenFileACL: an ACL on the directory or on the token file is refused
// before the request, and also when sealtap writes the file.
func TestTokenFileACL(t *testing.T) {
	t.Parallel()
	acl := func(path string, args ...string) {
		//nolint:gosec // G204: the test changes its own file.
		if out, err := exec.CommandContext(t.Context(), "/bin/chmod", append(args, path)...).CombinedOutput(); err != nil {
			t.Fatalf("chmod: %v: %s", err, out)
		}
	}
	refused := func(what, file, names string) {
		t.Helper()
		for step, err := range map[string]error{
			"before the request": CheckGrantTokenFile(file),
			"at the write":       SaveGrantToken(file, newToken(t)),
		} {
			if !errors.Is(err, ErrTokenFile) || !strings.Contains(err.Error(), names) || !strings.Contains(err.Error(), "chmod -N") {
				t.Errorf("%s, %s: got %v, want an error that names %q and the fix", what, step, err, names)
			}
		}
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "token")
	acl(dir, "+a", "everyone allow read,file_inherit")
	refused("an ACL of the directory", file, dir)
	if _, err := os.Lstat(file); err == nil {
		t.Error("the refused write left a file")
	}

	acl(dir, "-N")
	if err := errors.Join(CheckGrantTokenFile(file), SaveGrantToken(file, newToken(t)), CheckGrantTokenFile(file)); err != nil {
		t.Fatalf("without an ACL: %v", err)
	}
	acl(file, "+a", "everyone allow read")
	refused("an ACL of the file", file, file)

	// The directory of a link on the way, where only the target is safe.
	way, safe := t.TempDir(), t.TempDir()
	if err := os.Symlink(safe, filepath.Join(way, "link")); err != nil {
		t.Fatal(err)
	}
	acl(way, "+a", "everyone allow delete_child")
	refused("an ACL of a directory on the way", filepath.Join(way, "link", "token"), filepath.Base(way))
}
