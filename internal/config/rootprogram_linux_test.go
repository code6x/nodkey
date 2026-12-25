package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCheckRootProgram: a program of root passes. A link in a folder of
// another user, also in the middle of a chain, does not, and neither does
// a program of another user.
func TestCheckRootProgram(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the files of the test must not be owned by root")
	}
	got, err := CheckRootProgram("/bin/sh")
	if err != nil || !filepath.IsAbs(got) {
		t.Fatalf("/bin/sh: %q, %v", got, err)
	}
	dir := t.TempDir()
	link, own := filepath.Join(dir, "link"), filepath.Join(dir, "own")
	if err := os.Symlink("/bin/sh", link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(own, []byte("x"), 0o700); err != nil { //nolint:gosec // G306: a program of the test.
		t.Fatal(err)
	}
	for _, p := range []string{link, own, filepath.Join(dir, "missing"), ""} {
		if got, err := CheckRootProgram(p); err == nil {
			t.Errorf("%s passed as %s", p, got)
		}
	}
}
