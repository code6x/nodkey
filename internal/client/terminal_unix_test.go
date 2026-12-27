//go:build linux || darwin

package client

import (
	"os"
	"testing"
)

// TestIsTerminal: a pseudo-terminal is a terminal; a pipe, a file and
// /dev/null are not.
func TestIsTerminal(t *testing.T) {
	t.Parallel()
	_, pts := openPTY(t)
	if !isTerminal(pts.Fd()) {
		t.Error("a pseudo-terminal is not a terminal")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	f, err := os.Create(t.TempDir() + "/out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	for name, fd := range map[string]uintptr{"a pipe": w.Fd(), "a file": f.Fd(), os.DevNull: null.Fd()} {
		if isTerminal(fd) {
			t.Errorf("%s is a terminal", name)
		}
	}
}
