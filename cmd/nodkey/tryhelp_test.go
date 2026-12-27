package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestTryRunHelp: the help of nodkey try run needs no trial, so it is there
// on every system.
func TestTryRunHelp(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	for _, flag := range []string{"-h", "--help"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"try", "run", flag}, strings.NewReader(""), &stdout, &stderr)
		if code != exitOK || !strings.Contains(stderr.String(), "--secret VAR=NAME") {
			t.Errorf("%s: exit code %d, stderr %q; want the help", flag, code, stderr.String())
		}
	}
}
