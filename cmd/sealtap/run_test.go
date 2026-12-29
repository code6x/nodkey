package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestRunCommand: sealtap run is a command of sealtap. Wrong usage prints
// its usage, and the last line says why, with exit code 64.
func TestRunCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"run"}, strings.NewReader(""), &stdout, &stderr); code != exitUsage {
		t.Errorf("sealtap run: exit code %d, want %d", code, exitUsage)
	}
	if !strings.HasPrefix(stderr.String(), "sealtap run: ") || !strings.HasSuffix(stderr.String(), `see "sealtap run --help" (exit 64)`+"\n") {
		t.Errorf("stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want it empty", stdout.String())
	}
	stdout.Reset()
	if run([]string{"help"}, strings.NewReader(""), &stdout, &bytes.Buffer{}); !strings.Contains(stdout.String(), "\n  run ") {
		t.Errorf("help does not list run: %q", stdout.String())
	}
}
