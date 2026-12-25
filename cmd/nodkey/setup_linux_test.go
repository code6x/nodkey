package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/code6x/nodkey/internal/setup"
)

// TestSetupNeedsRootAndHardening: without root, or when core dumps cannot
// be turned off, nothing is looked at.
func TestSetupNeedsRootAndHardening(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		env        setupEnv
	}{
		{"no root", "must run as root", setupEnv{uid: 1000, harden: func() error { return nil }}},
		{"no hardening", "core dumps", setupEnv{harden: func() error { return errors.New("core dumps are on") }}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.env.host = func() *setup.Host { t.Error("the setup looked at the host"); return nil }
			var stdout, stderr bytes.Buffer
			code := runSetup([]string{"broker", "--check"}, &stdout, &stderr, tt.env)
			if code != exitFailure || stdout.Len() != 0 || !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("exit code %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

// TestRunProgram: the value on stdin comes back; the text of a failed
// program does not, and too much output fails.
func TestRunProgram(t *testing.T) {
	script := func(text string) string {
		p := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+text+"\n"), 0o700); err != nil { //nolint:gosec // G306: a program of the test.
			t.Fatal(err)
		}
		return p
	}
	if out, err := runProgram(script("cat"), nil, []byte("value")); err != nil || string(out) != "value" {
		t.Errorf("%q, %v", out, err)
	}
	out, err := runProgram(script("cat; cat >&2; exit 3"), nil, []byte("made-up-canary"))
	if err == nil || out != nil || strings.Contains(err.Error(), "canary") {
		t.Errorf("a failed program: %q, %v", out, err)
	}
	if _, err := runProgram(script("head -c 2000000 /dev/zero"), nil, nil); err == nil {
		t.Error("too much output passed")
	}
	if _, err := systemRun("no-such-program-of-nodkey", nil, nil); err == nil {
		t.Error("a program that is not there ran")
	}
}
