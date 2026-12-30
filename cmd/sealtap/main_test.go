package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string // a part of stderr; "" means stderr must be empty
	}{
		{name: "no arguments", args: nil, wantCode: exitUsage, wantStderr: `sealtap: give a command; see "sealtap --help"`},
		{name: "unknown command", args: []string{"bogus"}, wantCode: exitUsage, wantStderr: `unknown command "bogus"`},
		{name: "unknown flag", args: []string{"-bogus"}, wantCode: exitUsage, wantStderr: "unknown option"},
		{name: "-h", args: []string{"-h"}, wantCode: exitOK, wantStderr: usageText},
		{name: "help", args: []string{"help"}, wantCode: exitOK, wantStdout: usageText},
		{name: "version", args: []string{"version"}, wantCode: exitOK, wantStdout: "sealtap " + version + "\n"},
		{name: "--version", args: []string{"--version"}, wantCode: exitOK, wantStdout: "sealtap " + version + "\n"},
		{name: "-version", args: []string{"-version"}, wantCode: exitOK, wantStdout: "sealtap " + version + "\n"},
		{name: "--version with an argument", args: []string{"--version", "extra"}, wantCode: exitUsage, wantStderr: `sealtap version: unexpected argument "extra"; see "sealtap version --help"`},
		{name: "--version --offline", args: []string{"--version", "--offline"}, wantCode: exitOK, wantStdout: "sealtap " + version + "\n"},
		{name: "help --help", args: []string{"help", "--help"}, wantCode: exitOK, wantStdout: usageText},
		{name: "help -h", args: []string{"help", "-h"}, wantCode: exitOK, wantStdout: usageText},
		{name: "help --h", args: []string{"help", "--h"}, wantCode: exitOK, wantStdout: usageText},
		{name: "help -help", args: []string{"help", "-help"}, wantCode: exitOK, wantStdout: usageText},
		{name: "help help", args: []string{"help", "help"}, wantCode: exitOK, wantStdout: usageText},
		{name: "help of an unknown command", args: []string{"help", "bogus"}, wantCode: exitUsage, wantStderr: `unknown command "bogus"`},
		{name: "help with two commands", args: []string{"help", "run", "update"}, wantCode: exitUsage, wantStderr: `sealtap help: give at most one command; see "sealtap help --help"`},
		{name: "version with an argument", args: []string{"version", "extra"}, wantCode: exitUsage, wantStderr: `sealtap version: unexpected argument "extra"; see "sealtap version --help"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tt.args, strings.NewReader(""), &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if got := stdout.String(); got != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", got, tt.wantStdout)
			}
			got := stderr.String()
			if tt.wantStderr == "" && got != "" {
				t.Errorf("stderr = %q, want it empty", got)
			}
			if !strings.Contains(got, tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", got, tt.wantStderr)
			}
		})
	}
}

// failingWriter fails every write, like a closed pipe.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRunReportsFailedOutput(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"help"}, {"help", "run"}} {
		var stderr bytes.Buffer
		if code := run(args, strings.NewReader(""), failingWriter{}, &stderr); code != exitFailure {
			t.Errorf("run(%q) with a failing stdout: exit code = %d, want %d", args, code, exitFailure)
		}
	}
}

// TestHelpCommand: "sealtap help COMMAND" prints on stdout the same text
// that "sealtap COMMAND --help" prints, with exit code 0. Every other form
// of the question for help prints the same text.
func TestHelpCommand(t *testing.T) {
	for _, name := range commands {
		t.Run(name, func(t *testing.T) {
			var want bytes.Buffer
			if code := run([]string{name, "--help"}, strings.NewReader(""), &want, &want); code != exitOK {
				t.Fatalf("sealtap %s --help: exit code %d, want %d", name, code, exitOK)
			}
			if !strings.HasPrefix(want.String(), "Usage: sealtap "+name) {
				t.Fatalf("sealtap %s --help printed %q", name, want.String())
			}
			for _, flag := range helpFlags {
				var got bytes.Buffer
				if code := run([]string{name, flag}, strings.NewReader(""), &got, &got); code != exitOK || got.String() != want.String() {
					t.Errorf("sealtap %s %s: exit code %d, output %q; want %d and the help", name, flag, code, got.String(), exitOK)
				}
			}
			var stdout, stderr bytes.Buffer
			if code := run([]string{"help", name}, strings.NewReader(""), &stdout, &stderr); code != exitOK {
				t.Errorf("sealtap help %s: exit code %d, want %d", name, code, exitOK)
			}
			if stdout.String() != want.String() {
				t.Errorf("sealtap help %s: stdout = %q, want %q", name, stdout.String(), want.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("sealtap help %s: stderr = %q, want it empty", name, stderr.String())
			}
		})
	}
}

// TestCommandsAreKnown: every name in commands is a command of run, so
// "sealtap help NAME" never gives the help of a name that run rejects.
func TestCommandsAreKnown(t *testing.T) {
	for _, name := range commands {
		var stderr bytes.Buffer
		run([]string{name, "--help"}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
		if strings.Contains(stderr.String(), "unknown command") {
			t.Errorf("%q is in commands, but run does not know it", name)
		}
	}
}
