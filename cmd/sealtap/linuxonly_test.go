package main

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

// TestLinuxOnly: the broker, the commands of its host and the trial are
// refused in one line before they do anything on a system that is not
// Linux. Their help works everywhere, and so does every client command.
func TestLinuxOnly(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string // "" when the command runs on every system of a client
	}{
		{[]string{"broker"}, "broker"},
		{[]string{"broker", "--config", "/etc/sealtap/broker.toml"}, "broker"},
		{[]string{"broker", "check"}, "broker"},
		{[]string{"broker", "pair", "laptop"}, "broker"},
		{[]string{"try"}, "try"},
		{[]string{"try", "run", "--", "true"}, "try"},
		{[]string{"revoke", "--all"}, "revoke"},
		{[]string{"setup", "broker", "--check"}, "setup"},
		{[]string{"setup", "key", "deploy"}, "setup"},
		{[]string{"setup", "move"}, "setup move"},
		{[]string{"setup", "move", "--check"}, "setup move"},
		{[]string{"doctor", "broker"}, "doctor broker"},
		{[]string{"doctor", "broker", "--json"}, "doctor broker"},
		{[]string{"broker", "age-check", "--", "--help"}, "broker"},
		{[]string{"try", "run", "--secret", "A=b", "--", "ls", "-h"}, "try"},
		{[]string{"broker", "--", "--help"}, "broker"},
		{[]string{"broker", "pair", "--help"}, ""},
		{[]string{"doctor", "broker", "-h"}, ""},
		{[]string{"doctor"}, ""},
		{[]string{"doctor", "--offline"}, ""},
		{[]string{"broker", "--help"}, ""},
		{[]string{"setup", "-h"}, ""},
		{[]string{"setup", "move", "--help"}, ""},
		{[]string{"try", "-help"}, ""},
		{[]string{"run", "--secret", "A=b", "--", "true"}, ""},
		{[]string{"keygen"}, ""},
		{[]string{"pair"}, ""},
		{[]string{"audit", "verify"}, ""},
		{[]string{"version"}, ""},
	} {
		if got := linuxOnly(tt.args[0], tt.args[1:]); got != tt.want {
			t.Errorf("linuxOnly(%q) = %q, want %q", tt.args, got, tt.want)
		}
		if tt.want == "" {
			continue
		}
		want := "sealtap " + tt.want + " runs on Linux only; the broker needs a Linux host (docs/setup.md section 3)"
		if tt.want == "setup move" {
			want = "sealtap setup move runs on Linux only; there is nothing to move on this system, because nodkey had no release for it (docs/setup.md section 11, On a Mac)"
		}
		if got := linuxOnlyText(tt.want); got != want {
			t.Errorf("linuxOnlyText(%q) = %q, want %q", tt.want, got, want)
		}
		if runtime.GOOS == "linux" {
			continue
		}
		var stdout, stderr bytes.Buffer
		code := run(tt.args, strings.NewReader(""), &stdout, &stderr)
		want = "sealtap: " + want + " (exit 1)\n"
		if code != exitFailure || stdout.Len() != 0 || stderr.String() != want {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want %q", tt.args, code, stdout.String(), stderr.String(), want)
		}
	}
}

// onlyLinux skips a test of a command that is refused on this system before
// it reads its arguments (TestLinuxOnly).
func onlyLinux(t *testing.T, args ...string) {
	t.Helper()
	if runtime.GOOS != "linux" && len(args) > 0 && linuxOnly(args[0], args[1:]) != "" {
		t.Skipf("sealtap %s runs on Linux only", args[0])
	}
}
