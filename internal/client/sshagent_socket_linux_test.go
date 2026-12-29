package client

import (
	"strings"
	"testing"
)

// TestDefaultSocket: the default socket is $XDG_RUNTIME_DIR/sealtap/agent.sock
// (DESIGN.md section 6). Without XDG_RUNTIME_DIR, the user must give
// --socket.
func TestDefaultSocket(t *testing.T) {
	t.Parallel()
	env := func(v string) func(string) string {
		return func(name string) string {
			if name == "XDG_RUNTIME_DIR" {
				return v
			}
			return ""
		}
	}
	if got, err := defaultSocket(env("/run/user/1000")); err != nil || got != "/run/user/1000/sealtap/agent.sock" {
		t.Errorf("defaultSocket = %q, %v", got, err)
	}
	for _, v := range []string{"", "run/user/1000"} {
		if _, err := defaultSocket(env(v)); err == nil || !strings.Contains(err.Error(), "--socket") {
			t.Errorf("XDG_RUNTIME_DIR=%q: %v", v, err)
		}
	}
}
