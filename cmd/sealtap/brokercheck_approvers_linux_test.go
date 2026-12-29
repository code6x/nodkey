package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestBrokerCheckApprovers: sealtap broker check checks [telegram]
// user_ids as the start does: no duplicates, every ID above 0, at most 10,
// and notice_chat_id with two or more. A good list passes.
func TestBrokerCheckApprovers(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	const one = "user_id = 7000001"
	for _, c := range []struct{ name, set, reason string }{
		{"duplicate", "user_ids = [7000001, 7000001]\nnotice_chat_id = -100700003",
			"[telegram] user_ids: user ID 7000001 is listed twice"},
		{"zero", "user_ids = [7000001, 0]\nnotice_chat_id = -100700003", "[telegram] user_ids: item 2 must be more than 0"},
		{"more than 10", "user_ids = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]\nnotice_chat_id = -100700003",
			"[telegram] user_ids: has 11 user IDs; at most 10"},
		{"no notice chat", "user_ids = [7000001, 7000005]", "[telegram] notice_chat_id: is missing"},
		{"both keys", one + "\nuser_ids = [7000005]", "[telegram] user_ids: is set, and so is user_id"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newBrokerEnv(t, brokerOptions{})
			replaceConfig(t, e, one, c.set)
			code, out, errOut := runCheck(t, "--config", e.cfgPath, "--credentials", filepath.Join(e.dir, "creds"))
			if code != exitFailure || out != "" || !strings.Contains(errOut, c.reason) {
				t.Fatalf("check: exit %d, stdout %q, stderr %q; want exit 1 with %q", code, out, errOut, c.reason)
			}
		})
	}
	t.Run("a good list", func(t *testing.T) {
		e := newBrokerEnv(t, brokerOptions{})
		replaceConfig(t, e, one, "user_ids = [7000001, 7000005]\nnames = [\"Ana\", \"Bea\"]\nnotice_chat_id = -100700003")
		code, out, errOut := runCheck(t, "--config", e.cfgPath, "--credentials", filepath.Join(e.dir, "creds"))
		if code != exitOK || errOut != "" || !strings.Contains(out, "passed the checks of a start") {
			t.Fatalf("check: exit %d, stdout %q, stderr %q", code, out, errOut)
		}
	})
}
