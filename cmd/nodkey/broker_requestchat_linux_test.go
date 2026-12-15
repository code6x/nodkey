package main

// Tests of the check of [access.*] request_chat_id with Telegram (getChat)
// at the start and at a reload of the broker (issue #265). The chat IDs
// are made up.

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

// missingChat is a supergroup ID that the fake Telegram does not know.
const missingChat int64 = -1009999999999

// requestChatBlock is an [access.*] block with the request chat id.
func requestChatBlock(id string) string {
	return "\n[access.team]\nclients = [\"laptop\"]\nrequest_chat_id = " + id + "\nask = \"always\"\n"
}

// TestBrokerRequestChat: the broker does not start with a request chat
// that getChat cannot open, and names the block and the key. With a good
// one it starts; a reload to a bad one is refused, to a good one loaded.
func TestBrokerRequestChat(t *testing.T) {
	t.Parallel()
	e := newBrokerEnv(t, brokerOptions{})
	orig, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	write := func(cfg string) { writeTestFile(t, e.cfgPath, []byte(cfg), 0o600) }

	write(string(orig) + requestChatBlock("-1009999999999"))
	e.start()
	if code := e.waitExit(); code != exitFailure {
		t.Fatalf("exit %d with a chat that getChat cannot open; log:\n%s", code, e.stderr.text())
	}
	if !e.stderr.has("[access.team] request_chat_id: Telegram cannot open the chat -1009999999999") {
		t.Fatalf("the error does not name the block and the key; log:\n%s", e.stderr.text())
	}

	write(string(orig) + requestChatBlock("-1001234567890"))
	e.start()
	if !e.stderr.waitOrEnd(t, lineListening) {
		t.Fatalf("the broker did not start with a good request chat; log:\n%s", e.stderr.text())
	}
	e.waitReloadStatus(t)

	write(string(orig) + requestChatBlock("-1009999999999"))
	code, _, errOut := runReload(e)
	if code != exitFailure || !strings.Contains(errOut, "[access.team] request_chat_id: Telegram cannot open the chat") {
		t.Fatalf("reload with a bad request chat: exit %d, stderr %q", code, errOut)
	}
	write(string(orig) + requestChatBlock("-1001234567891"))
	if code, out, errOut := runReload(e); code != exitOK {
		t.Fatalf("reload with a good request chat: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	n := 0
	e.tg.mu.Lock()
	for _, c := range e.tg.calls {
		if c.method == "getChat" {
			n++
		}
	}
	e.tg.mu.Unlock()
	if n != 4 {
		t.Errorf("%d getChat calls, want 4: one at each start and reload", n)
	}
	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
}
